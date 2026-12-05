// Package wgmanager manages the kernel WireGuard interface, peer lifecycle, and firewall state for WireGate.
package wgmanager

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SzomorXVigyor/WireGate/internal/api"
	"github.com/SzomorXVigyor/WireGate/internal/firewall"
)

const (
	connectedHandshakeThreshold = 180 * time.Second
	minPeerPrefixBits           = 24 // Cap peer AllowedIPs to /24../32 to prevent /16 route hijacking
)

// CommandRunner abstracts exec.CommandContext for deterministic unit testing.
type CommandRunner interface {
	Run(ctx context.Context, stdin string, name string, args ...string) (string, error)
}

// OSRunner executes external commands via os/exec.
type OSRunner struct{}

// Run executes name with args and optional stdin, returning stdout or an error with captured stderr.
func (OSRunner) Run(ctx context.Context, stdin string, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		return stdout.String(), fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, msg)
	}
	return stdout.String(), nil
}

// Manager controls the kernel WireGuard interface (wg0) and iptables isolation inside a WireGate container.
// Zero private keys or configs are ever written to disk; all secrets are piped strictly via stdin.
type Manager struct {
	mu             sync.Mutex
	runner         CommandRunner
	iface          string
	ethIface       string
	orchestratorIP string
	agentPort      int
	startedAt      time.Time
	configured     bool
	subnet         netip.Prefix
	serverIP       netip.Addr
	publicKey      string
	listenPort     int
	peerPrefixes   map[string][]netip.Prefix
	nowFn          func() time.Time
}

// NewManager creates a WireGuard Manager for iface/ethIface on agentPort.
func NewManager(runner CommandRunner, iface, ethIface string, agentPort int) *Manager {
	if runner == nil {
		runner = OSRunner{}
	}
	if iface == "" {
		iface = "wg0"
	}
	if ethIface == "" {
		ethIface = "eth0"
	}
	if agentPort < 1 || agentPort > 65535 {
		agentPort = 9100
	}
	return &Manager{
		runner:       runner,
		iface:        iface,
		ethIface:     ethIface,
		agentPort:    agentPort,
		startedAt:    time.Now().UTC(),
		peerPrefixes: make(map[string][]netip.Prefix),
		nowFn:        func() time.Time { return time.Now().UTC() },
	}
}

// SetOrchestratorIP restricts HTTP control INPUT rules strictly to the orchestrator's IPv4 address on eth0.
// Returns an error if ip is non-empty and not a valid IPv4 address.
func (m *Manager) SetOrchestratorIP(ip string) error {
	validIP, err := firewall.ValidateOrchestratorIP(ip)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.orchestratorIP = validIP
	m.mu.Unlock()
	return nil
}

// ApplyBootstrapFirewall loads fail-closed default DROP policies for IPv4 (and best-effort IPv6)
// at container startup before the HTTP server listens or wg0 is created.
func (m *Manager) ApplyBootstrapFirewall(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	v4, err := firewall.BuildBootstrapIPTablesRestore(m.agentPort, m.ethIface, m.orchestratorIP)
	if err != nil {
		return fmt.Errorf("build bootstrap iptables rules: %w", err)
	}
	if _, err := m.runner.Run(ctx, v4, "iptables-restore"); err != nil {
		return fmt.Errorf("apply bootstrap iptables-restore: %w", err)
	}
	v6 := firewall.BuildIP6TablesDropRestore()
	if _, err := m.runner.Run(ctx, v6, "ip6tables-restore"); err != nil {
		slog.Warn("ip6tables_restore_failed", "phase", "bootstrap", "error", err)
	}
	return nil
}

// ConfigureServer atomically brings up wg0, applies firewall isolation rules BEFORE bringing
// the interface up, and reconciles the exact desired peer list in place.
func (m *Manager) ConfigureServer(ctx context.Context, req api.ConfigureServerRequest) (resp *api.ConfigureServerResponse, retErr error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	priv := strings.TrimSpace(req.PrivateKey)
	if priv == "" {
		return nil, api.NewValidationError("privateKey is required")
	}
	if err := validateWGKey(priv, "privateKey"); err != nil {
		return nil, err
	}
	pfx, err := netip.ParsePrefix(strings.TrimSpace(req.SubnetCIDR))
	if err != nil || !pfx.Addr().Is4() || pfx.Bits() != 16 {
		return nil, api.NewValidationError("subnetCidr must be an IPv4 /16 prefix")
	}
	maskedSubnet := pfx.Masked()
	srvAddr, err := netip.ParseAddr(strings.TrimSpace(req.ServerIP))
	if err != nil || !srvAddr.Is4() || !maskedSubnet.Contains(srvAddr) {
		return nil, api.ValidationErrorf("serverIp %q must be inside %s", req.ServerIP, maskedSubnet)
	}
	if relayStr := strings.TrimSpace(req.SystemRelayIP); relayStr != "" {
		if relayAddr, rerr := netip.ParseAddr(relayStr); rerr != nil || !relayAddr.Is4() || !maskedSubnet.Contains(relayAddr) {
			return nil, api.ValidationErrorf("systemRelayIp %q must be an IPv4 address inside %s", req.SystemRelayIP, maskedSubnet)
		}
	}

	listenPort := req.ListenPort
	if listenPort == 0 {
		listenPort = 51820
	} else if listenPort < 1 || listenPort > 65535 {
		return nil, api.ValidationErrorf("listenPort %d must be between 1 and 65535", req.ListenPort)
	}

	mtu := req.MTU
	if mtu == 0 {
		mtu = 1420
	} else if mtu < 1280 || mtu > 1420 {
		return nil, api.ValidationErrorf("mtu %d must be between 1280 and 1420", req.MTU)
	}

	desiredPrefixes := make(map[string][]netip.Prefix, len(req.Peers))
	for _, p := range req.Peers {
		pk := strings.TrimSpace(p.PublicKey)
		if _, dup := desiredPrefixes[pk]; dup {
			return nil, api.ValidationErrorf("duplicate peer publicKey %q", pk)
		}
		prefixes, verr := validatePeerSpec(p, maskedSubnet, srvAddr)
		if verr != nil {
			return nil, verr
		}
		if err := checkPeerPrefixOverlap(prefixes, desiredPrefixes, "", ""); err != nil {
			return nil, err
		}
		desiredPrefixes[pk] = prefixes
	}

	// Build iptables rules BEFORE mutating any kernel state so validation errors leave existing state intact.
	rules, err := firewall.BuildIPTablesRestore(maskedSubnet.String(), listenPort, m.agentPort, m.iface, m.ethIface, m.orchestratorIP)
	if err != nil {
		return nil, api.WrapValidationError(err)
	}

	wasConfigured := m.configured
	prevServerIP := m.serverIP
	stateMutated := false
	linkTouched := false
	defer func() {
		if retErr == nil || !stateMutated {
			return
		}
		if linkTouched && !wasConfigured {
			_, _ = m.runner.Run(context.Background(), "", "ip", "link", "set", "down", "dev", m.iface)
		}
		// Invalidate in-memory state after any partial kernel mutation so subsequent UpsertPeer/RemovePeer
		// calls return 409 Conflict and GetStatus reports configured=false until a clean reconfigure succeeds.
		m.configured = false
		m.subnet = netip.Prefix{}
		m.serverIP = netip.Addr{}
		m.publicKey = ""
		m.listenPort = 0
		m.peerPrefixes = make(map[string][]netip.Prefix)
	}()

	// 1. Apply atomic iptables L3 isolation rules (*filter before *mangle) and IPv6 DROP
	// BEFORE creating/raising wg0 or adding peers so traffic is never forwarded unprotected.
	stateMutated = true
	if _, err := m.runner.Run(ctx, rules, "iptables-restore"); err != nil {
		return nil, fmt.Errorf("apply iptables-restore: %w", err)
	}
	if _, err := m.runner.Run(ctx, firewall.BuildIP6TablesDropRestore(), "ip6tables-restore"); err != nil {
		slog.Warn("ip6tables_restore_failed", "phase", "configure", "error", err)
	}

	// 2. Ensure wg0 link exists and assign server /16 address (keep link DOWN on initial configure until key & peers are set)
	if _, err := m.runner.Run(ctx, "", "ip", "link", "show", "dev", m.iface); err != nil {
		if _, err := m.runner.Run(ctx, "", "ip", "link", "add", "dev", m.iface, "type", "wireguard"); err != nil {
			return nil, fmt.Errorf("create wireguard interface: %w", err)
		}
	}
	linkTouched = true
	if _, err := m.runner.Run(ctx, "", "ip", "address", "replace", fmt.Sprintf("%s/16", srvAddr.String()), "dev", m.iface); err != nil {
		return nil, fmt.Errorf("assign wg address: %w", err)
	}
	if wasConfigured && prevServerIP.IsValid() && prevServerIP != srvAddr {
		if _, err := m.runner.Run(ctx, "", "ip", "address", "del", fmt.Sprintf("%s/16", prevServerIP.String()), "dev", m.iface); err != nil {
			return nil, fmt.Errorf("remove previous wg address %s/16: %w", prevServerIP.String(), err)
		}
	}

	// 3. Configure server listen port and private key purely via stdin (zero disk writes)
	if _, err := m.runner.Run(ctx, priv+"\n", "wg", "set", m.iface, "listen-port", strconv.Itoa(listenPort), "private-key", "/dev/stdin"); err != nil {
		return nil, fmt.Errorf("set wg private key: %w", err)
	}

	// 4. Reconcile peers in place (remove stale peers, upsert desired peers) without dropping active handshakes
	existingPeersOut, err := m.runner.Run(ctx, "", "wg", "show", m.iface, "peers")
	if err != nil {
		return nil, fmt.Errorf("list existing wg peers: %w", err)
	}
	for _, line := range strings.Split(existingPeersOut, "\n") {
		pk := strings.TrimSpace(line)
		if pk == "" {
			continue
		}
		if _, keep := desiredPrefixes[pk]; !keep {
			if _, err := m.runner.Run(ctx, "", "wg", "set", m.iface, "peer", pk, "remove"); err != nil {
				return nil, fmt.Errorf("remove stale peer %s: %w", pk, err)
			}
		}
	}
	for _, p := range req.Peers {
		pk := strings.TrimSpace(p.PublicKey)
		if err := m.applyPeerLocked(ctx, pk, strings.TrimSpace(p.PresharedKey), desiredPrefixes[pk]); err != nil {
			return nil, err
		}
	}

	// 5. Bring wg0 UP with desired MTU only after firewall, server key, and all peers are applied
	if _, err := m.runner.Run(ctx, "", "ip", "link", "set", "mtu", strconv.Itoa(mtu), "up", "dev", m.iface); err != nil {
		return nil, fmt.Errorf("bring up wg link: %w", err)
	}

	// 6. Read derived public key from kernel
	pubOut, err := m.runner.Run(ctx, "", "wg", "show", m.iface, "public-key")
	if err != nil {
		return nil, fmt.Errorf("read wg public key: %w", err)
	}
	m.publicKey = strings.TrimSpace(pubOut)
	m.listenPort = listenPort
	m.subnet = maskedSubnet
	m.serverIP = srvAddr
	m.peerPrefixes = desiredPrefixes
	m.configured = true

	return &api.ConfigureServerResponse{
		Applied:   true,
		Interface: m.iface,
		PublicKey: m.publicKey,
		PeerCount: len(req.Peers),
	}, nil
}

// UpsertPeer live-adds, updates, or atomically rotates a WireGuard peer on kernel wg0.
func (m *Manager) UpsertPeer(ctx context.Context, req api.UpsertPeerRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.configured {
		return fmt.Errorf("%w (%s)", api.ErrNotConfigured, m.iface)
	}
	prefixes, err := validatePeerSpec(req.Peer, m.subnet, m.serverIP)
	if err != nil {
		return err
	}
	replacePK := strings.TrimSpace(req.ReplacePublicKey)
	newPK := strings.TrimSpace(req.Peer.PublicKey)
	if replacePK != "" && replacePK != newPK {
		if err := validateWGKey(replacePK, "replacePublicKey"); err != nil {
			return err
		}
	}
	if err := checkPeerPrefixOverlap(prefixes, m.peerPrefixes, newPK, replacePK); err != nil {
		return err
	}

	// Add/update the new peer FIRST so kernel WireGuard atomically moves AllowedIPs
	// without taking the peer offline if adding the new key fails.
	if err := m.applyPeerLocked(ctx, newPK, strings.TrimSpace(req.Peer.PresharedKey), prefixes); err != nil {
		return err
	}
	if m.peerPrefixes == nil {
		m.peerPrefixes = make(map[string][]netip.Prefix)
	}
	m.peerPrefixes[newPK] = prefixes

	if replacePK != "" && replacePK != newPK {
		delete(m.peerPrefixes, replacePK)
		if _, err := m.runner.Run(ctx, "", "wg", "set", m.iface, "peer", replacePK, "remove"); err != nil {
			return fmt.Errorf("remove rotated peer %s: %w", replacePK, err)
		}
	}
	return nil
}

// RemovePeer live-removes a peer public key from kernel wg0.
func (m *Manager) RemovePeer(ctx context.Context, publicKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.configured {
		return fmt.Errorf("%w (%s)", api.ErrNotConfigured, m.iface)
	}
	pk := strings.TrimSpace(publicKey)
	if err := validateWGKey(pk, "publicKey"); err != nil {
		return err
	}
	if _, err := m.runner.Run(ctx, "", "wg", "set", m.iface, "peer", pk, "remove"); err != nil {
		return err
	}
	delete(m.peerPrefixes, pk)
	return nil
}

func validateWGKey(raw, field string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return api.ValidationErrorf("%s is required", field)
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return api.ValidationErrorf("%s must be a valid 32-byte base64 WireGuard key", field)
	}
	return nil
}

func validatePeerSpec(p api.PeerSpec, subnet netip.Prefix, serverIP netip.Addr) ([]netip.Prefix, error) {
	if err := validateWGKey(p.PublicKey, "peer publicKey"); err != nil {
		return nil, err
	}
	if strings.TrimSpace(p.PresharedKey) != "" {
		if err := validateWGKey(p.PresharedKey, "peer presharedKey"); err != nil {
			return nil, err
		}
	}
	if len(p.AllowedIPs) == 0 {
		return nil, api.NewValidationError("peer requires at least one allowedIp")
	}
	out := make([]netip.Prefix, 0, len(p.AllowedIPs))
	for _, raw := range p.AllowedIPs {
		cp, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !cp.Addr().Is4() {
			return nil, api.ValidationErrorf("invalid IPv4 allowedIp %q", raw)
		}
		masked := cp.Masked()
		if masked.Bits() < minPeerPrefixBits {
			return nil, api.ValidationErrorf("peer allowedIp %q prefix /%d is too broad (maximum /%d)", raw, masked.Bits(), minPeerPrefixBits)
		}
		if subnet.IsValid() && (masked.Bits() < subnet.Bits() || !subnet.Contains(masked.Addr())) {
			return nil, api.ValidationErrorf("peer allowedIp %q is outside VPN subnet %s", raw, subnet)
		}
		if serverIP.IsValid() && masked.Contains(serverIP) {
			return nil, api.ValidationErrorf("peer allowedIp %q cannot include serverIp %s", raw, serverIP)
		}
		out = append(out, masked)
	}
	return out, nil
}

func checkPeerPrefixOverlap(candidate []netip.Prefix, existing map[string][]netip.Prefix, ignorePK, ignoreReplacePK string) error {
	for pk, prefixes := range existing {
		if pk == ignorePK || (ignoreReplacePK != "" && pk == ignoreReplacePK) {
			continue
		}
		for _, c := range candidate {
			for _, e := range prefixes {
				if c.Overlaps(e) {
					return api.ValidationErrorf("peer allowedIp %s overlaps existing peer %s (%s)", c, pk, e)
				}
			}
		}
	}
	return nil
}

func (m *Manager) applyPeerLocked(ctx context.Context, pk, psk string, prefixes []netip.Prefix) error {
	cleaned := make([]string, 0, len(prefixes))
	for _, pfx := range prefixes {
		cleaned = append(cleaned, pfx.String())
	}
	allowed := strings.Join(cleaned, ",")
	if psk != "" {
		_, err := m.runner.Run(ctx, psk+"\n", "wg", "set", m.iface, "peer", pk, "preshared-key", "/dev/stdin", "allowed-ips", allowed)
		return err
	}
	_, err := m.runner.Run(ctx, "", "wg", "set", m.iface, "peer", pk, "allowed-ips", allowed)
	return err
}

// GetStatus reads live interface & peer handshake/traffic telemetry using secret-free
// `wg show <iface> <subcommand>` queries so private and preshared keys are never read into memory.
func (m *Manager) GetStatus(ctx context.Context) (*api.ServerStatusResponse, error) {
	m.mu.Lock()
	configured := m.configured
	uptime := int64(m.nowFn().Sub(m.startedAt).Seconds())
	iface := m.iface
	m.mu.Unlock()

	if !configured {
		return &api.ServerStatusResponse{
			Configured:    false,
			Interface:     iface,
			UptimeSeconds: uptime,
			Peers:         []api.PeerStatus{},
		}, nil
	}

	pubKeyOut, err := m.runner.Run(ctx, "", "wg", "show", iface, "public-key")
	if err != nil {
		return nil, fmt.Errorf("wg show public-key failed: %w", err)
	}
	listenPortOut, err := m.runner.Run(ctx, "", "wg", "show", iface, "listen-port")
	if err != nil {
		return nil, fmt.Errorf("wg show listen-port failed: %w", err)
	}
	endpointsOut, err := m.runner.Run(ctx, "", "wg", "show", iface, "endpoints")
	if err != nil {
		return nil, fmt.Errorf("wg show endpoints failed: %w", err)
	}
	allowedIPsOut, err := m.runner.Run(ctx, "", "wg", "show", iface, "allowed-ips")
	if err != nil {
		return nil, fmt.Errorf("wg show allowed-ips failed: %w", err)
	}
	handshakesOut, err := m.runner.Run(ctx, "", "wg", "show", iface, "latest-handshakes")
	if err != nil {
		return nil, fmt.Errorf("wg show latest-handshakes failed: %w", err)
	}
	transferOut, err := m.runner.Run(ctx, "", "wg", "show", iface, "transfer")
	if err != nil {
		return nil, fmt.Errorf("wg show transfer failed: %w", err)
	}

	return ParseWGShowStatus(
		iface,
		pubKeyOut,
		listenPortOut,
		endpointsOut,
		allowedIPsOut,
		handshakesOut,
		transferOut,
		uptime,
		m.nowFn(),
	), nil
}

// Teardown removes wg0 cleanly on container shutdown.
func (m *Manager) Teardown(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.configured {
		_, _ = m.runner.Run(ctx, "", "ip", "link", "delete", "dev", m.iface)
		m.configured = false
		m.subnet = netip.Prefix{}
		m.serverIP = netip.Addr{}
		m.publicKey = ""
		m.listenPort = 0
		m.peerPrefixes = make(map[string][]netip.Prefix)
	}
}

// ParseWGShowStatus combines the secret-free outputs of `wg show <iface>` subcommands
// (public-key, listen-port, endpoints, allowed-ips, latest-handshakes, transfer) into a ServerStatusResponse.
func ParseWGShowStatus(
	iface, pubKeyOut, listenPortOut, endpointsOut, allowedIPsOut, handshakesOut, transferOut string,
	uptimeSeconds int64,
	now time.Time,
) *api.ServerStatusResponse {
	resp := &api.ServerStatusResponse{
		Configured:    true,
		Interface:     iface,
		PublicKey:     strings.TrimSpace(pubKeyOut),
		UptimeSeconds: uptimeSeconds,
		Peers:         []api.PeerStatus{},
	}
	if port, err := strconv.Atoi(strings.TrimSpace(listenPortOut)); err == nil && port > 0 {
		resp.ListenPort = port
	}

	order := make([]string, 0)
	peersByKey := make(map[string]*api.PeerStatus)
	ensurePeer := func(pk string) *api.PeerStatus {
		if p, ok := peersByKey[pk]; ok {
			return p
		}
		p := &api.PeerStatus{PublicKey: pk}
		peersByKey[pk] = p
		order = append(order, pk)
		return p
	}

	for _, rawLine := range strings.Split(strings.TrimSpace(endpointsOut), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 2 {
			continue
		}
		pk := strings.TrimSpace(cols[0])
		if pk == "" {
			continue
		}
		p := ensurePeer(pk)
		ep := strings.TrimSpace(cols[1])
		if ep != "" && ep != "(none)" {
			p.Endpoint = ep
		}
	}

	for _, rawLine := range strings.Split(strings.TrimSpace(allowedIPsOut), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 2 {
			continue
		}
		pk := strings.TrimSpace(cols[0])
		if pk == "" {
			continue
		}
		p := ensurePeer(pk)
		rawAllowed := strings.TrimSpace(cols[1])
		if rawAllowed != "" && rawAllowed != "(none)" {
			fields := strings.FieldsFunc(rawAllowed, func(r rune) bool {
				return r == ' ' || r == ',' || r == '\t'
			})
			for _, f := range fields {
				if s := strings.TrimSpace(f); s != "" {
					p.AllowedIPs = append(p.AllowedIPs, s)
				}
			}
		}
	}

	for _, rawLine := range strings.Split(strings.TrimSpace(handshakesOut), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 2 {
			continue
		}
		pk := strings.TrimSpace(cols[0])
		if pk == "" {
			continue
		}
		p := ensurePeer(pk)
		if hsEpoch, err := strconv.ParseInt(strings.TrimSpace(cols[1]), 10, 64); err == nil && hsEpoch > 0 {
			ts := time.Unix(hsEpoch, 0).UTC()
			p.LastHandshakeAt = &ts
			age := int64(now.Sub(ts).Seconds())
			if age < 0 {
				age = 0
			}
			p.HandshakeAgeSeconds = &age
			if now.Sub(ts) <= connectedHandshakeThreshold {
				p.Connected = true
			}
		}
	}

	for _, rawLine := range strings.Split(strings.TrimSpace(transferOut), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 3 {
			continue
		}
		pk := strings.TrimSpace(cols[0])
		if pk == "" {
			continue
		}
		p := ensurePeer(pk)
		rx, _ := strconv.ParseUint(strings.TrimSpace(cols[1]), 10, 64)
		tx, _ := strconv.ParseUint(strings.TrimSpace(cols[2]), 10, 64)
		p.RxBytes = rx
		p.TxBytes = tx
		resp.RxBytes += rx
		resp.TxBytes += tx
	}

	for _, pk := range order {
		resp.Peers = append(resp.Peers, *peersByKey[pk])
	}
	return resp
}
