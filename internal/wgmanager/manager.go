package wgmanager

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SzomorXVigyor/WireGate/internal/api"
	"github.com/SzomorXVigyor/WireGate/internal/firewall"
)

const connectedHandshakeThreshold = 180 * time.Second

// CommandRunner abstracts exec.CommandContext for deterministic unit testing.
type CommandRunner interface {
	Run(ctx context.Context, stdin string, name string, args ...string) (string, error)
}

type OSRunner struct{}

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
	publicKey      string
	listenPort     int
	nowFn          func() time.Time
}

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
	if agentPort <= 0 {
		agentPort = 9100
	}
	return &Manager{
		runner:    runner,
		iface:     iface,
		ethIface:  ethIface,
		agentPort: agentPort,
		startedAt: time.Now().UTC(),
		nowFn:     func() time.Time { return time.Now().UTC() },
	}
}

// SetOrchestratorIP restricts HTTP control INPUT rules strictly to the orchestrator's IPv4 address on eth0.
func (m *Manager) SetOrchestratorIP(ip string) {
	m.mu.Lock()
	m.orchestratorIP = strings.TrimSpace(ip)
	m.mu.Unlock()
}

// ApplyBootstrapFirewall loads fail-closed default DROP policies for IPv4 (and best-effort IPv6)
// at container startup before the HTTP server listens or wg0 is created.
func (m *Manager) ApplyBootstrapFirewall(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	v4 := firewall.BuildBootstrapIPTablesRestore(m.agentPort, m.ethIface, m.orchestratorIP)
	if _, err := m.runner.Run(ctx, v4, "iptables-restore"); err != nil {
		return fmt.Errorf("apply bootstrap iptables-restore: %w", err)
	}
	v6 := firewall.BuildIP6TablesDropRestore()
	_, _ = m.runner.Run(ctx, v6, "ip6tables-restore")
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
	for _, p := range req.Peers {
		if err := validatePeerSpec(p, maskedSubnet); err != nil {
			return nil, err
		}
	}
	listenPort := req.ListenPort
	if listenPort < 1 || listenPort > 65535 {
		listenPort = 51820
	}
	mtu := req.MTU
	if mtu < 1280 || mtu > 1420 {
		mtu = 1420
	}

	// 1. Apply atomic iptables L3 isolation rules (*filter before *mangle) and IPv6 DROP
	// BEFORE creating/raising wg0 or adding peers so traffic is never forwarded unprotected.
	rules, err := firewall.BuildIPTablesRestore(maskedSubnet.String(), req.SystemRelayIP, listenPort, m.agentPort, m.iface, m.ethIface, m.orchestratorIP)
	if err != nil {
		return nil, api.WrapValidationError(err)
	}
	if _, err := m.runner.Run(ctx, rules, "iptables-restore"); err != nil {
		return nil, fmt.Errorf("apply iptables-restore: %w", err)
	}
	_, _ = m.runner.Run(ctx, firewall.BuildIP6TablesDropRestore(), "ip6tables-restore")

	// If anything fails after modifying wg0 while not previously configured, ensure wg0 stays DOWN.
	wasConfigured := m.configured
	linkTouched := false
	defer func() {
		if retErr != nil && linkTouched && !wasConfigured {
			_, _ = m.runner.Run(context.Background(), "", "ip", "link", "set", "down", "dev", m.iface)
		}
	}()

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

	// 3. Configure server listen port and private key purely via stdin (zero disk writes)
	if _, err := m.runner.Run(ctx, priv+"\n", "wg", "set", m.iface, "listen-port", strconv.Itoa(listenPort), "private-key", "/dev/stdin"); err != nil {
		return nil, fmt.Errorf("set wg private key: %w", err)
	}

	// 4. Reconcile peers in place (remove stale peers, upsert desired peers) without dropping active handshakes
	existingPeersOut, err := m.runner.Run(ctx, "", "wg", "show", m.iface, "peers")
	if err != nil {
		return nil, fmt.Errorf("list existing wg peers: %w", err)
	}
	desiredSet := make(map[string]struct{}, len(req.Peers))
	for _, p := range req.Peers {
		pk := strings.TrimSpace(p.PublicKey)
		if pk != "" {
			desiredSet[pk] = struct{}{}
		}
	}
	for _, line := range strings.Split(existingPeersOut, "\n") {
		pk := strings.TrimSpace(line)
		if pk == "" {
			continue
		}
		if _, keep := desiredSet[pk]; !keep {
			if _, err := m.runner.Run(ctx, "", "wg", "set", m.iface, "peer", pk, "remove"); err != nil {
				return nil, fmt.Errorf("remove stale peer %s: %w", pk, err)
			}
		}
	}
	for _, p := range req.Peers {
		if err := m.applyPeerLocked(ctx, p, maskedSubnet); err != nil {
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
	m.configured = true

	return &api.ConfigureServerResponse{
		Applied:   true,
		Interface: m.iface,
		PublicKey: m.publicKey,
		PeerCount: len(req.Peers),
	}, nil
}

// UpsertPeer live-adds, updates, or atomically replaces a WireGuard peer on kernel wg0.
func (m *Manager) UpsertPeer(ctx context.Context, req api.UpsertPeerRequest) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.configured {
		return fmt.Errorf("vpn server interface %s is not configured yet", m.iface)
	}
	if err := validatePeerSpec(req.Peer, m.subnet); err != nil {
		return err
	}
	replacePK := strings.TrimSpace(req.ReplacePublicKey)
	newPK := strings.TrimSpace(req.Peer.PublicKey)
	if replacePK != "" && replacePK != newPK {
		if err := validateWGKey(replacePK, "replacePublicKey"); err != nil {
			return err
		}
		_, _ = m.runner.Run(ctx, "", "wg", "set", m.iface, "peer", replacePK, "remove")
	}
	return m.applyPeerLocked(ctx, req.Peer, m.subnet)
}

// RemovePeer live-removes a peer public key from kernel wg0.
func (m *Manager) RemovePeer(ctx context.Context, publicKey string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.configured {
		return nil
	}
	pk := strings.TrimSpace(publicKey)
	if err := validateWGKey(pk, "publicKey"); err != nil {
		return err
	}
	_, err := m.runner.Run(ctx, "", "wg", "set", m.iface, "peer", pk, "remove")
	return err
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

func validatePeerSpec(p api.PeerSpec, subnet netip.Prefix) error {
	if err := validateWGKey(p.PublicKey, "peer publicKey"); err != nil {
		return err
	}
	if strings.TrimSpace(p.PresharedKey) != "" {
		if err := validateWGKey(p.PresharedKey, "peer presharedKey"); err != nil {
			return err
		}
	}
	if len(p.AllowedIPs) == 0 {
		return api.NewValidationError("peer requires at least one allowedIp")
	}
	for _, raw := range p.AllowedIPs {
		cp, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !cp.Addr().Is4() {
			return api.ValidationErrorf("invalid IPv4 allowedIp %q", raw)
		}
		if subnet.IsValid() && (cp.Bits() < subnet.Bits() || !subnet.Contains(cp.Masked().Addr())) {
			return api.ValidationErrorf("peer allowedIp %q is outside VPN subnet %s", raw, subnet)
		}
	}
	return nil
}

func (m *Manager) applyPeerLocked(ctx context.Context, p api.PeerSpec, subnet netip.Prefix) error {
	if err := validatePeerSpec(p, subnet); err != nil {
		return err
	}
	pk := strings.TrimSpace(p.PublicKey)
	cleaned := make([]string, 0, len(p.AllowedIPs))
	for _, raw := range p.AllowedIPs {
		cleaned = append(cleaned, strings.TrimSpace(raw))
	}
	allowed := strings.Join(cleaned, ",")
	psk := strings.TrimSpace(p.PresharedKey)
	if psk != "" {
		_, err := m.runner.Run(ctx, psk+"\n", "wg", "set", m.iface, "peer", pk, "preshared-key", "/dev/stdin", "allowed-ips", allowed)
		return err
	}
	_, err := m.runner.Run(ctx, "", "wg", "set", m.iface, "peer", pk, "allowed-ips", allowed)
	return err
}

// GetStatus reads live interface & peer handshake/traffic telemetry via `wg show wg0 dump`.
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

	dump, err := m.runner.Run(ctx, "", "wg", "show", iface, "dump")
	if err != nil {
		return nil, fmt.Errorf("wg dump failed: %w", err)
	}
	resp, err := ParseWGDump(dump, iface, uptime, m.nowFn())
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// Teardown removes wg0 cleanly on container shutdown.
func (m *Manager) Teardown(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.configured {
		_, _ = m.runner.Run(ctx, "", "ip", "link", "delete", "dev", m.iface)
		m.configured = false
	}
}

// ParseWGDump parses the tab-separated output of `wg show <iface> dump`.
// Line 1 (interface): private-key \t public-key \t listen-port \t fwmark
// Line 2+ (peers):    public-key \t preshared-key \t endpoint \t allowed-ips \t latest-handshake \t transfer-rx \t transfer-tx \t persistent-keepalive
func ParseWGDump(dump, iface string, uptimeSeconds int64, now time.Time) (*api.ServerStatusResponse, error) {
	resp := &api.ServerStatusResponse{
		Configured:    true,
		Interface:     iface,
		UptimeSeconds: uptimeSeconds,
		Peers:         []api.PeerStatus{},
	}

	lines := strings.Split(strings.TrimSpace(dump), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		resp.Configured = false
		return resp, nil
	}

	ifaceCols := strings.Split(lines[0], "\t")
	if len(ifaceCols) >= 3 {
		resp.PublicKey = strings.TrimSpace(ifaceCols[1])
		if port, err := strconv.Atoi(strings.TrimSpace(ifaceCols[2])); err == nil {
			resp.ListenPort = port
		}
	}

	for _, rawLine := range lines[1:] {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 7 {
			continue
		}
		ep := strings.TrimSpace(cols[2])
		if ep == "(none)" {
			ep = ""
		}
		var allowed []string
		if rawAllowed := strings.TrimSpace(cols[3]); rawAllowed != "" && rawAllowed != "(none)" {
			for _, a := range strings.Split(rawAllowed, ",") {
				if s := strings.TrimSpace(a); s != "" {
					allowed = append(allowed, s)
				}
			}
		}

		var lastHS *time.Time
		var agePtr *int64
		connected := false
		if hsEpoch, err := strconv.ParseInt(strings.TrimSpace(cols[4]), 10, 64); err == nil && hsEpoch > 0 {
			ts := time.Unix(hsEpoch, 0).UTC()
			lastHS = &ts
			age := int64(now.Sub(ts).Seconds())
			if age < 0 {
				age = 0
			}
			agePtr = &age
			if now.Sub(ts) <= connectedHandshakeThreshold {
				connected = true
			}
		}

		rx, _ := strconv.ParseUint(strings.TrimSpace(cols[5]), 10, 64)
		tx, _ := strconv.ParseUint(strings.TrimSpace(cols[6]), 10, 64)
		resp.RxBytes += rx
		resp.TxBytes += tx

		resp.Peers = append(resp.Peers, api.PeerStatus{
			PublicKey:           strings.TrimSpace(cols[0]),
			Endpoint:            ep,
			AllowedIPs:          allowed,
			LastHandshakeAt:     lastHS,
			HandshakeAgeSeconds: agePtr,
			Connected:           connected,
			RxBytes:             rx,
			TxBytes:             tx,
		})
	}
	return resp, nil
}
