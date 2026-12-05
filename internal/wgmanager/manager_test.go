package wgmanager

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/SzomorXVigyor/WireGate/internal/api"
)

func testWGKey(fill byte) string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = fill + byte(i)
	}
	return base64.StdEncoding.EncodeToString(b)
}

type fakeCmd struct {
	name  string
	args  []string
	stdin string
}

type fakeRunner struct {
	cmds          []fakeCmd
	peersOut      string
	pubKeyOut     string
	listenPortOut string
	endpointsOut  string
	allowedIPsOut string
	handshakesOut string
	transferOut   string
	failFn        func(joined string, callIdx int) error
}

func (f *fakeRunner) Run(ctx context.Context, stdin string, name string, args ...string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	callIdx := len(f.cmds)
	f.cmds = append(f.cmds, fakeCmd{name: name, args: args, stdin: stdin})
	joined := name + " " + strings.Join(args, " ")
	if f.failFn != nil {
		if err := f.failFn(joined, callIdx); err != nil {
			return "", err
		}
	}
	switch joined {
	case "wg show wg0 peers":
		return f.peersOut, nil
	case "wg show wg0 public-key":
		return f.pubKeyOut + "\n", nil
	case "wg show wg0 listen-port":
		if f.listenPortOut != "" {
			return f.listenPortOut + "\n", nil
		}
		return "51820\n", nil
	case "wg show wg0 endpoints":
		return f.endpointsOut, nil
	case "wg show wg0 allowed-ips":
		return f.allowedIPsOut, nil
	case "wg show wg0 latest-handshakes":
		return f.handshakesOut, nil
	case "wg show wg0 transfer":
		return f.transferOut, nil
	default:
		return "", nil
	}
}

func TestSetOrchestratorIPValidation(t *testing.T) {
	mgr := NewManager(&fakeRunner{}, "wg0", "eth0", 9100)
	if err := mgr.SetOrchestratorIP("172.30.252.2/32"); err == nil {
		t.Fatal("expected error for CIDR orchestrator IP")
	}
	if err := mgr.SetOrchestratorIP("::1"); err == nil {
		t.Fatal("expected error for IPv6 orchestrator IP")
	}
	if err := mgr.SetOrchestratorIP("172.30.252.2"); err != nil {
		t.Fatalf("expected valid IPv4 orchestrator IP to succeed, got: %v", err)
	}
}

func TestManagerConfigureAndPeerLifecycle(t *testing.T) {
	serverPriv := testWGKey(1)
	serverPub := testWGKey(2)
	relayPub := testWGKey(3)
	relayPSK := testWGKey(4)
	stalePub := testWGKey(5)

	fr := &fakeRunner{
		peersOut:  stalePub + "\n",
		pubKeyOut: serverPub,
	}
	mgr := NewManager(fr, "wg0", "eth0", 9100)

	// Pre-configure mutations must return ErrNotConfigured (409 Conflict), not 500 or 204.
	if err := mgr.UpsertPeer(context.Background(), api.UpsertPeerRequest{
		Peer: api.PeerSpec{PublicKey: relayPub, AllowedIPs: []string{"172.22.0.2/32"}},
	}); !api.IsNotConfiguredError(err) {
		t.Fatalf("expected ErrNotConfigured on pre-configure UpsertPeer, got: %v", err)
	}
	if err := mgr.RemovePeer(context.Background(), relayPub); !api.IsNotConfiguredError(err) {
		t.Fatalf("expected ErrNotConfigured on pre-configure RemovePeer, got: %v", err)
	}

	resp, err := mgr.ConfigureServer(context.Background(), api.ConfigureServerRequest{
		PrivateKey:    serverPriv,
		ListenPort:    51820,
		SubnetCIDR:    "172.22.0.0/16",
		ServerIP:      "172.22.0.1",
		SystemRelayIP: "172.22.0.2",
		MTU:           1420,
		Peers: []api.PeerSpec{
			{PublicKey: relayPub, PresharedKey: relayPSK, AllowedIPs: []string{"172.22.0.2/32"}},
		},
	})
	if err != nil {
		t.Fatalf("ConfigureServer failed: %v", err)
	}
	if !resp.Applied || resp.PublicKey != serverPub || resp.PeerCount != 1 {
		t.Fatalf("unexpected configure response: %+v", resp)
	}

	// Verify stale peer was removed, private key + PSK were piped via stdin (never in args),
	// and firewall rules were applied BEFORE raising wg0 up or configuring peers.
	var sawRemoveStale, sawPrivStdin, sawPSKStdin, sawIPTables bool
	iptablesIdx, wgSetIdx, linkUpIdx := -1, -1, -1
	for i, c := range fr.cmds {
		argStr := strings.Join(c.args, " ")
		if strings.Contains(argStr, serverPriv) || strings.Contains(argStr, relayPSK) {
			t.Fatalf("secret leaked into command arguments: %s %s", c.name, argStr)
		}
		if c.name == "wg" && strings.Contains(argStr, stalePub+" remove") {
			sawRemoveStale = true
		}
		if c.name == "wg" && strings.Contains(argStr, "private-key /dev/stdin") && strings.TrimSpace(c.stdin) == serverPriv {
			sawPrivStdin = true
			if wgSetIdx == -1 {
				wgSetIdx = i
			}
		}
		if c.name == "wg" && strings.Contains(argStr, "preshared-key /dev/stdin") && strings.TrimSpace(c.stdin) == relayPSK {
			sawPSKStdin = true
		}
		if c.name == "iptables-restore" && strings.Contains(c.stdin, ":FORWARD DROP") {
			sawIPTables = true
			if iptablesIdx == -1 {
				iptablesIdx = i
			}
		}
		if c.name == "ip" && strings.Contains(argStr, "link set") && strings.Contains(argStr, " up ") {
			linkUpIdx = i
		}
	}
	if !sawRemoveStale || !sawPrivStdin || !sawPSKStdin || !sawIPTables {
		t.Fatalf("missing expected operations: removeStale=%v privStdin=%v pskStdin=%v iptables=%v",
			sawRemoveStale, sawPrivStdin, sawPSKStdin, sawIPTables)
	}
	if iptablesIdx == -1 || wgSetIdx == -1 || linkUpIdx == -1 || !(iptablesIdx < wgSetIdx && wgSetIdx < linkUpIdx) {
		t.Fatalf("invalid fail-closed ordering: iptablesIdx=%d wgSetIdx=%d linkUpIdx=%d", iptablesIdx, wgSetIdx, linkUpIdx)
	}

	// Verify invalid AllowedIPs (catch-all, out-of-subnet, /16, /23, serverIp, .0.0/24 containing serverIp, overlapping existing peer) are rejected.
	invalidCases := []struct {
		name string
		peer api.PeerSpec
	}{
		{"catch-all", api.PeerSpec{PublicKey: testWGKey(6), AllowedIPs: []string{"0.0.0.0/0"}}},
		{"out-of-subnet", api.PeerSpec{PublicKey: testWGKey(6), AllowedIPs: []string{"10.0.0.1/32"}}},
		{"whole-16", api.PeerSpec{PublicKey: testWGKey(6), AllowedIPs: []string{"172.22.0.0/16"}}},
		{"broader-than-24", api.PeerSpec{PublicKey: testWGKey(6), AllowedIPs: []string{"172.22.2.0/23"}}},
		{"server-ip", api.PeerSpec{PublicKey: testWGKey(6), AllowedIPs: []string{"172.22.0.1/32"}}},
		{"users-24-contains-server-ip", api.PeerSpec{PublicKey: testWGKey(6), AllowedIPs: []string{"172.22.0.0/24"}}},
		{"overlap-existing-peer", api.PeerSpec{PublicKey: testWGKey(6), AllowedIPs: []string{"172.22.0.2/32"}}},
		{"malformed-key", api.PeerSpec{PublicKey: "not-a-valid-wg-key", AllowedIPs: []string{"172.22.0.10/32"}}},
	}
	for _, tc := range invalidCases {
		if err := mgr.UpsertPeer(context.Background(), api.UpsertPeerRequest{Peer: tc.peer}); !api.IsValidationError(err) {
			t.Fatalf("%s: expected validation error, got: %v", tc.name, err)
		}
	}

	// A /24 in .2.0/24 (not overlapping serverIp or existing peers) must succeed.
	sitePeer := testWGKey(7)
	if err := mgr.UpsertPeer(context.Background(), api.UpsertPeerRequest{
		Peer: api.PeerSpec{PublicKey: sitePeer, AllowedIPs: []string{"172.22.2.0/24"}},
	}); err != nil {
		t.Fatalf("expected valid /24 site peer to succeed, got: %v", err)
	}
	// Another peer claiming an IP inside that /24 must be rejected as overlapping.
	if err := mgr.UpsertPeer(context.Background(), api.UpsertPeerRequest{
		Peer: api.PeerSpec{PublicKey: testWGKey(8), AllowedIPs: []string{"172.22.2.5/32"}},
	}); !api.IsValidationError(err) {
		t.Fatalf("expected validation error for peer overlapping /24 site peer, got: %v", err)
	}
}

func TestConfigureRejectsInvalidPortMTUAndOverlappingPeers(t *testing.T) {
	mgr := NewManager(&fakeRunner{pubKeyOut: testWGKey(2)}, "wg0", "eth0", 9100)
	baseReq := func() api.ConfigureServerRequest {
		return api.ConfigureServerRequest{
			PrivateKey: testWGKey(1),
			ListenPort: 51820,
			SubnetCIDR: "172.22.0.0/16",
			ServerIP:   "172.22.0.1",
			MTU:        1420,
		}
	}

	req := baseReq()
	req.ListenPort = 70000
	if _, err := mgr.ConfigureServer(context.Background(), req); !api.IsValidationError(err) {
		t.Fatalf("expected validation error for listenPort=70000, got: %v", err)
	}

	req = baseReq()
	req.MTU = 1500
	if _, err := mgr.ConfigureServer(context.Background(), req); !api.IsValidationError(err) {
		t.Fatalf("expected validation error for mtu=1500, got: %v", err)
	}

	req = baseReq()
	req.Peers = []api.PeerSpec{
		{PublicKey: testWGKey(10), AllowedIPs: []string{"172.22.2.0/24"}},
		{PublicKey: testWGKey(11), AllowedIPs: []string{"172.22.2.10/32"}},
	}
	if _, err := mgr.ConfigureServer(context.Background(), req); !api.IsValidationError(err) {
		t.Fatalf("expected validation error for overlapping peers in ConfigureServer, got: %v", err)
	}

	// Omitted (0) listenPort and MTU must use defaults (51820 / 1420).
	req = baseReq()
	req.ListenPort = 0
	req.MTU = 0
	if _, err := mgr.ConfigureServer(context.Background(), req); err != nil {
		t.Fatalf("expected zero listenPort/mtu defaults to succeed, got: %v", err)
	}
}

func TestAtomicKeyRotationOrderAndErrors(t *testing.T) {
	oldKey := testWGKey(10)
	newKey := testWGKey(11)

	fr := &fakeRunner{pubKeyOut: testWGKey(2)}
	mgr := NewManager(fr, "wg0", "eth0", 9100)
	if _, err := mgr.ConfigureServer(context.Background(), api.ConfigureServerRequest{
		PrivateKey: testWGKey(1),
		SubnetCIDR: "172.22.0.0/16",
		ServerIP:   "172.22.0.1",
		Peers:      []api.PeerSpec{{PublicKey: oldKey, AllowedIPs: []string{"172.22.0.10/32"}}},
	}); err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}

	// 1. If adding the new peer fails, old peer must NOT be removed.
	fr.cmds = nil
	fr.failFn = func(joined string, _ int) error {
		if strings.Contains(joined, newKey) {
			return errors.New("simulated add failure")
		}
		return nil
	}
	if err := mgr.UpsertPeer(context.Background(), api.UpsertPeerRequest{
		ReplacePublicKey: oldKey,
		Peer:             api.PeerSpec{PublicKey: newKey, AllowedIPs: []string{"172.22.0.10/32"}},
	}); err == nil {
		t.Fatal("expected rotation to fail when adding new key fails")
	}
	for _, c := range fr.cmds {
		if strings.Contains(strings.Join(c.args, " "), oldKey+" remove") {
			t.Fatal("old key was removed even though adding new key failed")
		}
	}

	// 2. If removing the old peer fails, error must be returned (not discarded).
	fr.cmds = nil
	fr.failFn = func(joined string, _ int) error {
		if strings.Contains(joined, oldKey+" remove") {
			return errors.New("simulated revoke failure")
		}
		return nil
	}
	if err := mgr.UpsertPeer(context.Background(), api.UpsertPeerRequest{
		ReplacePublicKey: oldKey,
		Peer:             api.PeerSpec{PublicKey: newKey, AllowedIPs: []string{"172.22.0.10/32"}},
	}); err == nil {
		t.Fatal("expected rotation to return error when revoking old key fails")
	}

	// 3. Successful rotation adds new key BEFORE removing old key.
	fr.cmds = nil
	fr.failFn = nil
	thirdKey := testWGKey(12)
	if err := mgr.UpsertPeer(context.Background(), api.UpsertPeerRequest{
		ReplacePublicKey: newKey,
		Peer:             api.PeerSpec{PublicKey: thirdKey, AllowedIPs: []string{"172.22.0.10/32"}},
	}); err != nil {
		t.Fatalf("successful rotation failed: %v", err)
	}
	addIdx, remIdx := -1, -1
	for i, c := range fr.cmds {
		args := strings.Join(c.args, " ")
		if strings.Contains(args, thirdKey) && strings.Contains(args, "allowed-ips") {
			addIdx = i
		}
		if strings.Contains(args, newKey+" remove") {
			remIdx = i
		}
	}
	if addIdx == -1 || remIdx == -1 || addIdx >= remIdx {
		t.Fatalf("expected new key added before old key removed; addIdx=%d remIdx=%d", addIdx, remIdx)
	}
}

func TestReconfigureSubnetChangeDeletesOldAddressAndRollbackOnFailure(t *testing.T) {
	fr := &fakeRunner{pubKeyOut: testWGKey(2)}
	mgr := NewManager(fr, "wg0", "eth0", 9100)

	// Initial configure on 172.22.0.1/16.
	if _, err := mgr.ConfigureServer(context.Background(), api.ConfigureServerRequest{
		PrivateKey: testWGKey(1),
		SubnetCIDR: "172.22.0.0/16",
		ServerIP:   "172.22.0.1",
	}); err != nil {
		t.Fatalf("initial configure: %v", err)
	}

	// Reconfigure to 172.23.0.1/16 must remove 172.22.0.1/16 from wg0.
	fr.cmds = nil
	if _, err := mgr.ConfigureServer(context.Background(), api.ConfigureServerRequest{
		PrivateKey: testWGKey(1),
		SubnetCIDR: "172.23.0.0/16",
		ServerIP:   "172.23.0.1",
	}); err != nil {
		t.Fatalf("subnet change reconfigure: %v", err)
	}
	var sawAddNew, sawDelOld bool
	for _, c := range fr.cmds {
		args := strings.Join(c.args, " ")
		if c.name == "ip" && args == "address replace 172.23.0.1/16 dev wg0" {
			sawAddNew = true
		}
		if c.name == "ip" && args == "address del 172.22.0.1/16 dev wg0" {
			sawDelOld = true
		}
	}
	if !sawAddNew || !sawDelOld {
		t.Fatalf("expected new address replaced and old address deleted: addNew=%v delOld=%v", sawAddNew, sawDelOld)
	}

	// Partial failure during reconfigure (after mutating kernel state) must invalidate configured state
	// so subsequent UpsertPeer cannot validate against stale subnet/state.
	fr.cmds = nil
	badPeer := testWGKey(20)
	fr.failFn = func(joined string, _ int) error {
		if strings.Contains(joined, badPeer) {
			return errors.New("simulated peer apply failure")
		}
		return nil
	}
	if _, err := mgr.ConfigureServer(context.Background(), api.ConfigureServerRequest{
		PrivateKey: testWGKey(1),
		SubnetCIDR: "172.24.0.0/16",
		ServerIP:   "172.24.0.1",
		Peers:      []api.PeerSpec{{PublicKey: badPeer, AllowedIPs: []string{"172.24.0.10/32"}}},
	}); err == nil {
		t.Fatal("expected partial reconfigure to fail")
	}
	fr.failFn = nil

	st, err := mgr.GetStatus(context.Background())
	if err != nil {
		t.Fatalf("GetStatus after failed reconfigure: %v", err)
	}
	if st.Configured {
		t.Fatal("expected configured=false after partial reconfigure failure")
	}
	if err := mgr.UpsertPeer(context.Background(), api.UpsertPeerRequest{
		Peer: api.PeerSpec{PublicKey: testWGKey(21), AllowedIPs: []string{"172.23.0.10/32"}},
	}); !api.IsNotConfiguredError(err) {
		t.Fatalf("expected ErrNotConfigured after partial reconfigure failure, got: %v", err)
	}
}

func TestGetStatusDoesNotRunWGDumpAndParsesTelemetry(t *testing.T) {
	now := time.Unix(1700000100, 0).UTC()
	fr := &fakeRunner{
		pubKeyOut:     "SRV_PUB",
		listenPortOut: "51820",
		endpointsOut:  "PEER_ONLINE\t1.2.3.4:55555\nPEER_OFFLINE\t(none)\n",
		allowedIPsOut: "PEER_ONLINE\t172.22.2.1/32 172.22.2.0/24\nPEER_OFFLINE\t172.22.0.10/32\n",
		handshakesOut: "PEER_ONLINE\t1700000050\nPEER_OFFLINE\t0\n",
		transferOut:   "PEER_ONLINE\t1200\t3400\nPEER_OFFLINE\t0\t0\n",
	}
	mgr := NewManager(fr, "wg0", "eth0", 9100)
	mgr.nowFn = func() time.Time { return now }
	mgr.startedAt = now.Add(-42 * time.Second)

	if _, err := mgr.ConfigureServer(context.Background(), api.ConfigureServerRequest{
		PrivateKey: testWGKey(1),
		SubnetCIDR: "172.22.0.0/16",
		ServerIP:   "172.22.0.1",
	}); err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}
	fr.cmds = nil

	st, err := mgr.GetStatus(context.Background())
	if err != nil {
		t.Fatalf("GetStatus failed: %v", err)
	}
	for _, c := range fr.cmds {
		if c.name == "wg" && strings.Contains(strings.Join(c.args, " "), "dump") {
			t.Fatalf("GetStatus must not invoke `wg show dump` (leaks private/preshared keys into memory)")
		}
	}
	if !st.Configured || st.PublicKey != "SRV_PUB" || st.ListenPort != 51820 || st.UptimeSeconds != 42 {
		t.Fatalf("unexpected status header: %+v", st)
	}
	if st.RxBytes != 1200 || st.TxBytes != 3400 || len(st.Peers) != 2 {
		t.Fatalf("unexpected aggregate/peers: %+v", st)
	}
	if !st.Peers[0].Connected || *st.Peers[0].HandshakeAgeSeconds != 50 || st.Peers[0].Endpoint != "1.2.3.4:55555" || len(st.Peers[0].AllowedIPs) != 2 {
		t.Fatalf("unexpected online peer: %+v", st.Peers[0])
	}
	if st.Peers[1].Connected || st.Peers[1].HandshakeAgeSeconds != nil || st.Peers[1].Endpoint != "" {
		t.Fatalf("unexpected offline peer: %+v", st.Peers[1])
	}
}
