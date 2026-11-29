package wgmanager

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/SzomorXVigyor/WireGate/internal/api"
	"github.com/SzomorXVigyor/WireGate/internal/firewall"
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
	cmds      []fakeCmd
	peersOut  string
	pubKeyOut string
	dumpOut   string
}

func (f *fakeRunner) Run(_ context.Context, stdin string, name string, args ...string) (string, error) {
	f.cmds = append(f.cmds, fakeCmd{name: name, args: args, stdin: stdin})
	joined := name + " " + strings.Join(args, " ")
	switch {
	case joined == "wg show wg0 peers":
		return f.peersOut, nil
	case joined == "wg show wg0 public-key":
		return f.pubKeyOut + "\n", nil
	case joined == "wg show wg0 dump":
		return f.dumpOut, nil
	default:
		return "", nil
	}
}

func TestBuildIPTablesRestoreIsolation(t *testing.T) {
	rules, err := firewall.BuildIPTablesRestore("172.22.0.0/16", "172.22.0.2", 51820, 9100, "wg0", "eth0", "172.30.252.2")
	if err != nil {
		t.Fatalf("BuildIPTablesRestore failed: %v", err)
	}
	for _, want := range []string{
		"*filter",
		"*mangle",
		"-A FORWARD -o wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		":INPUT DROP [0:0]",
		":FORWARD DROP [0:0]",
		"-A INPUT -i eth0 -p udp --dport 51820 -j ACCEPT",
		"-A INPUT -i eth0 -s 172.30.252.2/32 -p tcp --dport 9100 -j ACCEPT",
		"-A INPUT -i wg0 -s 172.22.0.0/24 -p icmp --icmp-type echo-request -j ACCEPT",
		"-A FORWARD -i wg0 -o wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"-A FORWARD -i wg0 -o wg0 -s 172.22.0.0/24 -d 172.22.0.0/24 -j DROP",
		"-A FORWARD -i wg0 -o wg0 -s 172.22.0.0/24 -d 172.22.0.0/16 -j ACCEPT",
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing expected iptables rule %q:\n%s", want, rules)
		}
	}
	if strings.Contains(rules, "-A INPUT -i eth0 -p tcp --dport 9100 -j ACCEPT") {
		t.Fatalf("unscoped :9100 INPUT rule should not appear when orchestratorIP is set:\n%s", rules)
	}
	if strings.Index(rules, "*filter") >= strings.Index(rules, "*mangle") {
		t.Fatalf("*filter table must appear before *mangle table:\n%s", rules)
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

	// Verify out-of-subnet AllowedIPs and malformed keys are rejected as validation errors.
	if err := mgr.UpsertPeer(context.Background(), api.UpsertPeerRequest{
		Peer: api.PeerSpec{
			PublicKey:  testWGKey(6),
			AllowedIPs: []string{"0.0.0.0/0"},
		},
	}); !api.IsValidationError(err) {
		t.Fatalf("expected validation error for 0.0.0.0/0 AllowedIPs, got: %v", err)
	}
	if err := mgr.UpsertPeer(context.Background(), api.UpsertPeerRequest{
		Peer: api.PeerSpec{
			PublicKey:  testWGKey(6),
			AllowedIPs: []string{"10.0.0.1/32"},
		},
	}); !api.IsValidationError(err) {
		t.Fatalf("expected validation error for out-of-subnet AllowedIPs, got: %v", err)
	}
	if err := mgr.UpsertPeer(context.Background(), api.UpsertPeerRequest{
		Peer: api.PeerSpec{
			PublicKey:  "not-a-valid-wg-key",
			AllowedIPs: []string{"172.22.0.10/32"},
		},
	}); !api.IsValidationError(err) {
		t.Fatalf("expected validation error for malformed public key, got: %v", err)
	}
}

func TestParseWGDump(t *testing.T) {
	now := time.Unix(1700000100, 0).UTC()
	dump := strings.Join([]string{
		"(hidden)\tSRV_PUB\t51820\toff",
		"PEER_ONLINE\t(hidden)\t1.2.3.4:55555\t172.22.2.1/32\t1700000050\t1200\t3400\t25",
		"PEER_OFFLINE\t(none)\t(none)\t172.22.0.10/32\t0\t0\t0\toff",
	}, "\n")

	st, err := ParseWGDump(dump, "wg0", 42, now)
	if err != nil {
		t.Fatalf("ParseWGDump failed: %v", err)
	}
	if !st.Configured || st.PublicKey != "SRV_PUB" || st.ListenPort != 51820 {
		t.Fatalf("unexpected header parse: %+v", st)
	}
	if st.RxBytes != 1200 || st.TxBytes != 3400 || len(st.Peers) != 2 {
		t.Fatalf("unexpected aggregate/peers: %+v", st)
	}
	if !st.Peers[0].Connected || *st.Peers[0].HandshakeAgeSeconds != 50 || st.Peers[0].Endpoint != "1.2.3.4:55555" {
		t.Fatalf("unexpected online peer: %+v", st.Peers[0])
	}
	if st.Peers[1].Connected || st.Peers[1].HandshakeAgeSeconds != nil || st.Peers[1].Endpoint != "" {
		t.Fatalf("unexpected offline peer: %+v", st.Peers[1])
	}
}
