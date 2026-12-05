package firewall

import (
	"strings"
	"testing"
)

func TestBuildIPTablesRestoreIsolation(t *testing.T) {
	rules, err := BuildIPTablesRestore("172.22.0.0/16", 51820, 9100, "wg0", "eth0", "172.30.252.2")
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

func TestFirewallRejectsBadOrchestratorIPFailClosed(t *testing.T) {
	badIPs := []string{
		"172.30.252.2/32",
		"::1",
		"fe80::1",
		"0.0.0.0",
		"not-an-ip",
		"172.30.252.999",
	}
	for _, bad := range badIPs {
		if rules, err := BuildBootstrapIPTablesRestore(9100, "eth0", bad); err == nil {
			t.Fatalf("BuildBootstrapIPTablesRestore(%q) silently succeeded (fail-open):\n%s", bad, rules)
		}
		if rules, err := BuildIPTablesRestore("172.22.0.0/16", 51820, 9100, "wg0", "eth0", bad); err == nil {
			t.Fatalf("BuildIPTablesRestore(%q) silently succeeded (fail-open):\n%s", bad, rules)
		}
	}

	// Empty orchestratorIP intentionally allows eth0 ingress on agentPort.
	bootRules, err := BuildBootstrapIPTablesRestore(9100, "eth0", "")
	if err != nil {
		t.Fatalf("BuildBootstrapIPTablesRestore with empty orchestratorIP failed: %v", err)
	}
	if !strings.Contains(bootRules, "-A INPUT -i eth0 -p tcp --dport 9100 -j ACCEPT") {
		t.Fatalf("expected unscoped eth0 rule when orchestratorIP is empty:\n%s", bootRules)
	}
}

func TestFirewallRejectsInvalidPortsAndInterfaces(t *testing.T) {
	if _, err := BuildBootstrapIPTablesRestore(70000, "eth0", ""); err == nil {
		t.Fatal("expected error for agentPort > 65535")
	}
	if _, err := BuildBootstrapIPTablesRestore(9100, "eth0\n-A INPUT -j ACCEPT", ""); err == nil {
		t.Fatal("expected error for invalid ethIface")
	}
	if _, err := BuildIPTablesRestore("172.22.0.0/16", 70000, 9100, "wg0", "eth0", ""); err == nil {
		t.Fatal("expected error for wgListenPort > 65535")
	}
	if _, err := BuildIPTablesRestore("172.22.0.0/16", 51820, 9100, "wg 0", "eth0", ""); err == nil {
		t.Fatal("expected error for invalid wgIface")
	}
}
