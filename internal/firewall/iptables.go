// Package firewall builds atomic, fail-closed iptables and ip6tables rulesets for WireGate containers.
package firewall

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

var validIfaceRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

// ValidateInterfaceName verifies that iface is a safe Linux network interface name.
func ValidateInterfaceName(iface string) error {
	if !validIfaceRe.MatchString(iface) || iface == "." || iface == ".." {
		return fmt.Errorf("invalid network interface name %q", iface)
	}
	return nil
}

// ValidateOrchestratorIP verifies that raw (when non-empty) is a plain IPv4 address (no CIDR suffix or IPv6).
func ValidateOrchestratorIP(raw string) (string, error) {
	ipStr := strings.TrimSpace(raw)
	if ipStr == "" {
		return "", nil
	}
	addr, err := netip.ParseAddr(ipStr)
	if err != nil || !addr.Is4() || addr.IsUnspecified() {
		return "", fmt.Errorf("invalid WG_ORCHESTRATOR_IP %q: must be a specific IPv4 address without CIDR suffix", raw)
	}
	return addr.String(), nil
}

func usersSubnetCIDR(subnet16 netip.Prefix) string {
	b := subnet16.Masked().Addr().As4()
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{b[0], b[1], 0, 0}), 24).String()
}

func formatAgentInputRule(ethIface, orchestratorIP string, agentPort int) (string, error) {
	validIP, err := ValidateOrchestratorIP(orchestratorIP)
	if err != nil {
		return "", err
	}
	if validIP != "" {
		return fmt.Sprintf("-A INPUT -i %s -s %s/32 -p tcp --dport %d -j ACCEPT\n", ethIface, validIP, agentPort), nil
	}
	return fmt.Sprintf("-A INPUT -i %s -p tcp --dport %d -j ACCEPT\n", ethIface, agentPort), nil
}

// BuildBootstrapIPTablesRestore returns a fail-closed IPv4 filter ruleset applied at startup
// before the control server listens or wg0 is created.
func BuildBootstrapIPTablesRestore(agentPort int, ethIface, orchestratorIP string) (string, error) {
	if agentPort < 1 || agentPort > 65535 {
		return "", fmt.Errorf("invalid agent port %d: must be between 1 and 65535", agentPort)
	}
	if ethIface == "" {
		ethIface = "eth0"
	}
	if err := ValidateInterfaceName(ethIface); err != nil {
		return "", err
	}
	agentRule, err := formatAgentInputRule(ethIface, orchestratorIP, agentPort)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("*filter\n")
	b.WriteString(":INPUT DROP [0:0]\n")
	b.WriteString(":FORWARD DROP [0:0]\n")
	b.WriteString(":OUTPUT ACCEPT [0:0]\n")
	b.WriteString("-A INPUT -i lo -j ACCEPT\n")
	b.WriteString("-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n")
	b.WriteString(agentRule)
	b.WriteString("COMMIT\n")
	return b.String(), nil
}

// BuildIP6TablesDropRestore returns a fail-closed IPv6 filter ruleset (WireGate VPNs are IPv4-only).
func BuildIP6TablesDropRestore() string {
	var b strings.Builder
	b.WriteString("*filter\n")
	b.WriteString(":INPUT DROP [0:0]\n")
	b.WriteString(":FORWARD DROP [0:0]\n")
	b.WriteString(":OUTPUT ACCEPT [0:0]\n")
	b.WriteString("-A INPUT -i lo -j ACCEPT\n")
	b.WriteString("-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n")
	b.WriteString("COMMIT\n")
	return b.String()
}

// BuildIPTablesRestore generates an atomic iptables-restore ruleset for a managed WireGuard container.
// Emits *filter BEFORE *mangle so isolation policies are loaded even if TCPMSS clamping were unavailable.
// Enforces:
//   - INPUT: loopback, established, WireGuard UDP on eth0, WireGate control API (:9100) strictly on eth0,
//     optional ICMP echo to server wg0 IP from .0.0/24 only (all TCP/UDP from wg0 DROPPED).
//   - FORWARD (default DROP):
//     wg0 <-> eth0 is strictly forbidden (no container/host network breakout);
//     ESTABLISHED,RELATED within wg0 <-> wg0 permitted for return traffic;
//     .0.0/24 <-> .0.0/24 DROPPED (no user-to-user or user-to-relay lateral access);
//     .0.0/24 -> <subnet16> ACCEPTED (users/relay -> management & site routers);
//     all other NEW connections (site <-> site, site/management -> .0.0/24) DROPPED.
//   - MANGLE: TCP MSS clamping on wg0 for 4G/LTE & PPPoE links.
func BuildIPTablesRestore(subnetCIDR string, wgListenPort, agentPort int, wgIface, ethIface, orchestratorIP string) (string, error) {
	pfx, err := netip.ParsePrefix(strings.TrimSpace(subnetCIDR))
	if err != nil || !pfx.Addr().Is4() || pfx.Bits() != 16 {
		return "", fmt.Errorf("invalid /16 subnet CIDR %q", subnetCIDR)
	}
	masked := pfx.Masked()
	if wgListenPort < 1 || wgListenPort > 65535 {
		return "", fmt.Errorf("invalid wgListenPort %d: must be between 1 and 65535", wgListenPort)
	}
	if agentPort < 1 || agentPort > 65535 {
		return "", fmt.Errorf("invalid agentPort %d: must be between 1 and 65535", agentPort)
	}
	if wgIface == "" {
		wgIface = "wg0"
	}
	if ethIface == "" {
		ethIface = "eth0"
	}
	if err := ValidateInterfaceName(wgIface); err != nil {
		return "", err
	}
	if err := ValidateInterfaceName(ethIface); err != nil {
		return "", err
	}
	agentRule, err := formatAgentInputRule(ethIface, orchestratorIP, agentPort)
	if err != nil {
		return "", err
	}

	usersCIDR := usersSubnetCIDR(masked)

	var b strings.Builder
	b.WriteString("*filter\n")
	b.WriteString(":INPUT DROP [0:0]\n")
	b.WriteString(":FORWARD DROP [0:0]\n")
	b.WriteString(":OUTPUT ACCEPT [0:0]\n")
	// INPUT rules
	b.WriteString("-A INPUT -i lo -j ACCEPT\n")
	b.WriteString("-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n")
	fmt.Fprintf(&b, "-A INPUT -i %s -p udp --dport %d -j ACCEPT\n", ethIface, wgListenPort)
	b.WriteString(agentRule)
	fmt.Fprintf(&b, "-A INPUT -i %s -s %s -p icmp --icmp-type echo-request -j ACCEPT\n", wgIface, usersCIDR)
	// FORWARD rules (strictly wg0 <-> wg0; wg0 <-> eth0 hits DROP policy)
	fmt.Fprintf(&b, "-A FORWARD -i %s -o %s -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n", wgIface, wgIface)
	// Block client-to-client & user-to-relay inside .0.0/24
	fmt.Fprintf(&b, "-A FORWARD -i %s -o %s -s %s -d %s -j DROP\n", wgIface, wgIface, usersCIDR, usersCIDR)
	// Allow .0.0/24 (users, admin, relay) -> management (.1.0/24) & site (.2.0+) routers
	fmt.Fprintf(&b, "-A FORWARD -i %s -o %s -s %s -d %s -j ACCEPT\n", wgIface, wgIface, usersCIDR, masked.String())
	b.WriteString("COMMIT\n")

	b.WriteString("*mangle\n")
	b.WriteString(":PREROUTING ACCEPT [0:0]\n")
	b.WriteString(":INPUT ACCEPT [0:0]\n")
	b.WriteString(":FORWARD ACCEPT [0:0]\n")
	b.WriteString(":OUTPUT ACCEPT [0:0]\n")
	b.WriteString(":POSTROUTING ACCEPT [0:0]\n")
	fmt.Fprintf(&b, "-A FORWARD -o %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu\n", wgIface)
	b.WriteString("COMMIT\n")
	return b.String(), nil
}
