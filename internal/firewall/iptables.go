package firewall

import (
	"fmt"
	"net/netip"
	"strings"
)

func usersSubnetCIDR(subnet16 netip.Prefix) string {
	b := subnet16.Masked().Addr().As4()
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{b[0], b[1], 0, 0}), 24).String()
}

func formatAgentInputRule(ethIface, orchestratorIP string, agentPort int) string {
	ipStr := strings.TrimSpace(orchestratorIP)
	if ipStr != "" {
		if addr, err := netip.ParseAddr(ipStr); err == nil && addr.Is4() {
			return fmt.Sprintf("-A INPUT -i %s -s %s/32 -p tcp --dport %d -j ACCEPT\n", ethIface, addr.String(), agentPort)
		}
	}
	return fmt.Sprintf("-A INPUT -i %s -p tcp --dport %d -j ACCEPT\n", ethIface, agentPort)
}

// BuildBootstrapIPTablesRestore returns a fail-closed IPv4 filter ruleset applied at startup
// before the control server listens or wg0 is created.
func BuildBootstrapIPTablesRestore(agentPort int, ethIface, orchestratorIP string) string {
	if agentPort < 1 || agentPort > 65535 {
		agentPort = 9100
	}
	if ethIface == "" {
		ethIface = "eth0"
	}
	var b strings.Builder
	b.WriteString("*filter\n")
	b.WriteString(":INPUT DROP [0:0]\n")
	b.WriteString(":FORWARD DROP [0:0]\n")
	b.WriteString(":OUTPUT ACCEPT [0:0]\n")
	b.WriteString("-A INPUT -i lo -j ACCEPT\n")
	b.WriteString("-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n")
	b.WriteString(formatAgentInputRule(ethIface, orchestratorIP, agentPort))
	b.WriteString("COMMIT\n")
	return b.String()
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
//     * wg0 <-> eth0 is strictly forbidden (no container/host network breakout).
//     * ESTABLISHED,RELATED within wg0 <-> wg0 permitted for return traffic.
//     * .0.0/24 <-> .0.0/24 DROPPED (no user-to-user or user-to-relay lateral access).
//     * .0.0/24 -> <subnet16> ACCEPTED (users/relay -> management & site routers).
//     * All other NEW connections (site <-> site, site/management -> .0.0/24) DROPPED.
//   - MANGLE: TCP MSS clamping on wg0 for 4G/LTE & PPPoE links.
func BuildIPTablesRestore(subnetCIDR, systemRelayIP string, wgListenPort, agentPort int, wgIface, ethIface, orchestratorIP string) (string, error) {
	pfx, err := netip.ParsePrefix(strings.TrimSpace(subnetCIDR))
	if err != nil || !pfx.Addr().Is4() || pfx.Bits() != 16 {
		return "", fmt.Errorf("invalid /16 subnet CIDR %q", subnetCIDR)
	}
	masked := pfx.Masked()
	if relayAddr, err := netip.ParseAddr(strings.TrimSpace(systemRelayIP)); err != nil || !relayAddr.Is4() || !masked.Contains(relayAddr) {
		return "", fmt.Errorf("invalid systemRelayIP %q for subnet %s", systemRelayIP, masked)
	}
	if wgListenPort < 1 || wgListenPort > 65535 {
		wgListenPort = 51820
	}
	if agentPort < 1 || agentPort > 65535 {
		agentPort = 9100
	}
	if wgIface == "" {
		wgIface = "wg0"
	}
	if ethIface == "" {
		ethIface = "eth0"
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
	b.WriteString(formatAgentInputRule(ethIface, orchestratorIP, agentPort))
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
