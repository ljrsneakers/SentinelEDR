package response

import "net"

// reservedExtra covers reserved / non-routable CIDRs that net.IP's built-in
// predicates (IsPrivate/IsLoopback/…) do NOT catch. It is parsed once at init.
//
// IMPORTANT: this table and classifyReserved below are a deliberate mirror of
// center/internal/analysis/threatintel/reserved.go. The agent and center are
// separate Go modules, so the definition cannot be imported and must be kept in
// sync by hand. Both sides MUST agree on exactly which addresses are "never sent
// to a provider / never auto-blocked" — any drift reintroduces the self-DoS /
// friendly-fire risk the shared definition exists to prevent.
var reservedExtra = func() []*net.IPNet {
	cidrs := []string{
		"0.0.0.0/8",       // RFC1122 "this host on this network" (exact 0.0.0.0 is caught as unspecified above)
		"100.64.0.0/10",   // RFC6598 carrier-grade NAT (CGNAT)
		"192.0.0.0/24",    // RFC6890 IETF protocol assignments
		"192.0.2.0/24",    // TEST-NET-1 (documentation)
		"198.18.0.0/15",   // RFC2544 benchmarking
		"198.51.100.0/24", // TEST-NET-2 (documentation)
		"203.0.113.0/24",  // TEST-NET-3 (documentation)
		"240.0.0.0/4",     // reserved (former class E)
		"2001:db8::/32",   // IPv6 documentation
		"64:ff9b::/96",    // RFC6052 IPv4/IPv6 translation (NAT64 well-known)
		"100::/64",        // RFC6666 discard-only
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

// classifyReserved reports whether ip is a non-routable / reserved address and,
// if so, a short class label. Auto-response NEVER blocks such an address: under
// NAT / reverse-proxy / bastion topologies the source IP a collector records can
// be the host's own internal gateway, and DROPping it would sever all inbound
// traffic — an attacker-inducible self-DoS. Evaluation runs from the most
// specific built-in predicate to the custom reserved table, matching the center
// classifier this mirrors (see the sync note on reservedExtra).
func classifyReserved(ip net.IP) (string, bool) {
	switch {
	case ip.IsUnspecified():
		return "unspecified", true
	case ip.IsLoopback():
		return "loopback", true
	case ip.IsLinkLocalUnicast(): // 169.254.0.0/16, fe80::/10 (unicast only)
		return "link_local", true
	case ip.IsPrivate(): // RFC1918 + IPv6 ULA (fc00::/7)
		return "private", true
	case ip.IsMulticast(): // 224.0.0.0/4, ff00::/8 (incl. link-local multicast)
		return "multicast", true
	case ip.Equal(net.IPv4bcast): // 255.255.255.255 limited broadcast
		return "broadcast", true
	}
	for _, n := range reservedExtra {
		if n.Contains(ip) {
			return "reserved", true
		}
	}
	return "", false
}
