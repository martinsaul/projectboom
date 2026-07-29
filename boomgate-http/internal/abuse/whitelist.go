package abuse

import (
	"net/netip"
	"strings"
)

// reservedPrefixes are address blocks that must never generate an outbound
// abuse report but are not covered by the netip.Addr stdlib classifiers
// (IsPrivate/IsLoopback/IsLinkLocal*/IsMulticast/IsUnspecified). These are
// registered to IANA as special-purpose space, so reporting them mails IANA.
var reservedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1 (documentation)
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2 (documentation)
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3 (documentation)
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved (former class E)
	netip.MustParsePrefix("2001:db8::/32"),   // IPv6 documentation
}

// isInternalIP reports whether ip is an internal, private, or otherwise
// reserved source address that must never generate an outbound abuse report.
// Internal security testing inside our own network resolves (via RDAP) to
// IANA, so without this guard a test scan emails an abuse report to IANA.
//
// Unparseable input fails closed (treated as internal) so a malformed source
// address can never trigger a report.
func isInternalIP(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return true
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsUnspecified() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return true
	}
	for _, p := range reservedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// isIANAEmail reports whether an RDAP abuse contact resolves to IANA, which
// holds the reserved/special-purpose address space. Such reports must be held
// for manual review and never auto-mailed to abuse@iana.org. This is the
// belt-and-suspenders catch for anything isInternalIP does not cover.
func isIANAEmail(email string) bool {
	e := strings.ToLower(strings.TrimSpace(email))
	return strings.HasSuffix(e, "@iana.org") || strings.HasSuffix(e, ".iana.org")
}
