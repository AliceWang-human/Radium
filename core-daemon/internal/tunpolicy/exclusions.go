// Package tunpolicy is shared by the unprivileged core and the network
// helper. Only canonical internal prefixes can supplement the built-in list.
package tunpolicy

import "net/netip"

const MaxExtra = 8
const MaxExclusions = 11 + MaxExtra

var reserved = []netip.Prefix{
	netip.MustParsePrefix("172.19.0.0/30"), // utun and its DNS peer
	netip.MustParsePrefix("fdfe:dcba:9877::/126"),
	netip.MustParsePrefix("fc00::/18"),           // FakeIP
	netip.MustParsePrefix("fd7a:115c:a1e0::/48"), // Tailscale
}

func Private(p netip.Prefix) bool {
	if !p.IsValid() || p != p.Masked() || p.Addr().Is4In6() || !p.Addr().IsPrivate() {
		return false
	}
	// The entire prefix must be private, including the last address.
	if p.Addr().Is4() {
		min := 16
		switch p.Addr().As4()[0] {
		case 10:
			min = 8
		case 172:
			min = 12
		}
		if p.Bits() < min {
			return false
		}
	} else if p.Bits() < 7 {
		return false
	}
	for _, r := range reserved {
		if p.Overlaps(r) {
			return false
		}
	}
	return true
}

func Allowed(p netip.Prefix) bool {
	switch p.String() {
	case "10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/15",
		"172.18.0.0/16", "172.20.0.0/14", "172.24.0.0/13", "192.168.0.0/16",
		"224.0.0.0/4", "fe80::/10", "ff00::/8":
		return true
	}
	return Private(p)
}
