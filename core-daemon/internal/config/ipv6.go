package config

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// IsGlobalUnicastIPv6 reports whether addr is a routable public IPv6 unicast address
// (excluding loopback, link-local, multicast, ULA fc00::/7, Teredo 2001::/32, 6to4 2002::/16,
// and IPv4-mapped ::ffff:0:0/96).
func IsGlobalUnicastIPv6(addr netip.Addr) bool {
	if !addr.IsValid() || !addr.Is6() || addr.Is4In6() {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	b := addr.As16()
	// Teredo 2001::/32
	if b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00 {
		return false
	}
	// 6to4 2002::/16
	if b[0] == 0x20 && b[1] == 0x02 {
		return false
	}
	return true
}

func isVirtualTunInterface(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, prefix := range []string{
		"hacbox", "wintun", "utun", "tun", "tap", "wg", "wireguard",
		"tailscale", "zerotier", "clash", "sing", "mihomo", "flclash",
		"docker", "veth", "br-", "wsl",
	} {
		if strings.HasPrefix(n, prefix) || strings.Contains(n, "hacboxtun") {
			return true
		}
	}
	return false
}

// HasHostGlobalIPv6 checks whether at least one active non-TUN host interface holds a global
// unicast IPv6 address and performs a zero-packet kernel UDP route lookup when not captured
// by our own TUN adapter.
func HasHostGlobalIPv6() bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	hasPhysicalV6 := false
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isVirtualTunInterface(iface.Name) {
			continue
		}
		addrs, addrErr := iface.Addrs()
		if addrErr != nil {
			continue
		}
		for _, raw := range addrs {
			var ip net.IP
			switch v := raw.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			if parsed, ok := netip.AddrFromSlice(ip); ok && IsGlobalUnicastIPv6(parsed) {
				hasPhysicalV6 = true
				break
			}
		}
		if hasPhysicalV6 {
			break
		}
	}
	if !hasPhysicalV6 {
		return false
	}
	// Zero-packet kernel FIB check (UDP connect sends nothing over the wire).
	conn, err := net.Dial("udp6", "[2400:3200::1]:53")
	if err != nil {
		return false
	}
	defer conn.Close()
	udpAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || udpAddr.IP == nil {
		return true
	}
	local, ok := netip.AddrFromSlice(udpAddr.IP)
	if !ok {
		return true
	}
	// If our own TUN (fdfe:dcba:9877::1, ULA) currently holds ::/0 during a live reload,
	// trust the physical interface check above rather than falsely returning false.
	if local.IsPrivate() && strings.HasPrefix(strings.ToLower(local.String()), "fdfe:dcba:9877:") {
		return true
	}
	return IsGlobalUnicastIPv6(local)
}

func EffectiveTunIPv6(mode string, hostIPv6 bool) bool {
	switch strings.ToUpper(strings.TrimSpace(mode)) {
	case "DISABLE":
		return false
	case "PREFER", "ONLY":
		return true
	default: // ENABLE
		return hostIPv6
	}
}

func EffectiveDirectIPv6(mode string, hostIPv6 bool) bool {
	switch strings.ToUpper(strings.TrimSpace(mode)) {
	case "DISABLE":
		return false
	case "ONLY":
		return true
	default: // ENABLE, PREFER
		return hostIPv6
	}
}

// IPv6 reachability is optional. Only ENABLE can downgrade direct IPv6.
// TUN IPv6 and explicit PREFER/ONLY/DISABLE choices are unaffected.
type ipv6ProbeResult int

const (
	ipv6ProbeUnknown ipv6ProbeResult = iota
	ipv6ProbeOK
	ipv6ProbeHalfBroken
)

type ipv6ReachabilityCache struct {
	mu      sync.Mutex
	key     string
	result  ipv6ProbeResult
	expiry  time.Time
	probing bool
}

var ipv6Cache ipv6ReachabilityCache

func dialIPv6Probe(ctx context.Context, network, addr string) error {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return err
	}
	return conn.Close()
}

func hostIPv6Fingerprint() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var addrs []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || isVirtualTunInterface(iface.Name) {
			continue
		}
		raw, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range raw {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if parsed, ok := netip.AddrFromSlice(ip); ok && IsGlobalUnicastIPv6(parsed) {
				addrs = append(addrs, iface.Name+"="+parsed.String())
			}
		}
	}
	sort.Strings(addrs)
	return strings.Join(addrs, ",")
}

type probeDialFunc func(context.Context, string, string) error

func probeIPv6Once(parent context.Context, dial probeDialFunc) ipv6ProbeResult {
	ctx, cancel := context.WithTimeout(parent, 1500*time.Millisecond)
	defer cancel()
	// Each worker owns one slot. Wait for every dial (including the IPv4
	// control) to exit before returning, even when IPv6 succeeds immediately.
	var wg sync.WaitGroup
	var v4, v6a, v6b bool
	check := func(network, target string, ok *bool) {
		wg.Go(func() {
			*ok = dial(ctx, network, target) == nil
			if *ok && network == "tcp6" {
				cancel()
			}
		})
	}
	check("tcp6", "[2400:3200::1]:443", &v6a)
	check("tcp6", "[2606:4700:4700::1111]:443", &v6b)
	check("tcp4", "1.12.12.12:443", &v4)
	wg.Wait()
	switch {
	case parent.Err() != nil:
		return ipv6ProbeUnknown
	case v6a || v6b:
		return ipv6ProbeOK
	case v4:
		return ipv6ProbeHalfBroken
	default:
		return ipv6ProbeUnknown
	}
}

func ipv6ProbeEnabled(settings model.AppSettings) bool {
	return settings.CampusBootstrapEnabled &&
		strings.EqualFold(strings.TrimSpace(settings.Ipv6Mode), "ENABLE") &&
		!strings.EqualFold(strings.TrimSpace(settings.OutboundMode), "DIRECT")
}

// ProbeHostIPv6Reachability belongs only on the actual startup path, before
// starting a tunnel. Configuration generation and validation never dial TCP.
func ProbeHostIPv6Reachability(ctx context.Context, settings model.AppSettings) {
	if !ipv6ProbeEnabled(settings) || ctx.Err() != nil || !HasHostGlobalIPv6() {
		return
	}
	ipv6Cache.refresh(ctx, hostIPv6Fingerprint, dialIPv6Probe)
}

func (c *ipv6ReachabilityCache) refresh(ctx context.Context, fingerprint func() string, dial probeDialFunc) {
	key := fingerprint()
	c.mu.Lock()
	if key == "" || ctx.Err() != nil || c.probing || (key == c.key && time.Now().Before(c.expiry)) {
		c.mu.Unlock()
		return
	}
	c.probing = true
	c.mu.Unlock()

	result := probeIPv6Once(ctx, dial)
	if result == ipv6ProbeHalfBroken && ctx.Err() == nil {
		result = probeIPv6Once(ctx, dial)
	}
	sameNetwork := key == fingerprint()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.probing = false
	if ctx.Err() == nil && sameNetwork && result != ipv6ProbeUnknown {
		c.key, c.result = key, result
		c.expiry = time.Now().Add(5 * time.Minute)
	}
}

func (c *ipv6ReachabilityCache) lookup(key string) ipv6ProbeResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	if key != "" && key == c.key && time.Now().Before(c.expiry) {
		return c.result
	}
	return ipv6ProbeUnknown
}

// EffectiveDirectIPv6Probed downgrades only ENABLE+half-broken.
func EffectiveDirectIPv6Probed(mode string, hostIPv6 bool, probe ipv6ProbeResult) bool {
	if strings.EqualFold(strings.TrimSpace(mode), "ENABLE") && probe == ipv6ProbeHalfBroken {
		return false
	}
	return EffectiveDirectIPv6(mode, hostIPv6)
}
