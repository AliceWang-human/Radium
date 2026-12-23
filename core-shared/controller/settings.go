// Package controller configures the two optional loopback control APIs.
package controller

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

const (
	DefaultHost       = "127.0.0.1"
	DefaultPort       = 9090
	DefaultNativePort = 9091
	DefaultPanel      = "https://d.metacubex.one"
	DashboardPath     = "sb-dashboard"
)

// Settings belong to this installation. They are never part of a subscription,
// a shared backup, or the JSON copied from the configuration preview.
type Settings struct {
	// Keep the original Clash fields at the top level for existing clients.
	Native         NativeSettings `json:"native"`
	Enabled        bool           `json:"enabled"`
	Host           string         `json:"host,omitempty"`
	Port           int            `json:"port"`
	Secret         string         `json:"secret"`
	PanelURL       string         `json:"panelUrl"`
	SuppressCustom bool           `json:"suppressCustom,omitempty"`
}

type NativeSettings struct {
	Enabled        bool   `json:"enabled"`
	Port           int    `json:"port"`
	Secret         string `json:"secret"`
	Dashboard      bool   `json:"dashboard"`
	SuppressCustom bool   `json:"suppressCustom,omitempty"`
}

func Defaults() Settings {
	return Settings{
		Host:     DefaultHost,
		Port:     DefaultPort,
		PanelURL: DefaultPanel,
		Native:   NativeSettings{Port: DefaultNativePort, Dashboard: true},
	}
}

// NormalizeHost validates and canonicalizes a Clash API listen host.
// Empty input defaults to 127.0.0.1; localhost normalizes to 127.0.0.1;
// IPv4 and IPv6 literals (with or without brackets, no zone ID) are accepted.
func NormalizeHost(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return DefaultHost, nil
	}
	if strings.EqualFold(trimmed, "localhost") {
		return DefaultHost, nil
	}
	bracketed := false
	if strings.HasPrefix(trimmed, "[") || strings.HasSuffix(trimmed, "]") {
		if len(trimmed) < 3 || trimmed[0] != '[' || trimmed[len(trimmed)-1] != ']' {
			return "", errors.New("invalid external controller host")
		}
		trimmed = trimmed[1 : len(trimmed)-1]
		bracketed = true
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil || addr.Zone() != "" {
		return "", errors.New("invalid external controller host")
	}
	if bracketed && !addr.Is6() {
		return "", errors.New("invalid external controller host")
	}
	addr = addr.Unmap()
	if addr.Is6() {
		return formatWHATWGIPv6(addr), nil
	}
	return addr.String(), nil
}

// ProbeNetwork selects the TCP address family matching sing-box's listener setup.
func ProbeNetwork(host string) string {
	norm, err := NormalizeHost(host)
	if err != nil {
		return "tcp"
	}
	addr, err := netip.ParseAddr(norm)
	if err != nil {
		return "tcp"
	}
	if addr.Is4() {
		return "tcp4"
	}
	if addr.Is6() && !addr.IsUnspecified() {
		return "tcp6"
	}
	return "tcp"
}

func (s Settings) EffectiveHost() string {
	if norm, err := NormalizeHost(s.Host); err == nil {
		return norm
	}
	return DefaultHost
}

func (s NativeSettings) Address() string {
	return net.JoinHostPort(DefaultHost, strconv.Itoa(s.Port))
}

func (s Settings) Address() string {
	return net.JoinHostPort(s.EffectiveHost(), strconv.Itoa(s.Port))
}

func (s Settings) LocalOrigin() string {
	host := s.EffectiveHost()
	if addr, err := netip.ParseAddr(host); err == nil && addr.IsUnspecified() {
		if addr.Is6() {
			return "http://" + net.JoinHostPort("::1", strconv.Itoa(s.Port))
		}
		return "http://" + net.JoinHostPort(DefaultHost, strconv.Itoa(s.Port))
	}
	return "http://" + net.JoinHostPort(host, strconv.Itoa(s.Port))
}

func hasInvalidPercentEscape(raw string) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '%' {
			continue
		}
		if i+2 >= len(raw) || !isHex(raw[i+1]) || !isHex(raw[i+2]) {
			return true
		}
	}
	return false
}

func isHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isAllHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isHex(s[i]) {
			return false
		}
	}
	return true
}

// endsInNumber matches WHATWG URL §3.5.4 "ends in a number checker" so
// non-standard numeric/hex hostnames (e.g. 0x7f000001, 2130706433, 0177.0.0.1,
// 127.1, panel.123, panel.0x1) are rejected consistently across Go, Web, and Android.
func endsInNumber(lastLabel string) bool {
	if isAllDigits(lastLabel) {
		return true
	}
	if len(lastLabel) >= 2 && lastLabel[0] == '0' && (lastLabel[1] == 'x' || lastLabel[1] == 'X') && isAllHex(lastLabel[2:]) {
		return true
	}
	return false
}

// formatWHATWGIPv6 serializes an IPv6 address strictly per WHATWG URL §3.5.3
// (pure lowercase hex pieces with RFC 5952 zero compression; never dotted-quad
// IPv4-mapped form) so Access-Control-Allow-Origin matches browser Origin headers
// byte-for-byte, including IPv4-mapped addresses like [::ffff:c000:201].
func formatWHATWGIPv6(addr netip.Addr) string {
	raw := addr.As16()
	var pieces [8]uint16
	for i := 0; i < 8; i++ {
		pieces[i] = uint16(raw[i*2])<<8 | uint16(raw[i*2+1])
	}
	bestStart, bestLen := -1, 1
	curStart := -1
	for i := 0; i < 8; i++ {
		if pieces[i] == 0 {
			if curStart == -1 {
				curStart = i
			}
			if l := i - curStart + 1; l > bestLen {
				bestLen = l
				bestStart = curStart
			}
		} else {
			curStart = -1
		}
	}
	var sb strings.Builder
	for i := 0; i < 8; {
		if i == bestStart {
			sb.WriteString("::")
			i += bestLen
			continue
		}
		if i > 0 && i != bestStart+bestLen {
			sb.WriteByte(':')
		}
		sb.WriteString(strconv.FormatUint(uint64(pieces[i]), 16))
		i++
	}
	return sb.String()
}

// A panel may live under a subpath. Browsers only send scheme, canonical host
// and non-default port in Origin. Native clients do not need a browser origin.
func panelOrigin(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	invalid := errors.New("invalid external panel URL")
	if strings.ContainsAny(raw, "\\ \t\r\n?#") || hasInvalidPercentEscape(raw) {
		return "", invalid
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") || strings.Contains(u.Host, "%") {
		return "", invalid
	}
	scheme := strings.ToLower(u.Scheme)
	rawHost := strings.ToLower(u.Hostname())
	isBracketed := strings.HasPrefix(u.Host, "[")
	var canonicalHost string
	var isLoopback bool
	if addr, parseErr := netip.ParseAddr(rawHost); parseErr == nil {
		if addr.Zone() != "" || isBracketed != addr.Is6() {
			return "", invalid
		}
		if addr.Is6() {
			canonicalHost = formatWHATWGIPv6(addr)
			isLoopback = addr == netip.MustParseAddr("::1")
		} else {
			canonicalHost = addr.String()
			isLoopback = addr == netip.MustParseAddr("127.0.0.1")
		}
	} else {
		if isBracketed || strings.Contains(rawHost, ":") {
			return "", invalid
		}
		labels := strings.Split(rawHost, ".")
		if len(labels) == 0 || endsInNumber(labels[len(labels)-1]) {
			return "", invalid
		}
		for _, label := range labels {
			if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return "", invalid
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
					return "", invalid
				}
			}
		}
		canonicalHost = rawHost
		isLoopback = canonicalHost == "localhost"
	}
	if scheme != "https" && !(scheme == "http" && isLoopback) {
		return "", invalid
	}
	port := u.Port()
	if port != "" {
		if len(port) > 5 || port[0] == '0' || !isAllDigits(port) {
			return "", invalid
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", invalid
		}
		if (scheme == "https" && n == 443) || (scheme == "http" && n == 80) {
			port = ""
		}
	}
	hostPart := canonicalHost
	if port != "" {
		hostPart = net.JoinHostPort(canonicalHost, port)
	} else if strings.Contains(canonicalHost, ":") {
		hostPart = "[" + canonicalHost + "]"
	}
	return scheme + "://" + hostPart, nil
}

func validateListener(port, mixedPort int, secret string) error {
	if port < 1024 || port > 65535 || port == mixedPort {
		return errors.New("invalid external controller port or conflict with mixed port")
	}
	if len(secret) < 8 || len(secret) > 128 || strings.IndexFunc(secret, func(r rune) bool {
		return r < '!' || r > '~'
	}) >= 0 {
		return errors.New("invalid external controller secret")
	}
	return nil
}

func (s Settings) Validate(mixedPort int) error {
	if s.Enabled {
		if _, err := NormalizeHost(s.Host); err != nil {
			return err
		}
		if err := validateListener(s.Port, mixedPort, s.Secret); err != nil {
			return err
		}
		if _, err := panelOrigin(s.PanelURL); err != nil {
			return err
		}
	}
	if s.Native.Enabled {
		if s.Enabled && s.Port == s.Native.Port && listenAddrOverlapsLoopbackV4(s.EffectiveHost(), true) {
			return errors.New("external controllers cannot share a port")
		}
		return validateListener(s.Native.Port, mixedPort, s.Native.Secret)
	}
	return nil
}

// Apply after overrides. User-disabled switches leave custom JSON untouched,
// whereas fault degradation (SuppressCustom) removes the taken-over
// custom listener so an override API cannot silently resurrect on bind failure.
// The native API is a service, independent of experimental.clash_api.
func (s Settings) Apply(opts *option.Options) error {
	if err := s.Validate(0); err != nil {
		return err
	}
	if s.Native.Enabled {
		s.Native.apply(opts)
	} else if s.Native.SuppressCustom {
		s.Native.suppress(opts)
	}
	if !s.Enabled {
		if s.SuppressCustom && opts.Experimental != nil && opts.Experimental.ClashAPI != nil {
			if opts.Experimental.ClashAPI.DefaultMode != "" {
				opts.Experimental.ClashAPI = &option.ClashAPIOptions{
					DefaultMode: opts.Experimental.ClashAPI.DefaultMode,
				}
			} else {
				opts.Experimental.ClashAPI = nil
			}
		}
		return nil
	}
	origin, _ := panelOrigin(s.PanelURL)
	if opts.Experimental == nil {
		opts.Experimental = &option.ExperimentalOptions{}
	}
	// An empty origin list means "*" in sing-box. Keep an explicit local
	// origin even for a native-only client and never inherit an old UI path.
	api := &option.ClashAPIOptions{
		ExternalController:       s.Address(),
		Secret:                   s.Secret,
		AccessControlAllowOrigin: []string{s.LocalOrigin()},
	}
	if origin != "" {
		api.AccessControlAllowOrigin = append(api.AccessControlAllowOrigin, origin)
		api.AccessControlAllowPrivateNetwork = true
	}
	if current := opts.Experimental.ClashAPI; current != nil {
		api.DefaultMode = current.DefaultMode
	}
	opts.Experimental.ClashAPI = api
	return nil
}

func (s NativeSettings) apply(opts *option.Options) {
	loopback := badoption.Addr(netip.MustParseAddr("127.0.0.1"))
	api := &option.APIServiceOptions{
		ListenOptions:            option.ListenOptions{Listen: &loopback, ListenPort: uint16(s.Port)},
		Secret:                   s.Secret,
		AccessControlAllowOrigin: []string{"http://" + s.Address()},
	}
	if s.Dashboard {
		api.Dashboard = &option.APIDashboardOptions{Enabled: true, Path: DashboardPath}
	}
	// Take over a custom API on an overlapping loopback address without creating a
	// second listener. Other services, including their tags, remain unchanged.
	for i, svc := range opts.Services {
		current, ok := svc.Options.(*option.APIServiceOptions)
		if svc.Type == C.TypeAPI && ok && current.ListenPort == uint16(s.Port) {
			listenStr := ""
			if current.Listen != nil {
				listenStr = netip.Addr(*current.Listen).String()
			}
			if listenAddrOverlapsLoopbackV4(listenStr, true) {
				opts.Services[i].Options = api
				return
			}
		}
	}
	opts.Services = append(opts.Services, option.Service{Type: C.TypeAPI, Options: api})
}

func (s NativeSettings) suppress(opts *option.Options) {
	if s.Port <= 0 || s.Port > 65535 {
		return
	}
	for i, svc := range opts.Services {
		current, ok := svc.Options.(*option.APIServiceOptions)
		if svc.Type == C.TypeAPI && ok && current.ListenPort == uint16(s.Port) {
			listenStr := ""
			if current.Listen != nil {
				listenStr = netip.Addr(*current.Listen).String()
			}
			if listenAddrOverlapsLoopbackV4(listenStr, true) {
				opts.Services = append(opts.Services[:i], opts.Services[i+1:]...)
				return
			}
		}
	}
}

type parsedInbound struct {
	Type       string          `json:"type"`
	Listen     string          `json:"listen"`
	ListenPort int             `json:"listen_port"`
	Network    json.RawMessage `json:"network"`
	Transport  *struct {
		Type string `json:"type"`
	} `json:"transport"`
}

type parsedService struct {
	Type       string `json:"type"`
	Listen     string `json:"listen"`
	ListenPort int    `json:"listen_port"`
}

type parsedListenerDoc struct {
	Experimental *struct {
		ClashAPI *struct {
			ExternalController string `json:"external_controller"`
		} `json:"clash_api"`
	} `json:"experimental"`
	Inbounds []parsedInbound `json:"inbounds"`
	Services []parsedService `json:"services"`
}

func parseListenerDoc(configJSON string) (parsedListenerDoc, bool) {
	if configJSON == "" {
		return parsedListenerDoc{}, false
	}
	var doc parsedListenerDoc
	if err := json.Unmarshal([]byte(configJSON), &doc); err != nil {
		return parsedListenerDoc{}, false
	}
	return doc, true
}

func normalizeBindAddr(raw string, emptyMeansLoopback bool) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) >= 2 && trimmed[0] == '[' && trimmed[len(trimmed)-1] == ']' {
		trimmed = trimmed[1 : len(trimmed)-1]
	}
	if trimmed == "" {
		if emptyMeansLoopback {
			return netip.MustParseAddr("127.0.0.1"), true
		}
		return netip.IPv4Unspecified(), true
	}
	if strings.EqualFold(trimmed, "localhost") {
		return netip.MustParseAddr("127.0.0.1"), true
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func listenAddrOverlaps(a string, aEmptyLoopback bool, b string, bEmptyLoopback bool) bool {
	addrA, okA := normalizeBindAddr(a, aEmptyLoopback)
	addrB, okB := normalizeBindAddr(b, bEmptyLoopback)
	if !okA || !okB {
		return true
	}
	if addrA == addrB {
		return true
	}
	if (addrA.Is6() && addrA.IsUnspecified()) || (addrB.Is6() && addrB.IsUnspecified()) {
		return true
	}
	if addrA.Is4() && addrB.Is4() && (addrA.IsUnspecified() || addrB.IsUnspecified()) {
		return true
	}
	return false
}

func listenAddrOverlapsLoopbackV4(raw string, emptyMeansLoopback bool) bool {
	return listenAddrOverlaps(raw, emptyMeansLoopback, "127.0.0.1", true)
}

func inboundListensTCP(inb parsedInbound) bool {
	if inb.ListenPort <= 0 || inb.ListenPort > 65535 {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(inb.Type)) {
	case "tun", "hysteria", "hysteria2", "tuic":
		return false
	}
	if inb.Transport != nil && strings.EqualFold(strings.TrimSpace(inb.Transport.Type), "quic") {
		return false
	}
	if len(inb.Network) > 0 {
		var single string
		if err := json.Unmarshal(inb.Network, &single); err == nil {
			single = strings.ToLower(strings.TrimSpace(single))
			if single != "" && single != "tcp" {
				return false
			}
		} else {
			var list []string
			if err := json.Unmarshal(inb.Network, &list); err == nil && len(list) > 0 {
				hasTCP := false
				for _, item := range list {
					if strings.EqualFold(strings.TrimSpace(item), "tcp") {
						hasTCP = true
						break
					}
				}
				if !hasTCP {
					return false
				}
			}
		}
	}
	return true
}

func clashListenerFromDoc(doc parsedListenerDoc) (string, int, bool) {
	if doc.Experimental == nil || doc.Experimental.ClashAPI == nil {
		return "", 0, false
	}
	addr := strings.TrimSpace(doc.Experimental.ClashAPI.ExternalController)
	if addr == "" {
		return "", 0, false
	}
	host, p, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, false
	}
	n, err := strconv.Atoi(p)
	if err != nil || n <= 0 || n > 65535 {
		return "", 0, false
	}
	return host, n, true
}

// ConfigDeclaresClashPort reports whether configJSON declares an experimental.clash_api
// listener overlapping 127.0.0.1:port (which Settings.Apply for Clash API can replace in place).
func ConfigDeclaresClashPort(configJSON string, port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	doc, ok := parseListenerDoc(configJSON)
	if !ok {
		return false
	}
	host, clashPort, hasClash := clashListenerFromDoc(doc)
	return hasClash && clashPort == port && listenAddrOverlapsLoopbackV4(host, false)
}

// ConfigDeclaresNativePort reports whether configJSON declares a type="api" service
// overlapping 127.0.0.1:port (which NativeSettings.apply can replace in place).
func ConfigDeclaresNativePort(configJSON string, port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	doc, ok := parseListenerDoc(configJSON)
	if !ok {
		return false
	}
	for _, svc := range doc.Services {
		if strings.EqualFold(svc.Type, C.TypeAPI) && svc.ListenPort == port && listenAddrOverlapsLoopbackV4(svc.Listen, true) {
			return true
		}
	}
	return false
}

// IsLoopbackTCPPortHeldBySameKind reports whether a currently running core with
// base config runningCfg and applied activeCtrl already owns 127.0.0.1:port for
// the same API kind (so a reload can re-bind it after stopping the running core).
func IsLoopbackTCPPortHeldBySameKind(runningCfg string, activeCtrl Settings, port int, isNative bool) bool {
	return IsTCPPortHeldBySameKind(runningCfg, activeCtrl, DefaultHost, port, isNative)
}

// IsTCPPortHeldBySameKind reports whether a currently running core with base
// config runningCfg and applied activeCtrl already owns an overlapping TCP
// listener for the same API kind at host:port.
func IsTCPPortHeldBySameKind(runningCfg string, activeCtrl Settings, host string, port int, isNative bool) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	targetHost, err := NormalizeHost(host)
	if err != nil {
		return false
	}
	if !isNative {
		if activeCtrl.Enabled {
			return activeCtrl.Port == port && listenAddrOverlaps(activeCtrl.EffectiveHost(), true, targetHost, true)
		}
		if activeCtrl.SuppressCustom {
			return false
		}
		doc, ok := parseListenerDoc(runningCfg)
		if !ok {
			return false
		}
		clashHost, clashPort, hasClash := clashListenerFromDoc(doc)
		return hasClash && clashPort == port && listenAddrOverlaps(clashHost, false, targetHost, true)
	}
	if activeCtrl.Native.Enabled && activeCtrl.Native.Port == port {
		return listenAddrOverlapsLoopbackV4(targetHost, true)
	}
	if activeCtrl.Native.SuppressCustom && activeCtrl.Native.Port == port {
		return false
	}
	return ConfigDeclaresNativePort(runningCfg, port)
}

// IsTCPPortHeldByRunningCore reports whether a currently running core with base
// config runningCfg and applied activeCtrl already owns an overlapping TCP
// listener for either controller API at host:port (so a reload will release it
// before rebinding — e.g. atomically handing a port from Clash API to sing-box API).
func IsTCPPortHeldByRunningCore(runningCfg string, activeCtrl Settings, host string, port int) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	targetHost, err := NormalizeHost(host)
	if err != nil {
		return false
	}
	if activeCtrl.Enabled && activeCtrl.Port == port && listenAddrOverlaps(activeCtrl.EffectiveHost(), true, targetHost, true) {
		return true
	}
	if activeCtrl.Native.Enabled && activeCtrl.Native.Port == port && listenAddrOverlapsLoopbackV4(targetHost, true) {
		return true
	}
	doc, ok := parseListenerDoc(runningCfg)
	if !ok {
		return false
	}
	if !activeCtrl.Enabled && !activeCtrl.SuppressCustom {
		if clashHost, clashPort, hasClash := clashListenerFromDoc(doc); hasClash && clashPort == port && listenAddrOverlaps(clashHost, false, targetHost, true) {
			return true
		}
	}
	for _, svc := range doc.Services {
		if strings.EqualFold(svc.Type, C.TypeAPI) && svc.ListenPort == port && listenAddrOverlaps(svc.Listen, true, targetHost, true) {
			if !activeCtrl.Native.Enabled && activeCtrl.Native.SuppressCustom && svc.ListenPort == activeCtrl.Native.Port && listenAddrOverlapsLoopbackV4(svc.Listen, true) {
				continue
			}
			return true
		}
	}
	return false
}

// BuildFallbackPlan returns an ordered single-endpoint-first degradation sequence
// when core startup fails due to a controller bind error (for example after a
// network change invalidates a saved LAN listen IP). It sets SuppressCustom on
// degraded endpoints so taken-over override listeners never resurrect, and never
// expands listen scope.
func BuildFallbackPlan(initial Settings, errMsg string) []Settings {
	if !initial.Enabled && !initial.Native.Enabled {
		return nil
	}
	msg := strings.ToLower(errMsg)
	isControllerFailure := strings.Contains(msg, "external controller") ||
		strings.Contains(msg, "clash") ||
		strings.Contains(msg, "service/api") ||
		strings.Contains(msg, "bind:") ||
		strings.Contains(msg, "address already in use") ||
		strings.Contains(msg, "only one usage of each socket address") ||
		strings.Contains(msg, "cannot assign requested address") ||
		strings.Contains(msg, "can't assign requested address") ||
		strings.Contains(msg, "requested address is not valid") ||
		strings.Contains(msg, "invalid external")
	if !isControllerFailure {
		return nil
	}
	disableBoth := initial
	if initial.Enabled {
		disableBoth.Enabled = false
		disableBoth.SuppressCustom = true
	}
	if initial.Native.Enabled {
		disableBoth.Native.Enabled = false
		disableBoth.Native.SuppressCustom = true
	}
	if initial.Enabled && initial.Native.Enabled {
		disableClashOnly := initial
		disableClashOnly.Enabled = false
		disableClashOnly.SuppressCustom = true
		disableNativeOnly := initial
		disableNativeOnly.Native.Enabled = false
		disableNativeOnly.Native.SuppressCustom = true
		blamesClash := strings.Contains(msg, "external controller") ||
			strings.Contains(msg, "clash") ||
			strings.Contains(msg, strings.ToLower(initial.Address())) ||
			strings.Contains(msg, fmt.Sprintf("127.0.0.1:%d", initial.Port))
		blamesNative := strings.Contains(msg, "service/api") ||
			strings.Contains(msg, strings.ToLower(initial.Native.Address()))
		switch {
		case blamesClash && !blamesNative:
			return []Settings{disableClashOnly, disableBoth}
		case blamesNative && !blamesClash:
			return []Settings{disableNativeOnly, disableBoth}
		default:
			return []Settings{disableNativeOnly, disableClashOnly, disableBoth}
		}
	}
	return []Settings{disableBoth}
}

// ConfigHasPortConflict reports whether enabling the specified managed API kind
// on 127.0.0.1:port would collide with an incompatible TCP listener (the opposite
// API kind, another service, or a TCP inbound) declared in configJSON.
func ConfigHasPortConflict(configJSON string, port int, isNative bool) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	doc, ok := parseListenerDoc(configJSON)
	if !ok {
		return false
	}
	if isNative {
		if host, clashPort, hasClash := clashListenerFromDoc(doc); hasClash && clashPort == port && listenAddrOverlapsLoopbackV4(host, false) {
			return true
		}
	}
	for _, inb := range doc.Inbounds {
		if inb.ListenPort == port && inboundListensTCP(inb) && listenAddrOverlapsLoopbackV4(inb.Listen, true) {
			return true
		}
	}
	nativeMatchCount := 0
	for _, svc := range doc.Services {
		if svc.ListenPort != port || !listenAddrOverlapsLoopbackV4(svc.Listen, true) {
			continue
		}
		if !isNative || !strings.EqualFold(svc.Type, C.TypeAPI) {
			return true
		}
		nativeMatchCount++
		if nativeMatchCount > 1 {
			return true
		}
	}
	return false
}

// CheckEffectiveConflicts validates all effective TCP listeners after applying
// managed external controllers on top of configJSON. It handles both operation
// orders (controller-then-override and override-then-controller), same-kind
// takeover replacement, TCP vs UDP separation, and address overlap semantics.
func CheckEffectiveConflicts(configJSON string, external Settings) error {
	if external.Enabled && external.Native.Enabled && external.Port == external.Native.Port && listenAddrOverlapsLoopbackV4(external.EffectiveHost(), true) {
		return fmt.Errorf("controller_port_busy:clash:%d: external controllers cannot share a port", external.Port)
	}
	doc, ok := parseListenerDoc(configJSON)
	if !ok {
		return nil
	}
	type tcpListener struct {
		kind             string
		managed          bool
		addr             string
		emptyMeansLoopbk bool
		port             int
	}
	var listeners []tcpListener
	if external.Enabled {
		listeners = append(listeners, tcpListener{
			kind:             "clash",
			managed:          true,
			addr:             external.EffectiveHost(),
			emptyMeansLoopbk: true,
			port:             external.Port,
		})
	} else if host, port, hasClash := clashListenerFromDoc(doc); hasClash && !external.SuppressCustom {
		listeners = append(listeners, tcpListener{
			kind:             "clash",
			managed:          false,
			addr:             host,
			emptyMeansLoopbk: false,
			port:             port,
		})
	}
	if external.Native.Enabled {
		listeners = append(listeners, tcpListener{
			kind:             "native",
			managed:          true,
			addr:             "127.0.0.1",
			emptyMeansLoopbk: true,
			port:             external.Native.Port,
		})
	}
	replacedNative := false
	for _, svc := range doc.Services {
		if svc.ListenPort <= 0 || svc.ListenPort > 65535 {
			continue
		}
		if (external.Native.Enabled || external.Native.SuppressCustom) &&
			!replacedNative &&
			strings.EqualFold(svc.Type, C.TypeAPI) &&
			svc.ListenPort == external.Native.Port &&
			listenAddrOverlapsLoopbackV4(svc.Listen, true) {
			replacedNative = true
			continue
		}
		listeners = append(listeners, tcpListener{
			kind:             "service",
			managed:          false,
			addr:             svc.Listen,
			emptyMeansLoopbk: true,
			port:             svc.ListenPort,
		})
	}
	for _, inb := range doc.Inbounds {
		if !inboundListensTCP(inb) {
			continue
		}
		listeners = append(listeners, tcpListener{
			kind:             "inbound",
			managed:          false,
			addr:             inb.Listen,
			emptyMeansLoopbk: true,
			port:             inb.ListenPort,
		})
	}
	for i := 0; i < len(listeners); i++ {
		for j := i + 1; j < len(listeners); j++ {
			a, b := listeners[i], listeners[j]
			if a.port != b.port {
				continue
			}
			if !listenAddrOverlaps(a.addr, a.emptyMeansLoopbk, b.addr, b.emptyMeansLoopbk) {
				continue
			}
			if a.managed {
				return fmt.Errorf("controller_port_busy:%s:%d: port conflicts with %s configuration", a.kind, a.port, b.kind)
			}
			if b.managed {
				return fmt.Errorf("controller_port_busy:%s:%d: port conflicts with %s configuration", b.kind, b.port, a.kind)
			}
			return fmt.Errorf("tcp port %d conflicts between %s and %s configuration", a.port, a.kind, b.kind)
		}
	}
	return nil
}
