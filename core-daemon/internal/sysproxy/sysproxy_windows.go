//go:build windows

package sysproxy

import (
	"context"
	"fmt"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	internetSettingsPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

	internetOptionRefresh             = 37
	internetOptionSettingsChanged     = 39
	internetOptionPerConnectionOption = 75

	internetPerConnectionFlags       = 1
	internetPerConnectionProxyServer = 2
	internetPerConnectionProxyBypass = 3
	internetPerConnectionFlagsUI     = 10

	proxyTypeDirect     = 0x00000001
	proxyTypeProxy      = 0x00000002
	proxyTypeAutoURL    = 0x00000004
	proxyTypeAutoDetect = 0x00000008
)

// Win32 INTERNET_PER_CONNECTION_OPTIONW (16 bytes on amd64/arm64, value offset 8).
type internetPerConnectionOption struct {
	dwOption uint32
	value    uintptr
}

// Win32 INTERNET_PER_CONNECTION_OPTION_LISTW (32 bytes on amd64/arm64).
type internetPerConnectionOptionList struct {
	dwSize        uint32
	pszConnection *uint16
	dwOptionCount uint32
	dwOptionError uint32
	pOptions      *internetPerConnectionOption
}

var (
	wininetDLL            = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOptW   = wininetDLL.NewProc("InternetSetOptionW")
	procInternetQueryOptW = wininetDLL.NewProc("InternetQueryOptionW")

	mu           sync.Mutex
	activeServer string
)

// Enable configures Windows per-user WinINet proxy using INTERNET_OPTION_PER_CONNECTION_OPTION.
// Unlike raw registry writes, WinINet atomically updates ProxyEnable, ProxyServer, ProxyOverride,
// clears stale PAC flags, rebuilds Connections\DefaultConnectionSettings, and broadcasts
// WM_SETTINGCHANGE to Chrome, Edge, Electron, and Windows Settings in the calling user session.
func Enable(host string, port int, bypass []string, userSID string) error {
	if strings.TrimSpace(userSID) == "" {
		unlock, err := activeOwnDriver.lockCrossProc(context.Background())
		if err != nil {
			return err
		}
		defer unlock()
	}
	mu.Lock()
	defer mu.Unlock()

	if host == "" {
		host = "127.0.0.1"
	}
	if len(bypass) == 0 {
		bypass = DefaultBypassDomains
	}
	serverStr := fmt.Sprintf("%s:%d", host, port)
	overrideStr := formatWinINetBypass(bypass)

	if strings.TrimSpace(userSID) == "" {
		priorLAN, err := activeOwnDriver.readLAN()
		if err != nil {
			return fmt.Errorf("read current LAN proxy before enable: %w", err)
		}
		commit, rollback, err := prepareOwnershipWriteAheadLocked(priorLAN, serverStr, overrideStr, false)
		if err != nil {
			return err
		}
		flags := proxyTypeDirect | proxyTypeProxy | (priorLAN.flags & proxyTypeAutoDetect)
		if err := activeOwnDriver.applyWinINet(flags, serverStr, overrideStr); err != nil {
			rollback()
			return err
		}
		commit()
		activeServer = serverStr
		return nil
	}

	// Fallback path when explicitly targeting a remote user SID via registry
	k, err := registry.OpenKey(registry.USERS, strings.TrimSpace(userSID)+`\`+internetSettingsPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open internet settings registry: %w", err)
	}
	defer k.Close()

	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return err
	}
	if err := k.SetStringValue("ProxyServer", serverStr); err != nil {
		return err
	}
	if err := k.SetStringValue("ProxyOverride", overrideStr); err != nil {
		return err
	}
	notifyWinINet()
	activeServer = serverStr
	return nil
}

// Disable releases only the endpoint installed by this core. The legacy
// --clear-sysproxy helper has no in-process owner and uses Clear instead.
func Disable(userSID string) error {
	if strings.TrimSpace(userSID) == "" {
		unlock, err := activeOwnDriver.lockCrossProc(context.Background())
		if err != nil {
			return err
		}
		defer unlock()
	}
	mu.Lock()
	defer mu.Unlock()
	if activeServer == "" {
		return nil
	}
	return clearLocked(userSID, activeServer)
}

func Clear(userSID string) error {
	if strings.TrimSpace(userSID) == "" {
		unlock, err := activeOwnDriver.lockCrossProc(context.Background())
		if err != nil {
			return err
		}
		defer unlock()
	}
	mu.Lock()
	defer mu.Unlock()
	return clearLocked(userSID, "")
}

func clearLocked(userSID, owner string) error {
	if strings.TrimSpace(userSID) == "" {
		if err := restoreOrClearProxyLocked(owner); err != nil {
			return err
		}
	} else {
		k, err := registry.OpenKey(registry.USERS, strings.TrimSpace(userSID)+`\`+internetSettingsPath, registry.QUERY_VALUE|registry.SET_VALUE)
		if err != nil {
			return err
		}
		defer k.Close()
		if err := k.SetDWordValue("ProxyEnable", 0); err != nil {
			return err
		}
		notifyWinINet()
	}
	activeServer = ""
	return nil
}

func IsActive() bool {
	mu.Lock()
	defer mu.Unlock()
	return activeServer != ""
}

type lanProxy struct {
	flags  uintptr
	server string
	bypass string
}

// Only change the default LAN connection. The active VPN can have a different
// proxy, and clearing our manual endpoint must preserve PAC and auto-detection.
func (lan lanProxy) withoutProxy(owner string) (uintptr, bool) {
	if lan.flags&proxyTypeProxy == 0 || (owner != "" && lan.server != owner) {
		return lan.flags, false
	}
	flags := lan.flags &^ proxyTypeProxy
	if flags == 0 {
		flags = proxyTypeDirect
	}
	return flags, true
}

func readLANProxy() (lanProxy, error) {
	options := []internetPerConnectionOption{
		{dwOption: internetPerConnectionFlagsUI},
		{dwOption: internetPerConnectionProxyServer},
		{dwOption: internetPerConnectionProxyBypass},
	}
	list := internetPerConnectionOptionList{
		dwOptionCount: uint32(len(options)),
		pOptions:      &options[0],
	}
	list.dwSize = uint32(unsafe.Sizeof(list))
	size := list.dwSize
	ok, _, err := procInternetQueryOptW.Call(0, internetOptionPerConnectionOption,
		uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&size)))
	if ok == 0 {
		return lanProxy{}, fmt.Errorf("query LAN proxy: %w", err)
	}
	lan := lanProxy{flags: options[0].value}
	// The option's value is a Win32 union. WinINet allocates returned strings.
	if ptr := *(**uint16)(unsafe.Pointer(&options[1].value)); ptr != nil {
		lan.server = strings.TrimSpace(windows.UTF16PtrToString(ptr))
		globalFree.Call(uintptr(unsafe.Pointer(ptr)))
	}
	if ptr := *(**uint16)(unsafe.Pointer(&options[2].value)); ptr != nil {
		lan.bypass = strings.TrimSpace(windows.UTF16PtrToString(ptr))
		globalFree.Call(uintptr(unsafe.Pointer(ptr)))
	}
	return lan, nil
}

func setWinINetPerConnectionProxy(flags uintptr, serverStr, overrideStr string) error {
	var options []internetPerConnectionOption
	var serverUTF16, bypassUTF16 *uint16

	if flags&proxyTypeProxy != 0 {
		var err error
		serverUTF16, err = syscall.UTF16PtrFromString(serverStr)
		if err != nil {
			return err
		}
		bypassUTF16, err = syscall.UTF16PtrFromString(overrideStr)
		if err != nil {
			return err
		}
		options = []internetPerConnectionOption{
			{dwOption: internetPerConnectionFlags, value: flags},
			{dwOption: internetPerConnectionProxyServer, value: uintptr(unsafe.Pointer(serverUTF16))},
			{dwOption: internetPerConnectionProxyBypass, value: uintptr(unsafe.Pointer(bypassUTF16))},
		}
	} else {
		options = []internetPerConnectionOption{
			{dwOption: internetPerConnectionFlags, value: flags},
		}
	}

	list := internetPerConnectionOptionList{
		dwSize:        uint32(unsafe.Sizeof(internetPerConnectionOptionList{})),
		pszConnection: nil, // Default LAN connection
		dwOptionCount: uint32(len(options)),
		dwOptionError: 0,
		pOptions:      &options[0],
	}

	ret, _, callErr := procInternetSetOptW.Call(
		0,
		internetOptionPerConnectionOption,
		uintptr(unsafe.Pointer(&list)),
		uintptr(list.dwSize),
	)
	runtime.KeepAlive(serverUTF16)
	runtime.KeepAlive(bypassUTF16)
	runtime.KeepAlive(options)
	runtime.KeepAlive(&list)

	if ret == 0 {
		return fmt.Errorf("InternetSetOptionW(PER_CONNECTION_OPTION) failed (err=%w, optErr=%d)", callErr, list.dwOptionError)
	}
	notifyWinINet()
	return nil
}

func notifyWinINet() {
	_, _, _ = procInternetSetOptW.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptW.Call(0, internetOptionRefresh, 0, 0)
}

func isValidBypassPort(raw string) bool {
	if raw == "*" {
		return true
	}
	port, err := strconv.Atoi(raw)
	return err == nil && port >= 1 && port <= 65535
}

func isValidBypassScheme(raw string) bool {
	if raw == "" {
		return false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

func normalizeWinINetBypassHost(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end <= 1 {
			return "", false
		}
		addr, err := netip.ParseAddr(s[1:end])
		if err != nil || !addr.Is6() {
			return "", false
		}
		rest := s[end+1:]
		normalized := "[" + addr.WithZone("").String() + "]"
		if rest == "" {
			return normalized, true
		}
		if !strings.HasPrefix(rest, ":") || !isValidBypassPort(rest[1:]) {
			return "", false
		}
		return normalized + rest, true
	}
	if strings.ContainsAny(s, "[]") {
		return "", false
	}
	if addr, err := netip.ParseAddr(s); err == nil && addr.Is6() {
		return "[" + addr.WithZone("").String() + "]", true
	}
	colon := strings.IndexByte(s, ':')
	if colon < 0 {
		return s, true
	}
	if colon == 0 || strings.Count(s, ":") != 1 {
		return "", false
	}
	if !isValidBypassPort(s[colon+1:]) {
		return "", false
	}
	return s, true
}

// formatWinINetBypass formats proxy bypass entries for Windows WinINet
// (INTERNET_PER_CONN_PROXY_BYPASS / ProxyOverride).
// WinINet treats unbracketed colons as host:port separators and rejects bare IPv6
// literals like "::1" with ERROR_INVALID_PARAMETER (87); IPv6 addresses must be
// bracketed (e.g. "[::1]").
func formatWinINetBypass(bypass []string) string {
	out := make([]string, 0, len(bypass))
	seen := make(map[string]struct{}, len(bypass))
	for _, raw := range bypass {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		invalidChar := false
		for i := 0; i < len(s); i++ {
			if s[i] <= 0x20 || s[i] == 0x7f || s[i] == ';' {
				invalidChar = true
				break
			}
		}
		if invalidChar {
			continue
		}
		var normalized string
		var ok bool
		if idx := strings.Index(s, "://"); idx >= 0 {
			scheme := s[:idx]
			rest := s[idx+3:]
			if !isValidBypassScheme(scheme) || strings.Contains(rest, "/") {
				continue
			}
			hostNorm, hostOK := normalizeWinINetBypassHost(rest)
			if !hostOK {
				continue
			}
			normalized, ok = scheme+"://"+hostNorm, true
		} else {
			normalized, ok = normalizeWinINetBypassHost(s)
		}
		if !ok {
			continue
		}
		key := strings.ToLower(normalized)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, normalized)
	}
	return strings.Join(out, ";")
}
