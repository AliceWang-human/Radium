//go:build windows

package sysproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	getUserProxy = windows.NewLazySystemDLL("winhttp.dll").NewProc("WinHttpGetIEProxyConfigForCurrentUser")
	globalFree   = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalFree")
)

type userProxyState struct {
	enabled bool
	server  string
	current string
	bypass  string
	pac     bool
	lan     lanProxy
}

// Check both the default LAN settings and the active connection. A VPN may
// select a different proxy even when the registry still points at HacBox.
func readUserProxy() (userProxyState, error) {
	var state userProxyState
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsPath, registry.QUERY_VALUE)
	if err != nil {
		return state, err
	}
	defer k.Close()
	enabled, _, err := k.GetIntegerValue("ProxyEnable")
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return state, err
	}
	state.enabled = enabled != 0
	server, _, err := k.GetStringValue("ProxyServer")
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return state, err
	}
	state.server = strings.TrimSpace(server)

	state.lan, err = readLANProxy()
	if err != nil {
		return state, err
	}

	var cfg struct {
		autoDetect         int32
		pac, proxy, bypass *uint16
	}
	ok, _, err := getUserProxy.Call(uintptr(unsafe.Pointer(&cfg)))
	if ok == 0 {
		return state, err
	}
	state.current = strings.TrimSpace(windows.UTF16PtrToString(cfg.proxy))
	state.bypass = windows.UTF16PtrToString(cfg.bypass)
	state.pac = windows.UTF16PtrToString(cfg.pac) != "" || state.lan.flags&proxyTypeAutoURL != 0
	for _, ptr := range []*uint16{cfg.pac, cfg.proxy, cfg.bypass} {
		if ptr != nil {
			globalFree.Call(uintptr(unsafe.Pointer(ptr)))
		}
	}
	return state, nil
}

func (s userProxyState) matches(target string) bool {
	return s.enabled && s.server == target && s.current == target && !s.pac
}

func (s userProxyState) changedOwner(target string) bool {
	// ProxyServer survives a manual disable. WPAD can coexist with a manual
	// endpoint, while an explicit PAC script controls routing itself.
	return s.pac || (s.enabled && s.server != "" && s.server != target) ||
		(s.lan.flags&proxyTypeProxy != 0 && s.lan.server != "" && s.lan.server != target) ||
		(s.current != "" && s.current != target)
}

func ownedPreviousTarget(state userProxyState, existing *OwnershipRecord, target string) (string, bool) {
	if state.pac {
		return "", false
	}
	cur := ""
	if state.lan.flags&proxyTypeProxy != 0 {
		cur = state.lan.server
	} else if state.enabled {
		cur = state.server
	}
	if !isValidLoopbackTarget(cur) || cur == target || !existing.ownsEndpoint(cur) {
		return "", false
	}
	if state.enabled && state.server != "" && state.server != cur {
		return "", false
	}
	if state.current != "" && state.current != cur {
		return "", false
	}
	return cur, true
}

// SyncUserProxy is only used in the interactive session. A wake can clear
// WinINet without changing the running core's settings or mixed port.
func SyncUserProxy(ctx context.Context, target string, bypass []string, clear bool) error {
	host, rawPort, err := net.SplitHostPort(target)
	port, portErr := strconv.Atoi(rawPort)
	if err != nil || host != "127.0.0.1" || portErr != nil || port < 1 || port > 65535 {
		return errors.New("invalid local proxy target")
	}
	if !clear {
		// A stale snapshot must not restore the proxy to a closed listener.
		dialer := net.Dialer{Timeout: time.Second}
		conn, err := dialer.DialContext(ctx, "tcp4", target)
		if err != nil {
			return errProxyUnavailable
		}
		conn.Close()
	}
	// Serialize the read and write across processes (helper, RunOnce, stdio core).
	unlock, err := activeOwnDriver.lockCrossProc(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	mu.Lock()
	defer mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if clear {
		return clearLocked("", target)
	}
	state, err := activeOwnDriver.readUser()
	if err != nil {
		return err
	}
	existing, err := activeOwnDriver.loadRecord()
	if err != nil {
		return fmt.Errorf("read proxy ownership record during sync: %w", err)
	}
	if state.changedOwner(target) {
		// Allow guarded sync to migrate away from a dead previous loopback endpoint
		// that HacBox's persisted ownership record explicitly proves HacBox owns (for
		// example, retrying after a failed port switch or completing an interrupted
		// port switch), while still refusing third-party proxies, PAC, VPN proxies,
		// or any still-listening endpoint.
		cur, ok := ownedPreviousTarget(state, existing, target)
		if !ok || activeOwnDriver.probePortOpen(ctx, cur) {
			return ErrProxyChanged
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		// Re-read Windows proxy state after the TCP probe (which can block up to
		// 300ms) so an external proxy takeover, PAC activation, or VPN change that
		// occurred during the probe is never overwritten.
		latest, err := activeOwnDriver.readUser()
		if err != nil {
			return err
		}
		latestCur, latestOK := ownedPreviousTarget(latest, existing, target)
		if !latestOK || latestCur != cur ||
			latest.enabled != state.enabled ||
			latest.lan.flags != state.lan.flags ||
			latest.lan.server != state.lan.server ||
			latest.server != state.server ||
			latest.current != state.current ||
			latest.lan.bypass != state.lan.bypass ||
			latest.bypass != state.bypass {
			return ErrProxyChanged
		}
		state = latest
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(bypass) == 0 {
		bypass = DefaultBypassDomains
	}
	bypassStr := formatWinINetBypass(bypass)
	priorLAN := state.lan
	// If WinINet already has a manual proxy pointing to target, passive sync must not
	// silently adopt or rewrite a pre-existing manual proxy without HacBox ownership proof.
	if (state.enabled && state.server == target) || (priorLAN.flags&proxyTypeProxy != 0 && priorLAN.server == target) {
		if !existing.ownsEndpoint(target) && activeServer != target {
			return ErrProxyChanged
		}
	}
	if state.matches(target) && state.bypass == bypassStr {
		commit, _, err := prepareOwnershipWriteAheadLocked(priorLAN, target, bypassStr, true)
		if err != nil {
			return err
		}
		commit()
		if activeOwnDriver.notifyWinINet != nil {
			activeOwnDriver.notifyWinINet()
		}
		activeServer = target
		return nil
	}
	commit, rollback, err := prepareOwnershipWriteAheadLocked(priorLAN, target, bypassStr, true)
	if err != nil {
		return err
	}
	flags := proxyTypeDirect | proxyTypeProxy | (priorLAN.flags & proxyTypeAutoDetect)
	if err := activeOwnDriver.applyWinINet(flags, target, bypassStr); err != nil {
		rollback()
		return err
	}
	commit()
	activeServer = target
	state, err = activeOwnDriver.readUser()
	if err != nil {
		// WinINet write succeeded while verification read failed; keep write-ahead
		// ownership & RunOnce intact so cleanup/logon recovery remains guaranteed.
		return err
	}
	if !state.matches(target) {
		return errProxyNotApplied
	}
	return nil
}
