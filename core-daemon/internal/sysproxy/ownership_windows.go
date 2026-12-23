//go:build windows

package sysproxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	ownershipRegistryPath = `Software\HacBox\SystemProxy`
	ownershipValueName    = "Ownership"
	runOnceRegistryPath   = `Software\Microsoft\Windows\CurrentVersion\RunOnce`
	runOnceValueName      = "HacBoxProxyRecovery"
	sysProxyMutexName     = `Local\HacBoxSysProxyLock`
	maxRunOnceUTF16Units  = 259
)

// OwnershipRecord persists per-user Windows system proxy ownership across crashes,
// forced termination, power loss, port switches, and fresh application restarts.
// During a port switch (Target -> PendingTarget), both endpoints stay recorded until
// WinINet commits the new target, eliminating any mid-switch ownership gap.
type OwnershipRecord struct {
	Target            string `json:"target"`
	PendingTarget     string `json:"pendingTarget,omitempty"`
	Bypass            string `json:"bypass,omitempty"`
	DataDir           string `json:"dataDir,omitempty"`
	PrevFlags         uint32 `json:"prevFlags"`
	PrevProxyEnable   bool   `json:"prevProxyEnable"`
	PrevProxyServer   string `json:"prevProxyServer,omitempty"`
	PrevProxyOverride string `json:"prevProxyOverride,omitempty"`
	UpdatedAtUnixMs   int64  `json:"updatedAtUnixMs"`
}

func (r *OwnershipRecord) ownsEndpoint(addr string) bool {
	if r == nil || addr == "" {
		return false
	}
	return r.Target == addr || (r.PendingTarget != "" && r.PendingTarget == addr)
}

type ownershipDriver struct {
	loadRecord     func() (*OwnershipRecord, error)
	saveRecord     func(rec *OwnershipRecord) error
	deleteRecord   func() error
	setRunOnce     func(cmd string) error
	deleteRunOnce  func() error
	executablePath func() (string, error)
	readLAN        func() (lanProxy, error)
	readUser       func() (userProxyState, error)
	applyWinINet   func(flags uintptr, server, bypass string) error
	notifyWinINet  func()
	probeLiveCore  func(ctx context.Context, dataDir string) (active bool, reachable bool)
	probePortOpen  func(ctx context.Context, target string) bool
	lockCrossProc  func(ctx context.Context) (func(), error)
	nowUnixMs      func() int64
}

var (
	dataDirMu              sync.RWMutex
	configuredDir          string
	activeOwnDriver        = defaultOwnershipDriver()
	lastProbeRunningTarget string
)

func defaultOwnershipDriver() ownershipDriver {
	return ownershipDriver{
		loadRecord:     loadOwnershipRecordRegistry,
		saveRecord:     saveOwnershipRecordRegistry,
		deleteRecord:   deleteOwnershipRecordRegistry,
		setRunOnce:     setRunOnceRegistry,
		deleteRunOnce:  deleteRunOnceRegistry,
		executablePath: os.Executable,
		readLAN:        readLANProxy,
		readUser:       readUserProxy,
		applyWinINet:   setWinINetPerConnectionProxy,
		notifyWinINet:  notifyWinINet,
		probeLiveCore:  probeLiveCoreStatus,
		probePortOpen:  probeLoopbackPortOpen,
		lockCrossProc:  acquireSysProxyMutex,
		nowUnixMs: func() int64 {
			return time.Now().UnixMilli()
		},
	}
}

// SetDataDir records the active user data directory so ownership records and
// RunOnce recovery can inspect live service/background endpoint files.
func SetDataDir(dir string) {
	dataDirMu.Lock()
	configuredDir = strings.TrimSpace(dir)
	dataDirMu.Unlock()
}

func defaultUserDataDir() string {
	cfgDir, err := os.UserConfigDir()
	if err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, "HacBox")
	}
	return ""
}

func currentDataDir() string {
	dataDirMu.RLock()
	dir := configuredDir
	dataDirMu.RUnlock()
	if dir != "" {
		return dir
	}
	return defaultUserDataDir()
}

// acquireSysProxyMutex pins the calling goroutine to its current OS thread
// before acquiring the Windows named mutex so ReleaseMutex is guaranteed to
// execute on the exact owning thread.
func acquireSysProxyMutex(ctx context.Context) (func(), error) {
	name, err := windows.UTF16PtrFromString(sysProxyMutexName)
	if err != nil {
		return nil, fmt.Errorf("encode sysproxy mutex name: %w", err)
	}
	runtime.LockOSThread()
	handle, err := windows.CreateMutex(nil, false, name)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		runtime.UnlockOSThread()
		return nil, fmt.Errorf("create sysproxy mutex: %w", err)
	}
	if handle == 0 {
		runtime.UnlockOSThread()
		return nil, errors.New("create sysproxy mutex returned null handle")
	}
	deadline := time.Now().Add(3 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	for {
		waitMs := uint32(50)
		rem := time.Until(deadline)
		if rem <= 0 {
			_ = windows.CloseHandle(handle)
			runtime.UnlockOSThread()
			return nil, context.DeadlineExceeded
		}
		if rem < 50*time.Millisecond {
			waitMs = uint32(rem / time.Millisecond)
			if waitMs == 0 {
				waitMs = 1
			}
		}
		if ctx.Err() != nil {
			_ = windows.CloseHandle(handle)
			runtime.UnlockOSThread()
			return nil, ctx.Err()
		}
		res, wErr := windows.WaitForSingleObject(handle, waitMs)
		if wErr != nil {
			_ = windows.CloseHandle(handle)
			runtime.UnlockOSThread()
			return nil, fmt.Errorf("wait sysproxy mutex: %w", wErr)
		}
		if res == windows.WAIT_OBJECT_0 || res == uint32(windows.WAIT_ABANDONED) {
			var once sync.Once
			return func() {
				once.Do(func() {
					_ = windows.ReleaseMutex(handle)
					_ = windows.CloseHandle(handle)
					runtime.UnlockOSThread()
				})
			}, nil
		}
	}
}

func loadOwnershipRecordRegistry() (*OwnershipRecord, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, ownershipRegistryPath, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer k.Close()
	raw, _, err := k.GetStringValue(ownershipValueName)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var rec OwnershipRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func saveOwnershipRecordRegistry(rec *OwnershipRecord) error {
	if rec == nil {
		return nil
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, ownershipRegistryPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(ownershipValueName, string(raw))
}

func deleteOwnershipRecordRegistry() error {
	k, err := registry.OpenKey(registry.CURRENT_USER, ownershipRegistryPath, registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	defer k.Close()
	if err := k.DeleteValue(ownershipValueName); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

func setRunOnceRegistry(cmd string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runOnceRegistryPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(runOnceValueName, cmd)
}

func deleteRunOnceRegistry() error {
	k, err := registry.OpenKey(registry.CURRENT_USER, runOnceRegistryPath, registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return err
	}
	defer k.Close()
	if err := k.DeleteValue(runOnceValueName); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

func utf16Len(s string) int {
	return len(utf16.Encode([]rune(s)))
}

func buildRunOnceCommand(exePath, dataDir string) string {
	exePath = strings.TrimSpace(exePath)
	if exePath == "" {
		return ""
	}
	baseArgs := []string{exePath, "--recover-sysproxy", "--from-runonce"}
	baseCmd := windows.ComposeCommandLine(baseArgs)
	trimmedDir := strings.TrimSpace(dataDir)
	if trimmedDir != "" {
		fullCmd := windows.ComposeCommandLine(append(baseArgs, "--data-dir", trimmedDir))
		if utf16Len(fullCmd) <= maxRunOnceUTF16Units {
			return fullCmd
		}
	}
	// OwnershipRecord.DataDir already stores the data directory without RunOnce's 260-char UTF-16 cap.
	if utf16Len(baseCmd) <= maxRunOnceUTF16Units {
		return baseCmd
	}
	return ""
}

// buildOwnershipRecord constructs the write-ahead ownership record.
// When allowInheritWhenDisabled is false (explicit Enable), prior snapshots are inherited
// ONLY while WinINet continuously points to an endpoint already owned by HacBox;
// if switching from an active HacBox target A to a different target B, Target stays A
// and PendingTarget is set to B until WinINet commits B (two-phase commit).
func buildOwnershipRecord(
	existing *OwnershipRecord,
	priorLAN lanProxy,
	target, bypass, dataDir string,
	nowMs int64,
	allowInheritWhenDisabled bool,
) *OwnershipRecord {
	rec := &OwnershipRecord{
		Target:          target,
		Bypass:          bypass,
		DataDir:         strings.TrimSpace(dataDir),
		UpdatedAtUnixMs: nowMs,
	}
	continuousActive := existing != nil && priorLAN.flags&proxyTypeProxy != 0 && existing.ownsEndpoint(priorLAN.server)
	continuousDisabled := existing != nil && existing.Target != "" && allowInheritWhenDisabled && priorLAN.flags&proxyTypeProxy == 0
	if continuousActive || continuousDisabled {
		rec.PrevFlags = existing.PrevFlags
		rec.PrevProxyEnable = existing.PrevProxyEnable
		rec.PrevProxyServer = existing.PrevProxyServer
		rec.PrevProxyOverride = existing.PrevProxyOverride
		if rec.DataDir == "" {
			rec.DataDir = existing.DataDir
		}
		// Keep the currently active WinINet endpoint as Target and stage the new target as
		// PendingTarget until WinINet commits, so a mid-switch kill cannot lose old-port proof.
		if continuousActive && priorLAN.server != "" && priorLAN.server != target {
			rec.Target = priorLAN.server
			rec.PendingTarget = target
		}
		return rec
	}

	rec.PrevFlags = uint32(priorLAN.flags)
	if priorLAN.flags&proxyTypeProxy != 0 && priorLAN.server != "" && priorLAN.server != target {
		rec.PrevProxyEnable = true
		rec.PrevProxyServer = priorLAN.server
		rec.PrevProxyOverride = priorLAN.bypass
	}
	return rec
}

// prepareOwnershipWriteAheadLocked durably writes OwnershipRecord and arms RunOnce
// BEFORE WinINet is modified, returning:
//   - commit(): promotes PendingTarget -> Target once WinINet succeeds (no-op if no port switch)
//   - rollback(): restores the previous record & RunOnce if WinINet returns an error
//
// Any persistence error aborts takeover before WinINet is touched.
func prepareOwnershipWriteAheadLocked(
	priorLAN lanProxy,
	target, bypass string,
	allowInheritWhenDisabled bool,
) (commit func(), rollback func(), err error) {
	existing, err := activeOwnDriver.loadRecord()
	if err != nil {
		return nil, nil, fmt.Errorf("read proxy ownership record: %w", err)
	}
	dataDir := currentDataDir()
	rec := buildOwnershipRecord(
		existing,
		priorLAN,
		target,
		bypass,
		dataDir,
		activeOwnDriver.nowUnixMs(),
		allowInheritWhenDisabled,
	)
	exe, err := activeOwnDriver.executablePath()
	if err != nil {
		return nil, nil, fmt.Errorf("resolve core executable for logon recovery: %w", err)
	}
	cmd := buildRunOnceCommand(exe, rec.DataDir)
	if cmd == "" {
		return nil, nil, errors.New("build RunOnce recovery command failed (empty or exceeds Windows UTF-16 limit)")
	}
	if err := activeOwnDriver.saveRecord(rec); err != nil {
		return nil, nil, fmt.Errorf("persist proxy ownership record: %w", err)
	}
	if err := activeOwnDriver.setRunOnce(cmd); err != nil {
		if existing != nil {
			_ = activeOwnDriver.saveRecord(existing)
		} else {
			_ = activeOwnDriver.deleteRecord()
		}
		return nil, nil, fmt.Errorf("register RunOnce proxy recovery: %w", err)
	}
	commit = func() {
		if rec.PendingTarget == "" {
			return
		}
		finalized := *rec
		finalized.Target = target
		finalized.PendingTarget = ""
		finalized.UpdatedAtUnixMs = activeOwnDriver.nowUnixMs()
		_ = activeOwnDriver.saveRecord(&finalized)
	}
	rollback = func() {
		if existing != nil {
			_ = activeOwnDriver.saveRecord(existing)
			if existingExe, eErr := activeOwnDriver.executablePath(); eErr == nil {
				if existingCmd := buildRunOnceCommand(existingExe, existing.DataDir); existingCmd != "" {
					_ = activeOwnDriver.setRunOnce(existingCmd)
				}
			}
			return
		}
		_ = activeOwnDriver.deleteRecord()
		_ = activeOwnDriver.deleteRunOnce()
	}
	return commit, rollback, nil
}

func clearOwnershipIfMatchesLocked(owner string, rec *OwnershipRecord, liveLAN lanProxy) {
	if owner != "" && rec != nil {
		if !rec.ownsEndpoint(owner) {
			return
		}
		// During an interrupted port switch (Target=A, PendingTarget=B), clearing B when
		// WinINet still holds A must only drop PendingTarget and keep A's ownership intact!
		if liveLAN.flags&proxyTypeProxy != 0 && liveLAN.server != "" && liveLAN.server != owner && rec.ownsEndpoint(liveLAN.server) {
			remaining := *rec
			remaining.Target = liveLAN.server
			remaining.PendingTarget = ""
			remaining.UpdatedAtUnixMs = activeOwnDriver.nowUnixMs()
			_ = activeOwnDriver.saveRecord(&remaining)
			return
		}
	}
	_ = activeOwnDriver.deleteRecord()
	_ = activeOwnDriver.deleteRunOnce()
}

// restoreOrClearProxyLocked updates WinINet when HacBox holds proof of ownership
// (or unconditionally when owner == ""), restoring any pre-takeover manual proxy
// and PAC auto-config flag while preserving live WPAD/PAC settings.
// Ownership metadata is never discarded on read or WinINet write errors, nor when
// another owned endpoint from an interrupted port switch is still live in WinINet.
func restoreOrClearProxyLocked(owner string) error {
	lan, err := activeOwnDriver.readLAN()
	if err != nil {
		return err
	}
	rec, err := activeOwnDriver.loadRecord()
	if err != nil {
		return fmt.Errorf("read proxy ownership record during clear: %w", err)
	}

	if owner != "" {
		hasPersistedProof := rec.ownsEndpoint(owner)
		hasInProcessProof := activeServer != "" && activeServer == owner
		if !hasPersistedProof && !hasInProcessProof {
			// Matching loopback port alone does not prove HacBox ever took over this endpoint.
			return nil
		}
	}

	if lan.flags&proxyTypeProxy == 0 || (owner != "" && lan.server != owner) {
		clearOwnershipIfMatchesLocked(owner, rec, lan)
		return nil
	}

	recMatches := rec != nil && (owner == "" || rec.ownsEndpoint(owner))
	// Preserve live WPAD/PAC flags and restore any prior PAC flag that HacBox cleared on Enable.
	autoFlags := lan.flags & (proxyTypeAutoDetect | proxyTypeAutoURL)
	if recMatches {
		autoFlags |= uintptr(rec.PrevFlags) & proxyTypeAutoURL
	}

	livePACAdded := lan.flags&proxyTypeAutoURL != 0
	restorePrevManual := recMatches &&
		rec.PrevProxyEnable &&
		rec.PrevProxyServer != "" &&
		rec.PrevProxyServer != lan.server &&
		!livePACAdded

	if restorePrevManual {
		flags := proxyTypeDirect | proxyTypeProxy | autoFlags
		if err := activeOwnDriver.applyWinINet(flags, rec.PrevProxyServer, rec.PrevProxyOverride); err != nil {
			return err
		}
	} else {
		flags := (lan.flags &^ proxyTypeProxy) | autoFlags
		if flags == 0 {
			flags = proxyTypeDirect
		}
		if err := activeOwnDriver.applyWinINet(flags, "", ""); err != nil {
			return err
		}
	}

	// WinINet was just cleared/restored; ownership for this record is now cleanly released.
	_ = activeOwnDriver.deleteRecord()
	_ = activeOwnDriver.deleteRunOnce()
	return nil
}

func isValidLoopbackTarget(target string) bool {
	host, rawPort, err := net.SplitHostPort(strings.TrimSpace(target))
	if err != nil || host != "127.0.0.1" {
		return false
	}
	port, err := strconv.Atoi(rawPort)
	return err == nil && port >= 1 && port <= 65535
}

func probeLoopbackPortOpen(ctx context.Context, target string) bool {
	if !isValidLoopbackTarget(target) {
		return false
	}
	dialCtx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	conn, err := (&net.Dialer{Timeout: 300 * time.Millisecond}).DialContext(dialCtx, "tcp4", target)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func probeLiveCoreStatus(ctx context.Context, dataDir string) (active bool, reachable bool) {
	if strings.TrimSpace(dataDir) == "" {
		return false, false
	}
	for _, name := range []string{"service-endpoint.json", "background-endpoint.json"} {
		epPath := filepath.Join(dataDir, name)
		raw, err := os.ReadFile(epPath)
		if err != nil {
			continue
		}
		var ep struct {
			Addr  string `json:"addr"`
			Token string `json:"token"`
		}
		if err := json.Unmarshal(raw, &ep); err != nil || !isValidLoopbackTarget(ep.Addr) || ep.Token == "" {
			continue
		}
		epDeferred, epReachable := queryCoreProbeStatus(ctx, ep.Addr, ep.Token)
		if epDeferred {
			return true, true
		}
		if epReachable {
			reachable = true
		}
	}
	return false, reachable
}

// queryCoreProbeStatus reports (transitional, reachable) for a local HacBox core endpoint.
// Transitional means the core is STARTING, waiting for wake recovery, or actively holding
// its control-plane lock (opInProgress). For stably RUNNING cores, it also records the
// core's active systemProxyTarget in lastProbeRunningTarget (guarded by mu) so
// RecoverStaleProxy can detect target-specific conflicts and re-verify before clearing.
func queryCoreProbeStatus(ctx context.Context, addr, token string) (active bool, reachable bool) {
	dialCtx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()
	conn, err := (&net.Dialer{Timeout: 400 * time.Millisecond}).DialContext(dialCtx, "tcp4", addr)
	if err != nil {
		return false, false
	}
	defer conn.Close()
	deadline := time.Now().Add(400 * time.Millisecond)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)

	reqRaw, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "core/probeStatus",
		"params":  map[string]string{"token": token},
	})
	if err != nil {
		return false, false
	}
	if _, err := conn.Write(append(reqRaw, '\n')); err != nil {
		return false, false
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return false, false
	}
	var resp struct {
		Result *struct {
			State              string `json:"state"`
			SystemProxyEnabled bool   `json:"systemProxyEnabled"`
			SystemProxyActive  bool   `json:"systemProxyActive"`
			SystemProxyTarget  string `json:"systemProxyTarget"`
			SystemProxyWaiting bool   `json:"systemProxyWaiting"`
			OpInProgress       bool   `json:"opInProgress"`
		} `json:"result"`
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(line, &resp); err != nil || resp.Error != nil || resp.Result == nil {
		return false, false
	}
	st := strings.ToUpper(strings.TrimSpace(resp.Result.State))
	if st == "STARTING" || resp.Result.SystemProxyWaiting || resp.Result.OpInProgress {
		return true, true
	}
	if st == "RUNNING" && resp.Result.SystemProxyEnabled && resp.Result.SystemProxyActive {
		if target := strings.TrimSpace(resp.Result.SystemProxyTarget); target != "" {
			lastProbeRunningTarget = target
		}
	}
	return false, true
}

// RecoverStaleProxy cleans up a persisted HacBox Windows system proxy after an
// unclean shutdown, power loss, crash, interrupted port switch, or failed shutdown cleanup.
// Outcomes:
//   - nil: no stale proxy remained, WinINet was restored/cleared, another app took over,
//     or the owned loopback listener is actively serving traffic.
//   - ErrProxyRecoveryDeferred: a local HacBox core is STARTING, recovering, busy, or
//     actively claims this exact target while TCP observation is inconsistent; caller
//     should re-check once settled.
//   - other error: lock, registry, or WinINet failure (ownership record preserved).
func RecoverStaleProxy(ctx context.Context, dataDir string, fromRunOnce bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	unlock, err := activeOwnDriver.lockCrossProc(ctx)
	if err != nil {
		return err
	}
	defer unlock()

	mu.Lock()
	defer mu.Unlock()

	rec, err := activeOwnDriver.loadRecord()
	if err != nil {
		return err
	}
	if rec == nil {
		_ = activeOwnDriver.deleteRunOnce()
		return nil
	}
	if !isValidLoopbackTarget(rec.Target) && !isValidLoopbackTarget(rec.PendingTarget) {
		_ = activeOwnDriver.deleteRecord()
		_ = activeOwnDriver.deleteRunOnce()
		return nil
	}

	userState, err := activeOwnDriver.readUser()
	if err != nil {
		return err
	}
	// If WinINet no longer points to ANY endpoint owned by this record (neither confirmed
	// Target nor mid-switch PendingTarget), leave WinINet untouched and clear our stale record.
	if userState.lan.flags&proxyTypeProxy == 0 || !rec.ownsEndpoint(userState.lan.server) {
		_ = activeOwnDriver.deleteRecord()
		_ = activeOwnDriver.deleteRunOnce()
		return nil
	}
	actualTarget := userState.lan.server
	if !isValidLoopbackTarget(actualTarget) {
		_ = activeOwnDriver.deleteRecord()
		_ = activeOwnDriver.deleteRunOnce()
		return nil
	}

	// If the owned loopback listener is actively accepting connections, leave it alone.
	if activeOwnDriver.probePortOpen(ctx, actualTarget) {
		return nil
	}

	effectiveDataDir := strings.TrimSpace(dataDir)
	if effectiveDataDir == "" {
		effectiveDataDir = strings.TrimSpace(rec.DataDir)
	}
	if effectiveDataDir == "" {
		effectiveDataDir = currentDataDir()
	}

	lastProbeRunningTarget = ""
	coreDeferred, coreReachable := activeOwnDriver.probeLiveCore(ctx, effectiveDataDir)
	matchedRunningTarget := coreReachable && lastProbeRunningTarget == actualTarget
	lastProbeRunningTarget = ""

	// Re-verify WinINet ownership after RPC: if another app took over or proxy was
	// disabled while probing, drop our stale record immediately instead of deferring.
	latestLAN, err := activeOwnDriver.readLAN()
	if err != nil {
		return err
	}
	if latestLAN.flags&proxyTypeProxy == 0 || !rec.ownsEndpoint(latestLAN.server) {
		_ = activeOwnDriver.deleteRecord()
		_ = activeOwnDriver.deleteRunOnce()
		return nil
	}
	actualTarget = latestLAN.server

	if coreDeferred && coreReachable {
		return ErrProxyRecoveryDeferred
	}

	// Re-verify port reachability after RPC so a listener that came up concurrently
	// during the probe is never torn down (TOCTOU guard). If a stably RUNNING core
	// explicitly reports owning this exact target while TCP still disagrees, defer.
	if activeOwnDriver.probePortOpen(ctx, actualTarget) {
		return nil
	}
	if matchedRunningTarget {
		return ErrProxyRecoveryDeferred
	}

	if err := restoreOrClearProxyLocked(actualTarget); err != nil {
		return fmt.Errorf("recover stale system proxy %s: %w", actualTarget, err)
	}
	activeServer = ""
	return nil
}
