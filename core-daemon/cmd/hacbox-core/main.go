package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/elevate"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/rpc"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
	"github.com/hacrubin/hacbox/core-daemon/internal/sysproxy"
)

func defaultDataDir() string {
	cfgDir, err := os.UserConfigDir()
	if err != nil || cfgDir == "" {
		home, _ := os.UserHomeDir()
		if runtime.GOOS == "darwin" {
			return filepath.Join(home, model.MacSupportFolder)
		}
		return filepath.Join(home, ".hacbox")
	}
	if runtime.GOOS == "darwin" {
		return filepath.Join(cfgDir, model.MacDataName)
	}
	return filepath.Join(cfgDir, "HacBox")
}

// Do not follow a stale launcher or a directory symlink into the production profile.
func validateLabDir(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != defaultDataDir() {
		return errors.New(model.MacProductName + " requires its own application support directory")
	}
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New(model.MacProductName + " data path must be a directory, not a symlink")
	}
	return nil
}

func defaultRulesetDir() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	dir := filepath.Dir(exe)
	candidates := []string{
		filepath.Join(dir, "rulesets"),
		filepath.Join(dir, "..", "rulesets"),
		filepath.Join(dir, "..", "Resources", "rulesets"),
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && st.IsDir() {
			return c
		}
	}
	return ""
}

func validateLabActions(setProxy, syncProxy string, install, uninstall bool) error {
	if model.IsMacRelease() && (setProxy != "" || syncProxy != "" || install || uninstall) {
		return errors.New(model.MacProductName + " only supports network mode changes through the running application")
	}
	if setProxy != "" || syncProxy != "" {
		return model.ErrLabSystemProxy
	}
	if install || uninstall {
		return model.ErrLabTUN
	}
	return nil
}

func main() {
	var (
		stdioMode        = flag.Bool("stdio", false, "Run JSON-RPC 2.0 server over stdin/stdout")
		serviceMode      = flag.Bool("service", false, "Run as Windows Service (or standalone local TCP daemon)")
		installService   = flag.Bool("install-service", false, "Install and start HacBoxCoreService (requires elevation)")
		uninstallService = flag.Bool("uninstall-service", false, "Stop and uninstall HacBoxCoreService")
		applyUpdate      = flag.String("apply-update", "", "Apply Windows desktop update plan JSON natively (no PowerShell)")
		applyUpdatePriv  = flag.String("apply-update-privileged", "", "Execute privileged Windows update mirror/service restart step")
		extractZip       = flag.String("extract-zip", "", "Extract a ZIP archive natively into --extract-dest")
		extractDest      = flag.String("extract-dest", "", "Destination directory for --extract-zip")
		syncSysProxy     = flag.String("sync-sysproxy", "", "Check or restore a local proxy (host:port) in the current Windows session")
		setSysProxy      = flag.String("set-sysproxy", "", "Enable OS system proxy (host:port) in current user session and exit")
		sysProxyBypass   = flag.String("sysproxy-bypass", "", "Extra semicolon-separated bypass domains for --set-sysproxy")
		clearSysProxy    = flag.Bool("clear-sysproxy", false, "Disable OS system proxy in current user session and exit")
		recoverSysProxy  = flag.Bool("recover-sysproxy", false, "Clean up a stale HacBox OS system proxy if no live core is active and exit")
		fromRunOnce      = flag.Bool("from-runonce", false, "Indicates logon recovery triggered via Windows RunOnce")
		showVersion      = flag.Bool("version", false, "Print embedded sing-box and runtime version")
		dataDir          = flag.String("data-dir", "", "Directory for persisted state, rulesets, and icon cache")
		rulesetDir       = flag.String("ruleset-dir", "", "Directory containing bundled .srs rule-set assets")
		userSID          = flag.String("user-sid", "", "Windows user SID for system proxy updates when running as service")
	)
	flag.Parse()

	if *showVersion {
		fmt.Println(engine.Version())
		return
	}

	explicitDataDir := strings.TrimSpace(*dataDir)
	resolvedDataDir := explicitDataDir
	if resolvedDataDir == "" {
		resolvedDataDir = defaultDataDir()
	}
	if runtime.GOOS == "darwin" {
		if err := validateLabActions(*setSysProxy, *syncSysProxy, *installService, *uninstallService); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := validateLabDir(resolvedDataDir); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := validateNetworkHome(resolvedDataDir); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	sysproxy.SetDataDir(resolvedDataDir)

	if *recoverSysProxy {
		var err error
		backoffs := []time.Duration{0}
		if *fromRunOnce {
			// Windows deletes RunOnce before execution; if the core is briefly busy or
			// starting during logon, perform a short bounded recheck within this process.
			backoffs = []time.Duration{0, 250 * time.Millisecond, 750 * time.Millisecond, 1500 * time.Millisecond}
		}
		for _, delay := range backoffs {
			if delay > 0 {
				time.Sleep(delay)
			}
			// Pass the raw explicit --data-dir so an omitted flag falls back to
			// OwnershipRecord.DataDir before defaulting to the standard user config dir.
			err = sysproxy.RecoverStaleProxy(context.Background(), explicitDataDir, *fromRunOnce)
			if !errors.Is(err, sysproxy.ErrProxyRecoveryDeferred) {
				break
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "recover-sysproxy failed:", err)
			os.Exit(sysproxy.HelperExitCode(err))
		}
		return
	}

	if *syncSysProxy != "" {
		bypass := sysproxy.MergeBypassDomains(sysproxy.SplitBypassArg(*sysProxyBypass))
		if err := sysproxy.SyncUserProxy(context.Background(), *syncSysProxy, bypass, *clearSysProxy); err != nil {
			os.Exit(sysproxy.HelperExitCode(err))
		}
		return
	}

	if *setSysProxy != "" {
		host, portStr, err := net.SplitHostPort(*setSysProxy)
		if err != nil {
			fmt.Fprintln(os.Stderr, "invalid --set-sysproxy address:", err)
			os.Exit(1)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			fmt.Fprintln(os.Stderr, "invalid --set-sysproxy port:", portStr)
			os.Exit(1)
		}
		bypass := sysproxy.MergeBypassDomains(sysproxy.SplitBypassArg(*sysProxyBypass))
		if err := sysproxy.Enable(host, port, bypass, *userSID); err != nil {
			fmt.Fprintln(os.Stderr, "set-sysproxy failed:", err)
			os.Exit(1)
		}
		return
	}

	if *clearSysProxy {
		if err := sysproxy.Clear(*userSID); err != nil {
			fmt.Fprintln(os.Stderr, "clear-sysproxy failed:", err)
			os.Exit(1)
		}
		return
	}

	if *extractZip != "" {
		if *extractDest == "" {
			fmt.Fprintln(os.Stderr, "--extract-dest is required with --extract-zip")
			os.Exit(1)
		}
		if err := elevate.ExtractZip(*extractZip, *extractDest); err != nil {
			fmt.Fprintln(os.Stderr, "extract-zip failed:", err)
			os.Exit(1)
		}
		return
	}

	if *applyUpdatePriv != "" {
		if err := elevate.ApplyWindowsUpdate(*applyUpdatePriv, true); err != nil {
			fmt.Fprintln(os.Stderr, "apply-update-privileged failed:", err)
			os.Exit(1)
		}
		return
	}

	if *applyUpdate != "" {
		if err := elevate.ApplyWindowsUpdate(*applyUpdate, false); err != nil {
			fmt.Fprintln(os.Stderr, "apply-update failed:", err)
			os.Exit(1)
		}
		return
	}

	resolvedRulesetDir := *rulesetDir
	if resolvedRulesetDir == "" {
		resolvedRulesetDir = defaultRulesetDir()
	}

	if *installService {
		exe, _ := os.Executable()
		if err := elevate.InstallAndStartServiceDirect(exe, resolvedDataDir, resolvedRulesetDir, *userSID); err != nil {
			fmt.Fprintln(os.Stderr, "install-service failed:", err)
			os.Exit(1)
		}
		return
	}

	if *uninstallService {
		if err := elevate.UninstallServiceDirect(); err != nil {
			fmt.Fprintln(os.Stderr, "uninstall-service failed:", err)
			os.Exit(1)
		}
		return
	}

	// Apply bounded Go runtime memory defaults when not explicitly overridden by env vars,
	// keeping desktop core-daemon resident memory lean after connection or URLTest bursts.
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(64 * 1024 * 1024)
	}
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(50)
	}

	if runtime.GOOS == "darwin" {
		release, err := lockMacState(resolvedDataDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(78)
		}
		defer release()
		fmt.Fprintln(os.Stderr, "mac_state_unlocking")
	}
	srv, err := rpc.NewServer(resolvedDataDir, resolvedRulesetDir, *userSID)
	if err != nil {
		if runtime.GOOS == "darwin" {
			fmt.Fprintln(os.Stderr, store.StartupCode(err))
			os.Exit(78)
		}
		fmt.Fprintln(os.Stderr, "init hacbox-core server failed:", err)
		os.Exit(1)
	}
	if runtime.GOOS == "darwin" {
		fmt.Fprintln(os.Stderr, "mac_state_unlocked")
	}
	defer srv.Shutdown()

	if *serviceMode {
		if runtime.GOOS == "windows" && elevate.IsRunningAsService() {
			if err := elevate.RunWindowsServiceWithPower(
				srv.ServeTCPService,
				srv.Shutdown,
				func(ev, source string) {
					srv.HandlePowerEvent(ev, source)
				},
				srv.LogDiagnostic,
			); err != nil {
				fmt.Fprintln(os.Stderr, "windows service error:", err)
				os.Exit(1)
			}
			return
		}
		var powerSub *elevate.PowerNotifier
		if sub, err := elevate.StartPowerNotifier(func(ev string) {
			srv.HandlePowerEvent(ev, "windows-powernotify")
		}); err != nil {
			srv.LogDiagnostic(3, fmt.Sprintf("[power] native Windows suspend/resume notification unavailable: %v", err))
		} else if sub != nil {
			powerSub = sub
			srv.LogDiagnostic(4, "[power] registered native Windows suspend/resume notification (PowerRegisterSuspendResumeNotification)")
			defer func() {
				if err := powerSub.Close(); err != nil {
					srv.LogDiagnostic(3, fmt.Sprintf("[power] unregister native suspend/resume notification failed: %v", err))
				}
			}()
		}
		stopCh := make(chan struct{})
		var stopOnce sync.Once
		stopService := func() {
			stopOnce.Do(func() {
				if powerSub != nil {
					_ = powerSub.Close()
				}
				close(stopCh)
				srv.Shutdown()
			})
		}
		if watcher, err := elevate.StartSessionEndWatcher(stopService); err != nil {
			srv.LogDiagnostic(3, fmt.Sprintf("[power] Windows session-end watcher unavailable: %v", err))
		} else if watcher != nil {
			defer watcher.Close()
		}
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		go func() {
			<-sigCh
			stopService()
		}()
		if err := srv.ServeTCPService(stopCh); err != nil {
			fmt.Fprintln(os.Stderr, "service error:", err)
			os.Exit(1)
		}
		return
	}

	// Default mode: --stdio (JSON-RPC 2.0 over stdin/stdout)
	_ = *stdioMode
	// Electron can close both output pipes during a background handoff.
	// Keep failed writes local to the stream, including third-party stderr logs.
	if runtime.GOOS != "windows" {
		signal.Ignore(syscall.SIGPIPE)
	}
	var stdioPowerSub *elevate.PowerNotifier
	if sub, err := elevate.StartPowerNotifier(func(ev string) {
		srv.HandlePowerEvent(ev, "windows-powernotify")
	}); err != nil {
		srv.LogDiagnostic(3, fmt.Sprintf("[power] native Windows suspend/resume notification unavailable: %v", err))
	} else if sub != nil {
		stdioPowerSub = sub
		srv.LogDiagnostic(4, "[power] registered native Windows suspend/resume notification (PowerRegisterSuspendResumeNotification)")
		defer func() {
			if err := stdioPowerSub.Close(); err != nil {
				srv.LogDiagnostic(3, fmt.Sprintf("[power] unregister native suspend/resume notification failed: %v", err))
			}
		}()
	}
	if watcher, err := elevate.StartSessionEndWatcher(func() {
		if stdioPowerSub != nil {
			_ = stdioPowerSub.Close()
		}
		srv.Shutdown()
	}); err != nil {
		srv.LogDiagnostic(3, fmt.Sprintf("[power] Windows session-end watcher unavailable: %v", err))
	} else if watcher != nil {
		defer watcher.Close()
	}
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		if stdioPowerSub != nil {
			_ = stdioPowerSub.Close()
		}
		finishCore(srv)
		os.Exit(0) // only a completed shutdown reaches this point
	}()

	if err := srv.ServeStdio(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "stdio rpc closed:", err)
	}
	finishCore(srv)
}

func finishCore(srv *rpc.Server) {
	code, reason := srv.ShutdownWithin(20 * time.Second).Exit()
	if code != 0 {
		fmt.Fprintln(os.Stderr, reason)
		os.Exit(code)
	}
}
