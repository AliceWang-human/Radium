//go:build windows

package elevate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

var (
	procShellExecuteExW = shell32DLL.NewProc("ShellExecuteExW")
	procSHChangeNotify  = shell32DLL.NewProc("SHChangeNotify")
	errElevatedTimeout  = errors.New("elevated updater timed out")
)

const (
	seeMaskNoCloseProcess = 0x00000040
	seeMaskNoAsync        = 0x00000100
	shcneAssocChanged     = 0x08000000
)

type shellExecuteInfoW struct {
	cbSize         uint32
	fMask          uint32
	hwnd           uintptr
	lpVerb         *uint16
	lpFile         *uint16
	lpParameters   *uint16
	lpDirectory    *uint16
	nShow          int32
	hInstApp       uintptr
	lpIDList       uintptr
	lpClass        *uint16
	hkeyClass      uintptr
	dwHotKey       uint32
	hIconOrMonitor uintptr
	hProcess       windows.Handle
}

type updateLogger struct {
	path string
}

func (l *updateLogger) logf(format string, args ...any) {
	if strings.TrimSpace(l.path) == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(l.path), 0o755)
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, "%s %s\r\n", time.Now().Format("2006-01-02 15:04:05"), fmt.Sprintf(format, args...))
}

type mirrorBackupEntry struct {
	dstPath    string
	backupPath string
}

type mirrorJournal struct {
	backupDir string
	replaced  []mirrorBackupEntry
	created   []string
}

func (j *mirrorJournal) rollback(logger *updateLogger) error {
	if j == nil {
		return nil
	}
	logger.logf("Rolling back partial update (created=%d replaced=%d)", len(j.created), len(j.replaced))
	var errs []string
	for i := len(j.created) - 1; i >= 0; i-- {
		if err := os.RemoveAll(j.created[i]); err != nil && !os.IsNotExist(err) {
			logger.logf("Rollback remove warning for %s: %v", j.created[i], err)
			errs = append(errs, fmt.Sprintf("remove %s: %v", j.created[i], err))
		}
	}
	restoreFailed := false
	for i := len(j.replaced) - 1; i >= 0; i-- {
		entry := j.replaced[i]
		_ = os.MkdirAll(filepath.Dir(entry.dstPath), 0o755)
		if err := copyFileDirect(entry.backupPath, entry.dstPath); err != nil {
			restoreFailed = true
			logger.logf("Rollback restore failed for %s (backup kept at %s): %v", entry.dstPath, entry.backupPath, err)
			errs = append(errs, fmt.Sprintf("restore %s: %v", entry.dstPath, err))
		}
	}
	if !restoreFailed && j.backupDir != "" {
		_ = os.RemoveAll(j.backupDir)
	} else if restoreFailed && j.backupDir != "" {
		logger.logf("Preserving rollback backup directory for manual recovery: %s", j.backupDir)
	}
	if len(errs) > 0 {
		return fmt.Errorf("rollback incomplete (backup=%s): %s", j.backupDir, strings.Join(errs, "; "))
	}
	return nil
}

func (j *mirrorJournal) commit() {
	if j != nil && j.backupDir != "" {
		_ = os.RemoveAll(j.backupDir)
	}
}

// ApplyWindowsUpdate performs an in-place Windows upgrade natively via Win32 APIs
// without invoking PowerShell, VBScript, or wscript.exe.
//
// Invariants enforced:
//   - Single writer only: when elevation is required, UAC cancellation/failure/timeout aborts
//     cleanly without falling back to a competing unprivileged write.
//   - Transactional mirror: replaced files are backed up before mutation and rolled back
//     completely if any copy error or service restart failure occurs.
//   - Non-elevated relaunch: the normal-privilege parent relaunches HacBox.exe --show detached.
func ApplyWindowsUpdate(planPath string, privilegedOnly bool) error {
	raw, err := os.ReadFile(planPath)
	if err != nil {
		return fmt.Errorf("read update plan: %w", err)
	}
	var plan WindowsUpdatePlan
	if err := json.Unmarshal(raw, &plan); err != nil {
		return fmt.Errorf("parse update plan: %w", err)
	}
	if strings.TrimSpace(plan.InstallDir) == "" {
		return fmt.Errorf("update plan missing installDir")
	}

	logger := &updateLogger{path: plan.LogPath}

	if privilegedOnly {
		return runPrivilegedUpdateStep(&plan, logger)
	}

	logger.logf("=== Native HacBox update start pid=%d installDir=%s ===", plan.PidToWait, plan.InstallDir)

	if plan.PidToWait > 0 {
		waitForPIDExit(uint32(plan.PidToWait), 20*time.Second)
	}
	terminateInstallDirGuiProcesses(plan.InstallDir, plan.ExePath)
	time.Sleep(350 * time.Millisecond)

	// MSI direct passive upgrade flow
	if strings.TrimSpace(plan.MsiPath) != "" {
		logger.logf("Running native MSI upgrade: %s", plan.MsiPath)
		cmd := exec.Command(
			"msiexec.exe",
			"/i", plan.MsiPath,
			"/passive",
			fmt.Sprintf("APPLICATIONFOLDER=%s", plan.InstallDir),
		)
		if err := cmd.Run(); err != nil {
			logger.logf("msiexec failed: %v", err)
			return fmt.Errorf("msiexec failed: %w", err)
		}
		notifyShellIconsChanged()
		relaunchHacBox(&plan, logger)
		logger.logf("=== Native MSI update finished ===")
		return nil
	}

	if strings.TrimSpace(plan.SourceDir) == "" {
		return fmt.Errorf("update plan missing sourceDir")
	}

	writable := isDirWritableNative(plan.InstallDir)
	binExePath := filepath.Join(plan.InstallDir, "resources", "bin", "hacbox-core.exe")
	svcRunning, svcPointsHere := inspectServiceBinding(binExePath)
	changedCore, _ := diffCoreBinaries(plan.SourceDir, plan.InstallDir)
	coreChanged := len(changedCore) > 0
	needElevation := !writable || (svcRunning && svcPointsHere && coreChanged)

	logger.logf("State writable=%v svcRunning=%v svcPointsHere=%v coreChanged=%v isElevated=%v",
		writable, svcRunning, svcPointsHere, coreChanged, IsElevated())

	var applyErr error
	if needElevation && !IsElevated() {
		selfExe, exeErr := os.Executable()
		if exeErr != nil {
			return fmt.Errorf("resolve updater executable: %w", exeErr)
		}
		params := fmt.Sprintf(`--apply-update-privileged "%s"`, planPath)
		logger.logf("Requesting single native UAC on HacBox Core binary: %s", filepath.Base(selfExe))
		applyErr = runElevatedAndWait(selfExe, params, 120*time.Second)
		if applyErr == nil {
			logger.logf("Privileged update step succeeded")
		} else {
			// Strictly abort on UAC cancellation, failure, or timeout — never launch a second
			// unprivileged writer or leave service/binary versions mismatched.
			logger.logf("Privileged update step aborted: %v", applyErr)
		}
	} else {
		applyErr = runPrivilegedUpdateStep(&plan, logger)
	}

	if applyErr != nil {
		logger.logf("ERROR: update apply failed (preserving package for retry): %v", applyErr)
		// Never remove StageDir if the elevated child timed out and may still be reading from it.
		if !plan.KeepSource && strings.TrimSpace(plan.StageDir) != "" && !errors.Is(applyErr, errElevatedTimeout) {
			_ = os.RemoveAll(plan.StageDir)
		}
		return applyErr
	}

	if !plan.KeepSource && strings.TrimSpace(plan.StageDir) != "" {
		_ = os.RemoveAll(plan.StageDir)
	}
	if strings.TrimSpace(plan.PkgPath) != "" {
		_ = os.Remove(plan.PkgPath)
	}

	notifyShellIconsChanged()
	relaunchHacBox(&plan, logger)
	logger.logf("=== Native HacBox update complete ===")
	return nil
}

func runPrivilegedUpdateStep(plan *WindowsUpdatePlan, logger *updateLogger) error {
	binDir := filepath.Join(plan.InstallDir, "resources", "bin")
	binExePath := filepath.Join(binDir, "hacbox-core.exe")
	svcRunning, svcPointsHere := inspectServiceBinding(binExePath)
	changedCore, skipRel := diffCoreBinaries(plan.SourceDir, plan.InstallDir)
	coreChanged := len(changedCore) > 0
	manageService := svcRunning && svcPointsHere && coreChanged

	if manageService && !IsElevated() {
		return fmt.Errorf("administrator privileges required to update running %s", ServiceName)
	}

	// Pre-flight structural validation before stopping service or mutating any files.
	if err := preflightMirrorCompatibility(plan.SourceDir, plan.InstallDir, skipRel); err != nil {
		return err
	}

	if manageService {
		logger.logf("Stopping %s via SCM", ServiceName)
		if err := stopServiceNative(ServiceName, 12*time.Second); err != nil {
			return fmt.Errorf("failed to stop %s before update: %w", ServiceName, err)
		}
	}

	cleanupStaleBinBackups(binDir)

	journal, err := mirrorDirectoryTransactional(plan.SourceDir, plan.InstallDir, skipRel, logger)
	if err != nil {
		rbErr := journal.rollback(logger)
		var svcErr error
		if manageService && rbErr == nil {
			svcErr = startServiceNative(ServiceName, 10*time.Second)
		}
		if rbErr != nil {
			return fmt.Errorf("%w (%v)", err, rbErr)
		}
		if svcErr != nil {
			return fmt.Errorf("%w (previous %s restart failed: %v)", err, ServiceName, svcErr)
		}
		return err
	}

	if manageService {
		rollbackServiceUpdate := func(reason string, cause error) error {
			stopErr := stopServiceNative(ServiceName, 8*time.Second)
			rbErr := journal.rollback(logger)
			var restartErr error
			if rbErr == nil {
				restartErr = startServiceNative(ServiceName, 10*time.Second)
			}
			var details []string
			if stopErr != nil {
				details = append(details, fmt.Sprintf("stop failed service: %v", stopErr))
			}
			if rbErr != nil {
				details = append(details, rbErr.Error())
			}
			if restartErr != nil {
				details = append(details, fmt.Sprintf("restart previous %s: %v", ServiceName, restartErr))
			}
			if len(details) > 0 {
				if cause != nil {
					return fmt.Errorf("%s: %w (recovery incomplete: %s)", reason, cause, strings.Join(details, "; "))
				}
				return fmt.Errorf("%s (recovery incomplete: %s)", reason, strings.Join(details, "; "))
			}
			if cause != nil {
				return fmt.Errorf("%s (previous version restored): %w", reason, cause)
			}
			return fmt.Errorf("%s (previous version restored)", reason)
		}
		cleanupStaleBinBackups(binDir)
		logger.logf("Starting %s via SCM", ServiceName)
		if startErr := startServiceNative(ServiceName, 12*time.Second); startErr != nil {
			logger.logf("Start service failed, rolling back: %v", startErr)
			return rollbackServiceUpdate(fmt.Sprintf("failed to start updated %s", ServiceName), startErr)
		}
		newHash := fileSHA256Hex(binExePath)
		dataDir := ""
		if strings.TrimSpace(plan.EndpointPath) != "" {
			dataDir = filepath.Dir(plan.EndpointPath)
		}
		ready := true
		if dataDir != "" && newHash != "" {
			ready = false
			deadline := time.Now().Add(12 * time.Second)
			for time.Now().Before(deadline) {
				if endpointReachable(dataDir, 0, newHash) {
					ready = true
					break
				}
				time.Sleep(250 * time.Millisecond)
			}
		}
		logger.logf("Restarted %s ready=%v", ServiceName, ready)
		if !ready {
			logger.logf("Updated %s failed readiness check, rolling back", ServiceName)
			return rollbackServiceUpdate(fmt.Sprintf("updated %s failed readiness verification", ServiceName), nil)
		}
	}

	journal.commit()
	return nil
}

func waitForPIDExit(pid uint32, timeout time.Duration) {
	if pid == 0 {
		return
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	_, _ = windows.WaitForSingleObject(h, uint32(timeout/time.Millisecond))
}

func terminateInstallDirGuiProcesses(installDir, exePath string) {
	normDir := strings.ToLower(filepath.Clean(installDir))
	normExe := strings.ToLower(filepath.Clean(exePath))
	selfPID := uint32(os.Getpid())

	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return
	}
	for {
		pid := entry.ProcessID
		name := strings.ToLower(windows.UTF16ToString(entry.ExeFile[:]))
		if pid != 0 && pid != selfPID && name == "hacbox.exe" {
			if img := strings.ToLower(filepath.Clean(queryProcessImagePath(pid))); img != "" {
				if img == normExe || strings.HasPrefix(img, normDir+string(os.PathSeparator)) {
					if h, openErr := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, pid); openErr == nil {
						_ = windows.TerminateProcess(h, 0)
						_, _ = windows.WaitForSingleObject(h, 3000)
						_ = windows.CloseHandle(h)
					}
				}
			}
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
}

func queryProcessImagePath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func isDirWritableNative(dir string) bool {
	probe := filepath.Join(dir, fmt.Sprintf(".hacbox-write-probe-%d", time.Now().UnixNano()))
	if err := os.WriteFile(probe, []byte("ok"), 0o644); err != nil {
		return false
	}
	_ = os.Remove(probe)
	return true
}

func inspectServiceBinding(expectedCoreExe string) (running bool, pointsHere bool) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, false
	}
	defer windows.CloseServiceHandle(scm)

	namePtr, err := windows.UTF16PtrFromString(ServiceName)
	if err != nil {
		return false, false
	}
	svcHandle, err := windows.OpenService(scm, namePtr, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	if err != nil {
		return false, false
	}
	defer windows.CloseServiceHandle(svcHandle)

	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(svcHandle, &st); err == nil {
		running = st.CurrentState == windows.SERVICE_RUNNING
	}

	var needed uint32
	_ = windows.QueryServiceConfig(svcHandle, nil, 0, &needed)
	if needed > 0 {
		buf := make([]byte, needed)
		cfg := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
		if err := windows.QueryServiceConfig(svcHandle, cfg, needed, &needed); err == nil && cfg.BinaryPathName != nil {
			binLine := strings.ToLower(windows.UTF16PtrToString(cfg.BinaryPathName))
			target := strings.ToLower(filepath.Clean(expectedCoreExe))
			pointsHere = strings.Contains(binLine, target)
		}
	}
	return running, pointsHere
}

func stopServiceNative(name string, timeout time.Duration) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return nil
	}
	defer s.Close()

	_, _ = s.Control(svc.Stop)
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, qErr := s.Query()
		if qErr != nil || st.State == svc.Stopped {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("service %s did not stop within %v", name, timeout)
}

func startServiceNative(name string, timeout time.Duration) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()

	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close()

	if err := s.Start(); err != nil {
		if st, qErr := s.Query(); qErr != nil || st.State != svc.Running {
			return err
		}
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, qErr := s.Query()
		if qErr == nil && st.State == svc.Running {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("service %s did not enter RUNNING within %v", name, timeout)
}

func diffCoreBinaries(sourceDir, installDir string) (changed []string, skipRel map[string]bool) {
	skipRel = make(map[string]bool)
	for _, fname := range []string{"hacbox-core.exe", "WinDivert.dll", "WinDivert64.sys"} {
		rel := strings.ToLower(filepath.Join("resources", "bin", fname))
		srcPath := filepath.Join(sourceDir, "resources", "bin", fname)
		dstPath := filepath.Join(installDir, "resources", "bin", fname)
		if _, err := os.Stat(srcPath); err != nil {
			continue
		}
		if _, err := os.Stat(dstPath); err == nil {
			srcHash := fileSHA256Hex(srcPath)
			dstHash := fileSHA256Hex(dstPath)
			if srcHash != "" && strings.EqualFold(srcHash, dstHash) {
				skipRel[rel] = true
				continue
			}
		}
		changed = append(changed, fname)
	}
	return changed, skipRel
}

func preflightMirrorCompatibility(sourceDir, installDir string, skipRel map[string]bool) error {
	return filepath.WalkDir(sourceDir, func(srcPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(sourceDir, srcPath)
		if err != nil || rel == "." {
			return err
		}
		if skipRel[strings.ToLower(rel)] {
			return nil
		}
		dstPath := filepath.Join(installDir, rel)
		st, statErr := os.Stat(dstPath)
		if statErr != nil {
			return nil
		}
		if d.IsDir() && !st.IsDir() {
			return fmt.Errorf("mirror conflict: destination %s is a file, expected directory", rel)
		}
		if !d.IsDir() && st.IsDir() {
			return fmt.Errorf("mirror conflict: destination %s is a directory, expected file", rel)
		}
		return nil
	})
}

func mirrorDirectoryTransactional(sourceDir, installDir string, skipRel map[string]bool, logger *updateLogger) (*mirrorJournal, error) {
	if err := preflightMirrorCompatibility(sourceDir, installDir, skipRel); err != nil {
		return nil, err
	}
	backupDir, err := os.MkdirTemp("", "hacbox-update-backup-*")
	if err != nil {
		return nil, fmt.Errorf("create rollback backup dir: %w", err)
	}
	journal := &mirrorJournal{backupDir: backupDir}

	walkErr := filepath.WalkDir(sourceDir, func(srcPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(sourceDir, srcPath)
		if err != nil || rel == "." {
			return err
		}
		dstPath := filepath.Join(installDir, rel)
		if d.IsDir() {
			if _, statErr := os.Stat(dstPath); os.IsNotExist(statErr) {
				if err := os.MkdirAll(dstPath, 0o755); err != nil {
					return err
				}
				journal.created = append(journal.created, dstPath)
			}
			return nil
		}
		if skipRel[strings.ToLower(rel)] {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
			return err
		}

		// Snapshot existing file into backupDir before overwriting so rollback can restore 100% faithfully.
		if st, statErr := os.Stat(dstPath); statErr == nil {
			if st.IsDir() {
				return fmt.Errorf("mirror %s: destination is a directory", rel)
			}
			backupPath := filepath.Join(backupDir, rel)
			if err := os.MkdirAll(filepath.Dir(backupPath), 0o755); err != nil {
				return fmt.Errorf("backup dir %s: %w", rel, err)
			}
			if err := copyFileDirect(dstPath, backupPath); err != nil {
				return fmt.Errorf("backup %s: %w", rel, err)
			}
			journal.replaced = append(journal.replaced, mirrorBackupEntry{
				dstPath:    dstPath,
				backupPath: backupPath,
			})
		} else {
			journal.created = append(journal.created, dstPath)
		}

		if err := copyFileWithRetry(srcPath, dstPath); err != nil {
			return fmt.Errorf("mirror %s: %w", rel, err)
		}
		return nil
	})
	if walkErr != nil {
		return journal, walkErr
	}
	return journal, nil
}

// mirrorDirectory wraps mirrorDirectoryTransactional with automatic rollback on failure.
func mirrorDirectory(sourceDir, installDir string, skipRel map[string]bool, _ bool, logger *updateLogger) error {
	journal, err := mirrorDirectoryTransactional(sourceDir, installDir, skipRel, logger)
	if err != nil {
		journal.rollback(logger)
		return err
	}
	journal.commit()
	return nil
}

func copyFileWithRetry(srcPath, dstPath string) error {
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		err := copyFileDirect(srcPath, dstPath)
		if err == nil {
			return nil
		}
		lastErr = err
		time.Sleep(250 * time.Millisecond)
	}
	return lastErr
}

func copyFileDirect(srcPath, dstPath string) error {
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()

	info, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, info.Mode())
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func runElevatedAndWait(exe, params string, timeout time.Duration) error {
	verbPtr, err := syscall.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	exePtr, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	paramPtr, err := syscall.UTF16PtrFromString(params)
	if err != nil {
		return err
	}
	sei := shellExecuteInfoW{
		cbSize:       uint32(unsafe.Sizeof(shellExecuteInfoW{})),
		fMask:        seeMaskNoCloseProcess | seeMaskNoAsync,
		lpVerb:       verbPtr,
		lpFile:       exePtr,
		lpParameters: paramPtr,
		nShow:        0, // SW_HIDE
	}
	ok, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
	if ok == 0 {
		return fmt.Errorf("UAC elevation failed or cancelled: %v", callErr)
	}
	if sei.hProcess == 0 {
		return nil
	}
	defer windows.CloseHandle(sei.hProcess)

	waitStatus, waitErr := windows.WaitForSingleObject(sei.hProcess, uint32(timeout/time.Millisecond))
	if waitErr != nil {
		return fmt.Errorf("wait elevated updater: %w", waitErr)
	}
	if waitStatus == uint32(windows.WAIT_TIMEOUT) {
		return fmt.Errorf("%w after %v", errElevatedTimeout, timeout)
	}
	var exitCode uint32
	if err := windows.GetExitCodeProcess(sei.hProcess, &exitCode); err == nil && exitCode != 0 {
		return fmt.Errorf("elevated updater exited with code %d", exitCode)
	}
	return nil
}

func notifyShellIconsChanged() {
	_, _, _ = procSHChangeNotify.Call(shcneAssocChanged, 0, 0, 0)
}

func relaunchHacBox(plan *WindowsUpdatePlan, logger *updateLogger) {
	if strings.TrimSpace(plan.ExePath) == "" {
		return
	}
	if _, err := os.Stat(plan.ExePath); err != nil {
		logger.logf("ERROR: exePath missing after update: %s", plan.ExePath)
		return
	}
	args := plan.RelaunchArgs
	if len(args) == 0 {
		args = []string{"--show"}
	}
	logger.logf("Relaunching %s %v", plan.ExePath, args)

	// Detach cleanly into a new process group (breaking away from parent job objects when allowed)
	// so the relaunched Electron GUI never inherits the updater's console, pipes, or lifetime.
	baseFlags := uint32(windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP)
	for _, flags := range []uint32{baseFlags | windows.CREATE_BREAKAWAY_FROM_JOB, baseFlags} {
		cmd := exec.Command(plan.ExePath, args...)
		cmd.Dir = plan.InstallDir
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: flags}
		if err := cmd.Start(); err == nil {
			return
		} else if flags == baseFlags {
			logger.logf("Relaunch failed: %v", err)
		}
	}
}
