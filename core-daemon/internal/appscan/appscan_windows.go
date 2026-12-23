//go:build windows

package appscan

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// ScanInstalledAppPaths discovers Windows app executables and install directories via
// Registry Uninstall keys and Start Menu shortcuts WITHOUT extracting PNG icons.
// Core per-app matching only needs paths, avoiding slow icon-extraction PowerShell passes.
// If Start Menu enumeration fails or times out, partial Registry results are returned along
// with a non-nil error so callers do not cache an incomplete snapshot as authoritative.
func ScanInstalledAppPaths(dataDir string) ([]model.InstalledAppInfo, error) {
	byExec := make(map[string]model.InstalledAppInfo)
	addCandidate := func(name, execPath string) {
		p := cleanWindowsExecPath(execPath)
		if p == "" || !strings.HasSuffix(strings.ToLower(p), ".exe") {
			return
		}
		lower := strings.ToLower(p)
		base := strings.ToLower(filepath.Base(p))
		if isIgnoredWindowsHelper(base) {
			return
		}
		if _, err := os.Stat(p); err != nil {
			return
		}
		n := strings.TrimSpace(name)
		if n == "" {
			n = strings.TrimSuffix(filepath.Base(p), filepath.Ext(p))
		}
		if _, exists := byExec[lower]; !exists {
			byExec[lower] = model.InstalledAppInfo{
				ID:         lower,
				Name:       n,
				ExecPath:   p,
				InstallDir: filepath.Dir(p),
				Platform:   "windows",
			}
		}
	}

	// 1. Scan Registry Uninstall keys (HKLM 64/32 + HKCU)
	scanUninstallKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, addCandidate)
	scanUninstallKey(registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`, addCandidate)
	scanUninstallKey(registry.CURRENT_USER, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, addCandidate)

	// 2. Scan Start Menu .lnk shortcuts via a single hidden PowerShell pass (Base64 UTF-8 safe)
	shortcutErr := scanStartMenuShortcuts(dataDir, addCandidate)

	apps := make([]model.InstalledAppInfo, 0, len(byExec))
	for _, a := range byExec {
		apps = append(apps, a)
	}
	sort.Slice(apps, func(i, j int) bool {
		return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name)
	})
	return apps, shortcutErr
}

func ScanInstalledApps(dataDir string) ([]model.InstalledAppInfo, error) {
	iconDir := filepath.Join(dataDir, "app-icons")
	_ = os.MkdirAll(iconDir, 0o755)

	apps, discoverErr := ScanInstalledAppPaths(dataDir)

	// 3. Batch-extract missing or stale app icons into disk cache (single hidden PowerShell invocation)
	var missingIcons []struct {
		Exec string `json:"exec"`
		Out  string `json:"out"`
	}
	for _, a := range apps {
		cacheFile := iconCachePath(iconDir, a.ExecPath)
		if isIconCacheStale(cacheFile, a.ExecPath) {
			missingIcons = append(missingIcons, struct {
				Exec string `json:"exec"`
				Out  string `json:"out"`
			}{Exec: a.ExecPath, Out: cacheFile})
		}
	}
	if len(missingIcons) > 0 {
		if len(missingIcons) > 160 {
			missingIcons = missingIcons[:160]
		}
		extractWindowsIconsBatch(missingIcons)
	}

	for i := range apps {
		cacheFile := iconCachePath(iconDir, apps[i].ExecPath)
		apps[i].IconData = readCachedIconDataURI(cacheFile)
	}

	return apps, discoverErr
}

func ListRunningProcesses(dataDir string) ([]model.RunningProcessInfo, error) {
	iconDir := filepath.Join(dataDir, "app-icons")
	_ = os.MkdirAll(iconDir, 0o755)

	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return nil, err
	}

	seen := make(map[string]bool)
	var out []model.RunningProcessInfo
	var missingIcons []struct {
		Exec string `json:"exec"`
		Out  string `json:"out"`
	}
	for {
		pid := entry.ProcessID
		name := windows.UTF16ToString(entry.ExeFile[:])
		execPath := queryProcessPath(pid)
		key := strings.ToLower(execPath)
		if key == "" {
			key = strings.ToLower(name)
		}
		if execPath != "" && !seen[key] && !isIgnoredWindowsHelper(strings.ToLower(name)) {
			seen[key] = true
			cacheFile := iconCachePath(iconDir, execPath)
			if len(missingIcons) < 40 && isIconCacheStale(cacheFile, execPath) {
				missingIcons = append(missingIcons, struct {
					Exec string `json:"exec"`
					Out  string `json:"out"`
				}{Exec: execPath, Out: cacheFile})
			}
			out = append(out, model.RunningProcessInfo{
				PID:      pid,
				Name:     name,
				ExecPath: execPath,
				Dir:      filepath.Dir(execPath),
			})
		}
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}

	if len(missingIcons) > 0 {
		extractWindowsIconsBatch(missingIcons)
	}
	for i := range out {
		out[i].IconData = readCachedIconDataURI(iconCachePath(iconDir, out[i].ExecPath))
	}

	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func queryProcessPath(pid uint32) string {
	if pid == 0 || pid == 4 {
		return ""
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}

func scanUninstallKey(root registry.Key, subPath string, add func(name, execPath string)) {
	k, err := registry.OpenKey(root, subPath, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return
	}
	defer k.Close()

	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return
	}
	for _, sub := range names {
		sk, err := registry.OpenKey(k, sub, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		dispName, _, _ := sk.GetStringValue("DisplayName")
		dispIcon, _, _ := sk.GetStringValue("DisplayIcon")
		installLoc, _, _ := sk.GetStringValue("InstallLocation")
		sysComp, _, _ := sk.GetIntegerValue("SystemComponent")
		_ = sk.Close()
		if sysComp == 1 || strings.TrimSpace(dispName) == "" {
			continue
		}
		if exe := cleanWindowsExecPath(dispIcon); strings.HasSuffix(strings.ToLower(exe), ".exe") {
			add(dispName, exe)
			continue
		}
		if loc := strings.Trim(strings.TrimSpace(installLoc), `"`); loc != "" {
			if matches, err := filepath.Glob(filepath.Join(loc, "*.exe")); err == nil {
				for _, m := range matches {
					if !isIgnoredWindowsHelper(strings.ToLower(filepath.Base(m))) {
						add(dispName, m)
						break
					}
				}
			}
		}
	}
}

func scanStartMenuShortcuts(dataDir string, add func(name, execPath string)) error {
	// Include logged-in user's Start Menu inferred from dataDir (%APPDATA%\HacBox) so LocalSystem service scans it too
	extraUserPrograms := ""
	if dataDir != "" {
		extraUserPrograms = filepath.Join(filepath.Dir(dataDir), "Microsoft", "Windows", "Start Menu", "Programs")
	}
	extraB64 := base64.StdEncoding.EncodeToString([]byte(extraUserPrograms))

	// Use pure ASCII Base64 over stdout so Windows PowerShell 5.1 CP936/GBK codepage NEVER mangles CJK/Unicode names!
	// Keep COM initialization and directory enumeration errors fatal so failures are never masked as an empty list.
	script := `
$ErrorActionPreference = 'Stop'
$sh = New-Object -ComObject WScript.Shell
$extra = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('` + extraB64 + `'))
$dirs = @(
  [Environment]::GetFolderPath('CommonPrograms'),
  [Environment]::GetFolderPath('Programs'),
  $extra
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique
$res = New-Object System.Collections.Generic.List[Object]
foreach ($d in $dirs) {
  Get-ChildItem -Path $d -Filter '*.lnk' -Recurse | ForEach-Object {
    try {
      $sc = $sh.CreateShortcut($_.FullName)
      $t = $sc.TargetPath
      if ($t -and $t.ToLower().EndsWith('.exe') -and (Test-Path $t)) {
        $res.Add(@{ name = $_.BaseName; exec = $t })
      }
    } catch {}
  }
}
$json = if ($res.Count -eq 0) { '[]' } else { $res | ConvertTo-Json -Compress }
[Console]::Out.Write([Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($json)))
`
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("start menu shortcut scan timed out: %w", ctx.Err())
		}
		return fmt.Errorf("start menu shortcut scan failed: %w", err)
	}
	b64Str := strings.TrimSpace(string(out))
	if b64Str == "" {
		return fmt.Errorf("start menu shortcut scan returned empty output")
	}
	decoded, err := base64.StdEncoding.DecodeString(b64Str)
	if err != nil {
		return fmt.Errorf("decode start menu shortcut output: %w", err)
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(decoded, []byte{0xEF, 0xBB, 0xBF}))
	type lnkItem struct {
		Name string `json:"name"`
		Exec string `json:"exec"`
	}
	var items []lnkItem
	if bytes.HasPrefix(trimmed, []byte("[")) {
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return fmt.Errorf("parse start menu shortcut list: %w", err)
		}
	} else if bytes.HasPrefix(trimmed, []byte("{")) {
		var single lnkItem
		if err := json.Unmarshal(trimmed, &single); err != nil {
			return fmt.Errorf("parse start menu shortcut item: %w", err)
		}
		items = append(items, single)
	} else {
		return fmt.Errorf("unexpected start menu shortcut json")
	}
	for _, it := range items {
		add(it.Name, it.Exec)
	}
	return nil
}

func extractWindowsIconsBatch(jobs []struct {
	Exec string `json:"exec"`
	Out  string `json:"out"`
}) {
	payload, err := json.Marshal(jobs)
	if err != nil {
		return
	}
	b64Payload := base64.StdEncoding.EncodeToString(payload)
	script := `
$ErrorActionPreference = 'SilentlyContinue'
Add-Type -AssemblyName System.Drawing
$rawB64 = [Console]::In.ReadToEnd().Trim()
if (-not $rawB64) { exit 0 }
$json = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($rawB64))
$items = $json | ConvertFrom-Json
foreach ($it in $items) {
  try {
    if (-not (Test-Path $it.exec)) { continue }
    $ico = [System.Drawing.Icon]::ExtractAssociatedIcon($it.exec)
    if ($ico -ne $null) {
      $bmp = $ico.ToBitmap()
      $bmp.Save($it.out, [System.Drawing.Imaging.ImageFormat]::Png)
      $bmp.Dispose()
      $ico.Dispose()
    }
  } catch {}
}
`
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Stdin = strings.NewReader(b64Payload)
	_ = cmd.Run()
}

func cleanWindowsExecPath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, `"`) {
		if idx := strings.Index(s[1:], `"`); idx >= 0 {
			s = s[1 : idx+1]
		}
	}
	if idx := strings.Index(s, ","); idx > 0 {
		s = s[:idx]
	}
	s = strings.Trim(strings.TrimSpace(s), `"`)
	return filepath.Clean(s)
}

func isIgnoredWindowsHelper(baseLower string) bool {
	if strings.Contains(baseLower, "unins") ||
		strings.Contains(baseLower, "uninstall") ||
		strings.Contains(baseLower, "update.exe") ||
		strings.Contains(baseLower, "crashpad") ||
		strings.Contains(baseLower, "squirrel") ||
		strings.Contains(baseLower, "setup.exe") ||
		strings.Contains(baseLower, "installer") {
		return true
	}
	switch baseLower {
	case "svchost.exe", "csrss.exe", "smss.exe", "wininit.exe", "services.exe",
		"lsass.exe", "winlogon.exe", "dwm.exe", "conhost.exe", "fontdrvhost.exe",
		"sihost.exe", "ctfmon.exe", "taskhostw.exe", "runtimebroker.exe", "dllhost.exe",
		"msiexec.exe", "cmd.exe", "explorer.exe", "hacbox-core.exe",
		"mmc.exe", "control.exe", "regedit.exe", "taskmgr.exe", "msinfo32.exe",
		"dfrgui.exe", "cleanmgr.exe", "perfmon.exe", "resmon.exe", "eventvwr.exe",
		"compmgmt.msc", "wf.msc", "narrator.exe", "osk.exe", "magnify.exe",
		"psr.exe", "mstsc.exe", "quickassist.exe", "charmap.exe":
		return true
	}
	return false
}
