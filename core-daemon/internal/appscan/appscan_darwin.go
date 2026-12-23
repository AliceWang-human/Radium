//go:build darwin

package appscan

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"golang.org/x/sys/unix"
)

func ScanInstalledAppPaths(dataDir string) ([]model.InstalledAppInfo, error) {
	return ScanInstalledApps(dataDir)
}

func ScanInstalledApps(dataDir string) ([]model.InstalledAppInfo, error) {
	iconDir := filepath.Join(dataDir, "app-icons")
	_ = os.MkdirAll(iconDir, 0o755)

	home, _ := os.UserHomeDir()
	roots := []string{"/Applications", "/System/Applications"}
	if home != "" {
		roots = append(roots, filepath.Join(home, "Applications"))
	}

	seen := make(map[string]bool)
	var apps []model.InstalledAppInfo

	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if !strings.HasSuffix(ent.Name(), ".app") {
				continue
			}
			bundlePath := filepath.Join(root, ent.Name())
			if seen[bundlePath] {
				continue
			}
			seen[bundlePath] = true

			info := readMacBundleInfo(bundlePath, iconDir)
			if info != nil {
				apps = append(apps, *info)
			}
		}
	}

	sort.Slice(apps, func(i, j int) bool {
		return strings.ToLower(apps[i].Name) < strings.ToLower(apps[j].Name)
	})
	return apps, nil
}

func readMacBundleInfo(bundlePath, iconDir string) *model.InstalledAppInfo {
	plistPath := filepath.Join(bundlePath, "Contents", "Info.plist")
	out, err := exec.Command("/usr/bin/plutil", "-convert", "json", "-o", "-", plistPath).Output()
	if err != nil {
		name := strings.TrimSuffix(filepath.Base(bundlePath), ".app")
		return &model.InstalledAppInfo{
			ID:         bundlePath,
			Name:       name,
			ExecPath:   filepath.Join(bundlePath, "Contents", "MacOS", name),
			InstallDir: bundlePath,
			Platform:   "darwin",
		}
	}
	var m map[string]any
	if json.Unmarshal(out, &m) != nil {
		return nil
	}
	getStr := func(k string) string {
		if s, ok := m[k].(string); ok {
			return strings.TrimSpace(s)
		}
		return ""
	}
	name := getStr("CFBundleDisplayName")
	if name == "" {
		name = getStr("CFBundleName")
	}
	if name == "" {
		name = strings.TrimSuffix(filepath.Base(bundlePath), ".app")
	}
	execName := getStr("CFBundleExecutable")
	execPath := bundlePath
	if execName != "" {
		execPath = filepath.Join(bundlePath, "Contents", "MacOS", execName)
	}
	bundleID := getStr("CFBundleIdentifier")

	iconData := ""
	cacheFile := iconCachePath(iconDir, bundlePath)
	iconFile := getStr("CFBundleIconFile")
	if iconFile != "" {
		if !strings.HasSuffix(strings.ToLower(iconFile), ".icns") {
			iconFile += ".icns"
		}
		icnsPath := filepath.Join(bundlePath, "Contents", "Resources", iconFile)
		if _, err := os.Stat(icnsPath); err == nil && isIconCacheStale(cacheFile, icnsPath) {
			cmd := exec.Command("/usr/bin/sips", "-z", "64", "64", "-s", "format", "png", icnsPath, "--out", cacheFile)
			if os.Getuid() != os.Geteuid() {
				cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{
					Uid: uint32(os.Getuid()), Gid: uint32(os.Getgid()),
				}}
			}
			_ = cmd.Run()
		}
	}
	iconData = readCachedIconDataURI(cacheFile)

	return &model.InstalledAppInfo{
		ID:         bundlePath,
		Name:       name,
		ExecPath:   execPath,
		InstallDir: bundlePath,
		BundleID:   bundleID,
		IconData:   iconData,
		Platform:   "darwin",
	}
}

func ListRunningProcesses(dataDir string) ([]model.RunningProcessInfo, error) {
	iconDir := filepath.Join(dataDir, "app-icons")
	out, err := exec.Command("/bin/ps", "-axo", "pid=,comm=").Output()
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	var list []model.RunningProcessInfo
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		pid64, err := strconv.ParseUint(fields[0], 10, 32)
		if err != nil || pid64 == 0 {
			continue
		}
		execPath := macProcPidPath(uint32(pid64))
		if execPath == "" {
			continue
		}
		if strings.HasPrefix(execPath, "/System/Library/") || strings.HasPrefix(execPath, "/usr/libexec/") {
			continue
		}
		if seen[execPath] {
			continue
		}
		seen[execPath] = true
		dir := filepath.Dir(execPath)
		iconData := ""
		if idx := strings.Index(execPath, ".app/"); idx > 0 {
			bundlePath := execPath[:idx+4]
			dir = bundlePath
			iconData = readCachedIconDataURI(iconCachePath(iconDir, bundlePath))
		}
		list = append(list, model.RunningProcessInfo{
			PID:      uint32(pid64),
			Name:     filepath.Base(execPath),
			ExecPath: execPath,
			Dir:      dir,
			IconData: iconData,
		})
	}
	sort.Slice(list, func(i, j int) bool {
		return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name)
	})
	return list, nil
}

func macProcPidPath(pid uint32) string {
	const (
		procpidpathinfo     = 0xb
		procpidpathinfosize = 1024
		proccallnumpidinfo  = 0x2
	)
	buf := make([]byte, procpidpathinfosize)
	_, _, errno := syscall.Syscall6(
		syscall.SYS_PROC_INFO,
		proccallnumpidinfo,
		uintptr(pid),
		procpidpathinfo,
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		procpidpathinfosize,
	)
	if errno != 0 {
		return ""
	}
	return unix.ByteSliceToString(buf)
}
