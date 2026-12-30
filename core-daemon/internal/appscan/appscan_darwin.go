//go:build darwin

package appscan

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"golang.org/x/sys/unix"
)

func ScanInstalledAppPaths(_ string) ([]model.InstalledAppInfo, error) {
	return scanMacBundles("")
}

func ScanInstalledApps(dataDir string) ([]model.InstalledAppInfo, error) {
	iconDir := filepath.Join(dataDir, "app-icons")
	_ = os.MkdirAll(iconDir, 0o700)
	return scanMacBundles(iconDir)
}

func scanMacBundles(iconDir string) ([]model.InstalledAppInfo, error) {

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
			if !ent.IsDir() || !strings.HasSuffix(ent.Name(), ".app") {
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

func bundleFile(root *os.Root, name string, limit int64) *os.File {
	st, err := root.Lstat(name)
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > limit {
		return nil
	}
	file, err := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	if info, err := file.Stat(); err != nil || !os.SameFile(st, info) || info.Size() > limit {
		file.Close()
		return nil
	}
	return file
}

func macTool(ctx context.Context, tool string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, tool, args...)
	if os.Getuid() != os.Geteuid() {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(os.Getuid()), Gid: uint32(os.Getgid())}}
	}
	return cmd
}

func readMacBundleInfo(bundlePath, iconDir string) *model.InstalledAppInfo {
	base := strings.TrimSuffix(filepath.Base(bundlePath), ".app")
	fallback := &model.InstalledAppInfo{ID: bundlePath, Name: base, ExecPath: filepath.Join(bundlePath, "Contents", "MacOS", base), InstallDir: bundlePath, Platform: "darwin"}
	root, err := os.OpenRoot(bundlePath)
	if err != nil {
		return fallback
	}
	defer root.Close()
	const maxPlist = 1 << 20
	plist := bundleFile(root, "Contents/Info.plist", maxPlist)
	if plist == nil {
		return fallback
	}
	defer plist.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := macTool(ctx, "/usr/bin/plutil", "-convert", "json", "-o", "-", "-")
	cmd.Stdin = io.LimitReader(plist, maxPlist+1)
	out, err := cmd.Output()
	var m map[string]any
	if err != nil || json.Unmarshal(out, &m) != nil {
		return fallback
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
	if filepath.IsLocal(execName) && filepath.Base(execName) == execName && execName != "." {
		execPath = filepath.Join(bundlePath, "Contents", "MacOS", execName)
	}
	bundleID := getStr("CFBundleIdentifier")

	var iconData string
	if iconDir != "" {
		iconData = macBundleIcon(ctx, root, getStr("CFBundleIconFile"), iconCachePath(iconDir, bundlePath))
	}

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

// sips expects a named file. Pass a bounded copy of the already-open
// resource, never a path supplied by the bundle.
func iconTemp(dir, ext string, src io.Reader) (string, error) {
	f, err := os.CreateTemp(dir, ".app-icon-*."+ext)
	if err != nil {
		return "", err
	}
	if src != nil {
		_, err = io.Copy(f, src)
	}
	if err == nil && os.Getuid() != os.Geteuid() {
		err = f.Chown(os.Getuid(), -1)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func macBundleIcon(ctx context.Context, root *os.Root, name, cache string) string {
	if !filepath.IsLocal(name) || filepath.Base(name) != name || name == "." {
		return ""
	}
	if !strings.HasSuffix(strings.ToLower(name), ".icns") {
		name += ".icns"
	}
	resources, err := root.OpenRoot("Contents/Resources")
	if err != nil {
		return ""
	}
	defer resources.Close()
	icon := bundleFile(resources, name, 16<<20)
	if icon == nil {
		return ""
	}
	defer icon.Close()
	src, err := icon.Stat()
	if err != nil {
		return ""
	}
	if dst, e := os.Lstat(cache); e == nil && dst.Mode().IsRegular() && !src.ModTime().After(dst.ModTime()) {
		if data := readCachedIconDataURI(cache); data != "" {
			return data
		}
	}
	dir := filepath.Dir(cache)
	input, err := iconTemp(dir, "icns", io.LimitReader(icon, 16<<20))
	if err != nil {
		return ""
	}
	defer os.Remove(input)
	output, err := iconTemp(dir, "png", nil)
	if err != nil {
		return ""
	}
	defer os.Remove(output)
	cmd := macTool(ctx, "/usr/bin/sips", "-z", "64", "64", "-s", "format", "png", input, "--out", output)
	if cmd.Run() != nil {
		return ""
	}
	data := readCachedIconDataURI(output)
	if data != "" {
		_ = os.Rename(output, cache)
	}
	return data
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
