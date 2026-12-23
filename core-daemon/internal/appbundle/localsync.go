//go:build !darwin

package appbundle

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// InspectLocalToolSync checks whether a supported local CLI tool (git, npm_pnpm, python_uv, cargo_go)
// currently has a local proxy configured in the logged-in user's config files.
func InspectLocalToolSync(toolID, dataDir string) (active bool, target string) {
	home := ResolveUserHome(dataDir)
	if home == "" {
		return false, ""
	}
	switch toolID {
	case "git":
		cfgPath := filepath.Join(home, ".gitconfig")
		val := readSimpleIniKey(cfgPath, "http", "proxy")
		if val == "" {
			val = readSimpleIniKey(cfgPath, "https", "proxy")
		}
		return val != "", val

	case "npm_pnpm":
		val := readKeyValueLine(filepath.Join(home, ".npmrc"), "https-proxy")
		if val == "" {
			val = readKeyValueLine(filepath.Join(home, ".npmrc"), "proxy")
		}
		return val != "", val

	case "python_uv":
		pipCfg := pipConfigPath(dataDir, home)
		val := readSimpleIniKey(pipCfg, "global", "proxy")
		return val != "", val

	case "cargo_go":
		cargoCfg := filepath.Join(home, ".cargo", "config.toml")
		val := readSimpleIniKey(cargoCfg, "http", "proxy")
		val = strings.Trim(val, `"'`)
		return val != "", val
	}
	return false, ""
}

// ApplyLocalToolSync writes or clears the local proxy config for a supported CLI toolchain,
// pointing it straight to HacBox's local mixed proxy port (zero TUN / zero driver required).
func ApplyLocalToolSync(toolID, dataDir string, enable bool, port int) error {
	home := ResolveUserHome(dataDir)
	if home == "" {
		return fmt.Errorf("unable to locate user home directory")
	}
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", port)

	switch toolID {
	case "git":
		cfgPath := filepath.Join(home, ".gitconfig")
		if enable {
			if err := runGitConfig(cfgPath, "http.proxy", proxyURL); err != nil {
				return err
			}
			return runGitConfig(cfgPath, "https.proxy", proxyURL)
		}
		_ = runGitConfigUnset(cfgPath, "http.proxy")
		_ = runGitConfigUnset(cfgPath, "https.proxy")
		return nil

	case "npm_pnpm":
		npmrc := filepath.Join(home, ".npmrc")
		if enable {
			if err := upsertKeyValueLine(npmrc, "proxy", proxyURL); err != nil {
				return err
			}
			return upsertKeyValueLine(npmrc, "https-proxy", proxyURL)
		}
		_ = removeKeyValueLine(npmrc, "proxy")
		_ = removeKeyValueLine(npmrc, "https-proxy")
		return nil

	case "python_uv":
		pipCfg := pipConfigPath(dataDir, home)
		if enable {
			return upsertIniSectionKey(pipCfg, "global", "proxy", proxyURL, false)
		}
		return removeIniSectionKey(pipCfg, "global", "proxy")

	case "cargo_go":
		cargoCfg := filepath.Join(home, ".cargo", "config.toml")
		if enable {
			return upsertIniSectionKey(cargoCfg, "http", "proxy", proxyURL, true)
		}
		return removeIniSectionKey(cargoCfg, "http", "proxy")

	default:
		return fmt.Errorf("local config sync not supported for %s", toolID)
	}
}

// ResyncActiveLocalTools updates any synced CLI tools that currently point at 127.0.0.1:*
// whenever HacBox's mixed proxy port changes.
func ResyncActiveLocalTools(dataDir string, newPort int) {
	if newPort <= 0 {
		return
	}
	for _, id := range []string{"git", "npm_pnpm", "python_uv", "cargo_go"} {
		active, target := InspectLocalToolSync(id, dataDir)
		if active && strings.Contains(target, "127.0.0.1:") {
			_ = ApplyLocalToolSync(id, dataDir, true, newPort)
		}
	}
}

// ResyncLocalTools keeps the existing best-effort behavior on non-Mac desktops.
func ResyncLocalTools(dataDir string, newPort int) error {
	ResyncActiveLocalTools(dataDir, newPort)
	return nil
}

func pipConfigPath(dataDir, home string) string {
	if runtime.GOOS == "windows" {
		if dataDir != "" {
			return filepath.Join(filepath.Dir(dataDir), "pip", "pip.ini")
		}
		return filepath.Join(home, "AppData", "Roaming", "pip", "pip.ini")
	}
	return filepath.Join(home, ".config", "pip", "pip.conf")
}

func runGitConfig(cfgPath, key, val string) error {
	if _, err := exec.LookPath("git"); err == nil {
		cmd := exec.Command("git", "config", "--file", cfgPath, key, val)
		if out, err := cmd.CombinedOutput(); err == nil {
			return nil
		} else {
			// Fallback to direct INI edit if git binary fails under service account
			_ = out
		}
	}
	parts := strings.SplitN(key, ".", 2)
	if len(parts) == 2 {
		return upsertIniSectionKey(cfgPath, parts[0], parts[1], val, false)
	}
	return nil
}

func runGitConfigUnset(cfgPath, key string) error {
	if _, err := exec.LookPath("git"); err == nil {
		cmd := exec.Command("git", "config", "--file", cfgPath, "--unset-all", key)
		if err := cmd.Run(); err == nil {
			return nil
		}
	}
	parts := strings.SplitN(key, ".", 2)
	if len(parts) == 2 {
		return removeIniSectionKey(cfgPath, parts[0], parts[1])
	}
	return nil
}

func readKeyValueLine(path, key string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	keyLow := strings.ToLower(key)
	for _, line := range strings.Split(string(raw), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, ";") {
			continue
		}
		k, v, ok := strings.Cut(trim, "=")
		if ok && strings.ToLower(strings.TrimSpace(k)) == keyLow {
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return ""
}

func upsertKeyValueLine(path, key, val string) error {
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	raw, _ := os.ReadFile(path)
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	keyLow := strings.ToLower(key)
	updated := false
	out := make([]string, 0, len(lines)+1)
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if k, _, ok := strings.Cut(trim, "="); ok && strings.ToLower(strings.TrimSpace(k)) == keyLow {
			if !updated {
				out = append(out, fmt.Sprintf("%s=%s", key, val))
				updated = true
			}
			continue
		}
		out = append(out, line)
	}
	if !updated {
		if len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
			out[len(out)-1] = fmt.Sprintf("%s=%s", key, val)
		} else {
			out = append(out, fmt.Sprintf("%s=%s", key, val))
		}
	}
	return os.WriteFile(path, []byte(strings.TrimRight(strings.Join(out, "\n"), "\n")+"\n"), 0o644)
}

func removeKeyValueLine(path, key string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	keyLow := strings.ToLower(key)
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if k, _, ok := strings.Cut(trim, "="); ok && strings.ToLower(strings.TrimSpace(k)) == keyLow {
			continue
		}
		out = append(out, line)
	}
	return os.WriteFile(path, []byte(strings.TrimRight(strings.Join(out, "\n"), "\n")+"\n"), 0o644)
}

func readSimpleIniKey(path, section, key string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	curSec := ""
	secLow := strings.ToLower(section)
	keyLow := strings.ToLower(key)
	for _, line := range strings.Split(string(raw), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, ";") {
			continue
		}
		if strings.HasPrefix(trim, "[") && strings.HasSuffix(trim, "]") {
			curSec = strings.ToLower(strings.TrimSpace(trim[1 : len(trim)-1]))
			continue
		}
		if curSec != secLow {
			continue
		}
		if k, v, ok := strings.Cut(trim, "="); ok && strings.ToLower(strings.TrimSpace(k)) == keyLow {
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return ""
}

func upsertIniSectionKey(path, section, key, val string, quoteVal bool) error {
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	raw, _ := os.ReadFile(path)
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	formattedVal := val
	if quoteVal {
		formattedVal = fmt.Sprintf(`"%s"`, val)
	}
	newLine := fmt.Sprintf("\t%s = %s", key, formattedVal)
	secLow := strings.ToLower(section)
	keyLow := strings.ToLower(key)

	curSec := ""
	secFound := false
	keyUpdated := false
	secEndIdx := -1
	out := make([]string, 0, len(lines)+3)

	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "[") && strings.HasSuffix(trim, "]") {
			if curSec == secLow && !keyUpdated {
				out = append(out, newLine)
				keyUpdated = true
			}
			curSec = strings.ToLower(strings.TrimSpace(trim[1 : len(trim)-1]))
			if curSec == secLow {
				secFound = true
			}
			out = append(out, line)
			continue
		}
		if curSec == secLow {
			if k, _, ok := strings.Cut(trim, "="); ok && strings.ToLower(strings.TrimSpace(k)) == keyLow {
				if !keyUpdated {
					out = append(out, newLine)
					keyUpdated = true
				}
				continue
			}
			secEndIdx = len(out)
		}
		out = append(out, line)
	}
	_ = secEndIdx
	if curSec == secLow && !keyUpdated {
		out = append(out, newLine)
		keyUpdated = true
	}
	if !secFound {
		out = append(out, fmt.Sprintf("[%s]", section), newLine)
	}
	return os.WriteFile(path, []byte(strings.TrimRight(strings.Join(out, "\n"), "\n")+"\n"), 0o644)
}

func removeIniSectionKey(path, section, key string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	secLow := strings.ToLower(section)
	keyLow := strings.ToLower(key)
	curSec := ""
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "[") && strings.HasSuffix(trim, "]") {
			curSec = strings.ToLower(strings.TrimSpace(trim[1 : len(trim)-1]))
			out = append(out, line)
			continue
		}
		if curSec == secLow {
			if k, _, ok := strings.Cut(trim, "="); ok && strings.ToLower(strings.TrimSpace(k)) == keyLow {
				continue
			}
		}
		out = append(out, line)
	}
	return os.WriteFile(path, []byte(strings.TrimRight(strings.Join(out, "\n"), "\n")+"\n"), 0o644)
}
