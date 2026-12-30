package appbundle

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

var ErrToolChanged = errors.New("tool configuration changed outside this profile; sync paused, file left untouched")

type bundleSpec struct {
	ID             string
	Name           string
	Category       string // ai_ide | dev_tools | chat_media | browser | gaming
	WinProcesses   []string
	WinDirKeywords []string // matched against installed app paths / names
	WinRelHomeDirs []string // relative to resolved user home (e.g. ".gemini/antigravity", "AppData/Local/Programs/Antigravity")
	MacAppNames    []string
	MacProcesses   []string
	MacRelHomeDirs []string
	CLIProbeNames  []string
	SupportsSync   bool
}

var catalog = []bundleSpec{
	// Development
	{
		ID:             "antigravity",
		Name:           "Antigravity",
		Category:       "ai_ide",
		WinProcesses:   []string{"Antigravity.exe", "language_server.exe", "language_server_windows_x64.exe", "language_server_windows_arm64.exe", "agy.exe", "antigravity-cli.exe"},
		WinDirKeywords: []string{"antigravity"},
		WinRelHomeDirs: []string{
			`AppData\Local\Programs\Antigravity`,
			`.antigravity`,
			`.gemini\antigravity`,
		},
		MacAppNames:    []string{"Antigravity.app"},
		MacProcesses:   []string{"language_server", "language_server_macos_arm", "language_server_macos_arm64", "language_server_macos_x64", "agy", "antigravity-cli"},
		MacRelHomeDirs: []string{".antigravity", ".gemini/antigravity"},
	},
	{
		ID:             "cursor",
		Name:           "Cursor",
		Category:       "ai_ide",
		WinProcesses:   []string{"Cursor.exe", "cursor-tunnel.exe"},
		WinDirKeywords: []string{`\cursor\`, `cursor.exe`},
		WinRelHomeDirs: []string{`AppData\Local\Programs\cursor`},
		MacAppNames:    []string{"Cursor.app"},
		MacProcesses:   []string{"cursor-tunnel"},
	},
	{
		ID:             "vscode",
		Name:           "VS Code",
		Category:       "ai_ide",
		WinProcesses:   []string{"Code.exe", "code-tunnel.exe", "cloudcode_cli.exe"},
		WinDirKeywords: []string{"microsoft vs code", `code.exe`, `cloud-code`},
		WinRelHomeDirs: []string{`AppData\Local\Programs\Microsoft VS Code`, `AppData\Local\cloud-code`},
		MacAppNames:    []string{"Visual Studio Code.app"},
		MacProcesses:   []string{"code-tunnel", "cloudcode_cli"},
	},
	{
		ID:             "windsurf",
		Name:           "Windsurf",
		Category:       "ai_ide",
		WinProcesses:   []string{"Windsurf.exe"},
		WinDirKeywords: []string{"windsurf"},
		WinRelHomeDirs: []string{`AppData\Local\Programs\Windsurf`, `.codeium`},
		MacAppNames:    []string{"Windsurf.app"},
	},
	{
		ID:             "trae",
		Name:           "Trae",
		Category:       "ai_ide",
		WinProcesses:   []string{"Trae.exe"},
		WinDirKeywords: []string{`\trae\`, `trae.exe`},
		WinRelHomeDirs: []string{`AppData\Local\Programs\Trae`},
		MacAppNames:    []string{"Trae.app"},
	},
	{
		ID:             "codex_claude",
		Name:           "Developer command-line tools",
		Category:       "ai_ide",
		WinProcesses:   []string{"codex.exe", "claude.exe", "gemini.exe", "opencode.exe"},
		WinDirKeywords: []string{"codex", "claude"},
		WinRelHomeDirs: []string{`AppData\Local\Programs\claude-desktop`, `AppData\Local\AnthropicClaude`},
		MacAppNames:    []string{"Claude.app", "Codex.app"},
		MacProcesses:   []string{"codex", "claude", "gemini", "opencode"},
		CLIProbeNames:  []string{"codex", "claude", "gemini", "opencode"},
	},
	{
		ID:             "jetbrains",
		Name:           "JetBrains IDE",
		Category:       "ai_ide",
		WinProcesses:   []string{"idea64.exe", "pycharm64.exe", "goland64.exe", "webstorm64.exe", "clion64.exe", "rider64.exe", "datagrip64.exe", "studio64.exe", "jetbrains-toolbox.exe"},
		WinDirKeywords: []string{"jetbrains", "android studio"},
		WinRelHomeDirs: []string{`AppData\Local\Programs\IntelliJ IDEA Ultimate`, `AppData\Local\JetBrains`},
		MacAppNames:    []string{"IntelliJ IDEA.app", "PyCharm.app", "GoLand.app", "WebStorm.app", "CLion.app", "Android Studio.app"},
	},

	// Dev Tools (with optional 1-click local proxy config sync)
	{
		ID:             "git",
		Name:           "Git",
		Category:       "dev_tools",
		WinProcesses:   []string{"git.exe", "git-remote-https.exe", "git-remote-http.exe", "ssh.exe"},
		WinDirKeywords: []string{`\git\`, "git-bash"},
		MacProcesses:   []string{"git", "git-remote-https", "git-remote-http", "ssh"},
		CLIProbeNames:  []string{"git"},
		SupportsSync:   true,
	},
	{
		ID:            "npm_pnpm",
		Name:          "npm / pnpm / yarn",
		Category:      "dev_tools",
		WinProcesses:  []string{"pnpm.exe", "bun.exe", "corepack.exe"},
		MacProcesses:  []string{"pnpm", "bun"},
		CLIProbeNames: []string{"npm", "pnpm", "yarn", "bun"},
		SupportsSync:  true,
	},
	{
		ID:            "python_uv",
		Name:          "pip / uv",
		Category:      "dev_tools",
		WinProcesses:  []string{"uv.exe", "pip.exe", "pip3.exe"},
		MacProcesses:  []string{"uv", "pip", "pip3"},
		CLIProbeNames: []string{"uv", "pip", "pip3", "python"},
		SupportsSync:  true,
	},
	{
		ID:             "docker",
		Name:           "Docker Desktop",
		Category:       "dev_tools",
		WinProcesses:   []string{"Docker Desktop.exe", "com.docker.backend.exe", "com.docker.proxy.exe", "docker.exe"},
		WinDirKeywords: []string{`\docker\`},
		MacAppNames:    []string{"Docker.app"},
		MacProcesses:   []string{"docker", "com.docker.backend"},
		CLIProbeNames:  []string{"docker"},
	},
	{
		ID:            "cargo_go",
		Name:          "Cargo / Go",
		Category:      "dev_tools",
		WinProcesses:  []string{"cargo.exe", "rustup.exe", "go.exe"},
		MacProcesses:  []string{"cargo", "rustup", "go"},
		CLIProbeNames: []string{"cargo", "go"},
		SupportsSync:  true,
	},

	// Chat & Productivity
	{
		ID:             "telegram",
		Name:           "Telegram",
		Category:       "chat_media",
		WinProcesses:   []string{"Telegram.exe"},
		WinDirKeywords: []string{"telegram"},
		WinRelHomeDirs: []string{`AppData\Roaming\Telegram Desktop`},
		MacAppNames:    []string{"Telegram.app", "Telegram Desktop.app"},
	},
	{
		ID:             "discord",
		Name:           "Discord",
		Category:       "chat_media",
		WinProcesses:   []string{"Discord.exe", "DiscordPTB.exe", "DiscordCanary.exe"},
		WinDirKeywords: []string{`\discord`},
		WinRelHomeDirs: []string{`AppData\Local\Discord`},
		MacAppNames:    []string{"Discord.app"},
	},
	{
		ID:             "slack",
		Name:           "Slack",
		Category:       "chat_media",
		WinProcesses:   []string{"slack.exe"},
		WinDirKeywords: []string{`\slack\`},
		WinRelHomeDirs: []string{`AppData\Local\slack`},
		MacAppNames:    []string{"Slack.app"},
	},
	{
		ID:             "notion",
		Name:           "Notion",
		Category:       "chat_media",
		WinProcesses:   []string{"Notion.exe"},
		WinDirKeywords: []string{`\notion\`},
		WinRelHomeDirs: []string{`AppData\Local\Programs\Notion`},
		MacAppNames:    []string{"Notion.app"},
	},

	// Browsers
	{
		ID:             "chrome",
		Name:           "Google Chrome",
		Category:       "browser",
		WinProcesses:   []string{"chrome.exe"},
		WinDirKeywords: []string{`google\chrome`},
		MacAppNames:    []string{"Google Chrome.app"},
	},
	{
		ID:             "edge",
		Name:           "Microsoft Edge",
		Category:       "browser",
		WinProcesses:   []string{"msedge.exe"},
		WinDirKeywords: []string{`microsoft\edge`},
		MacAppNames:    []string{"Microsoft Edge.app"},
	},
	{
		ID:             "firefox",
		Name:           "Firefox",
		Category:       "browser",
		WinProcesses:   []string{"firefox.exe"},
		WinDirKeywords: []string{"mozilla firefox"},
		MacAppNames:    []string{"Firefox.app"},
	},
	{
		ID:             "brave_arc",
		Name:           "Brave / Arc",
		Category:       "browser",
		WinProcesses:   []string{"brave.exe", "Arc.exe"},
		WinDirKeywords: []string{"bravesoftware", `\arc\`},
		MacAppNames:    []string{"Brave Browser.app", "Arc.app"},
	},

	// Gaming
	{
		ID:             "steam",
		Name:           "Steam",
		Category:       "gaming",
		WinProcesses:   []string{"steam.exe", "steamwebhelper.exe", "steamservice.exe"},
		WinDirKeywords: []string{`\steam\`},
		MacAppNames:    []string{"Steam.app"},
	},
	{
		ID:             "epic",
		Name:           "Epic Games",
		Category:       "gaming",
		WinProcesses:   []string{"EpicGamesLauncher.exe", "EpicWebHelper.exe"},
		WinDirKeywords: []string{"epic games"},
		MacAppNames:    []string{"Epic Games Launcher.app"},
	},
	{
		ID:             "battlenet",
		Name:           "Battle.net",
		Category:       "gaming",
		WinProcesses:   []string{"Battle.net.exe", "Agent.exe"},
		WinDirKeywords: []string{"battle.net"},
		MacAppNames:    []string{"Battle.net.app"},
	},
}

// ResolveUserHome derives the real logged-in user home directory from dataDir (%APPDATA%\HacBox)
// so LocalSystem Windows Services still find the user's apps, .gitconfig, .npmrc, and .gemini dirs.
func ResolveUserHome(dataDir string) string {
	if runtime.GOOS == "windows" && dataDir != "" {
		// dataDir is typically C:\Users\<user>\AppData\Roaming\HacBox
		clean := filepath.Clean(dataDir)
		lower := strings.ToLower(clean)
		if idx := strings.Index(lower, `\appdata\roaming`); idx > 0 {
			candidate := clean[:idx]
			if st, err := os.Stat(candidate); err == nil && st.IsDir() {
				return candidate
			}
		}
	}
	home, _ := os.UserHomeDir()
	return home
}

func ListBundles(dataDir string, enabledIDs []string, installed []model.InstalledAppInfo) []model.AppBundleInfo {
	userHome := ResolveUserHome(dataDir)
	enabledSet := make(map[string]bool, len(enabledIDs))
	for _, id := range enabledIDs {
		enabledSet[id] = true
	}

	out := make([]model.AppBundleInfo, 0, len(catalog))
	for _, spec := range catalog {
		detected, cliFound, icon := detectBundle(spec, userHome, installed)
		hints := spec.WinProcesses
		if runtime.GOOS == "darwin" {
			hints = append([]string(nil), spec.MacAppNames...)
			hints = append(hints, spec.MacProcesses...)
		}
		if len(hints) == 0 {
			hints = spec.WinProcesses
		}

		syncActive := false
		syncTarget := ""
		if spec.SupportsSync {
			syncActive, syncTarget = InspectLocalToolSync(spec.ID, dataDir)
		}

		out = append(out, model.AppBundleInfo{
			ID:            spec.ID,
			Name:          spec.Name,
			Category:      spec.Category,
			Installed:     len(detected) > 0 || cliFound,
			Enabled:       enabledSet[spec.ID],
			ProcessHints:  hints,
			DetectedPaths: detected,
			IconData:      icon,
			SupportsSync:  spec.SupportsSync,
			SyncActive:    syncActive,
			SyncTarget:    syncTarget,
		})
	}
	return out
}

// ExpandBundlesToEntries compiles enabled preset App Bundle IDs into concrete PerAppEntry rules
// usable identically by both sing-box TUN routing and Windows WinDivert transparent bridge.
func ExpandBundlesToEntries(dataDir string, bundleIDs []string, installed []model.InstalledAppInfo) []model.PerAppEntry {
	if len(bundleIDs) == 0 {
		return nil
	}
	want := make(map[string]bool, len(bundleIDs))
	for _, id := range bundleIDs {
		want[id] = true
	}

	userHome := ResolveUserHome(dataDir)
	seen := make(map[string]bool)
	var entries []model.PerAppEntry

	addEntry := func(name string, mode model.PerAppMatchMode, pattern string) {
		pat := strings.TrimSpace(pattern)
		if pat == "" {
			return
		}
		key := string(mode) + ":" + strings.ToLower(pat)
		if seen[key] {
			return
		}
		seen[key] = true
		entries = append(entries, model.PerAppEntry{
			ID:        "bundle:" + key,
			Name:      name,
			ExecPath:  pat,
			MatchMode: mode,
			Pattern:   pat,
			Enabled:   true,
		})
	}

	for _, spec := range catalog {
		if !want[spec.ID] {
			continue
		}
		detected, _, _ := detectBundle(spec, userHome, installed)

		if runtime.GOOS == "windows" {
			for _, p := range spec.WinProcesses {
				addEntry(spec.Name, model.MatchModeProcessName, p)
			}
			for _, d := range detected {
				if st, err := os.Stat(d); err == nil && st.IsDir() {
					addEntry(spec.Name, model.MatchModeDirPrefix, d)
				}
			}
		} else if runtime.GOOS == "darwin" {
			for _, d := range detected {
				if strings.HasSuffix(strings.ToLower(d), ".app") {
					addEntry(spec.Name, model.MatchModeBundlePrefix, d)
				}
			}
			for _, appName := range spec.MacAppNames {
				addEntry(spec.Name, model.MatchModeBundlePrefix, filepath.Join("/Applications", appName))
			}
			if userHome != "" {
				for _, rel := range spec.MacRelHomeDirs {
					addEntry(spec.Name, model.MatchModeDirPrefix, filepath.Join(userHome, rel))
				}
			}
			for _, p := range spec.MacProcesses {
				addEntry(spec.Name, model.MatchModeProcessName, p)
			}
		}
	}
	return entries
}

// CombineScopeEntries merges manual PerAppEntries + expanded preset App Bundles for a specific scope
// (either Windows WinDivert transparent proxy or TUN per-app routing).
func CombineScopeEntries(dataDir string, bundleIDs []string, manualEntries []model.PerAppEntry, installed []model.InstalledAppInfo) []model.PerAppEntry {
	bundleEntries := ExpandBundlesToEntries(dataDir, bundleIDs, installed)
	if len(bundleEntries) == 0 {
		return append([]model.PerAppEntry(nil), manualEntries...)
	}
	combined := make([]model.PerAppEntry, 0, len(manualEntries)+len(bundleEntries))
	combined = append(combined, manualEntries...)
	combined = append(combined, bundleEntries...)
	return combined
}

func detectBundle(spec bundleSpec, userHome string, installed []model.InstalledAppInfo) (paths []string, cliFound bool, icon string) {
	seen := make(map[string]bool)
	addPath := func(p string) {
		p = filepath.Clean(strings.TrimSpace(p))
		if p == "" || p == "." || isBroadSystemDir(p, userHome) {
			return
		}
		low := strings.ToLower(p)
		if seen[low] {
			return
		}
		seen[low] = true
		paths = append(paths, p)
	}

	if runtime.GOOS == "windows" {
		procSet := make(map[string]bool, len(spec.WinProcesses))
		for _, p := range spec.WinProcesses {
			procSet[strings.ToLower(p)] = true
		}
		for _, app := range installed {
			base := strings.ToLower(filepath.Base(app.ExecPath))
			fullLow := strings.ToLower(app.ExecPath + " " + app.InstallDir + " " + app.Name)
			matched := procSet[base]
			if !matched {
				for _, kw := range spec.WinDirKeywords {
					if strings.Contains(fullLow, strings.ToLower(kw)) {
						matched = true
						break
					}
				}
			}
			if matched {
				addPath(app.InstallDir)
				if icon == "" && app.IconData != "" {
					icon = app.IconData
				}
			}
		}
		if userHome != "" {
			for _, rel := range spec.WinRelHomeDirs {
				cand := filepath.Join(userHome, rel)
				if st, err := os.Stat(cand); err == nil && st.IsDir() {
					addPath(cand)
				}
			}
		}
	} else if runtime.GOOS == "darwin" {
		for _, appName := range spec.MacAppNames {
			for _, root := range []string{"/Applications", filepath.Join(userHome, "Applications")} {
				cand := filepath.Join(root, appName)
				if st, err := os.Stat(cand); err == nil && st.IsDir() {
					addPath(cand)
				}
			}
		}
		for _, app := range installed {
			for _, appName := range spec.MacAppNames {
				if strings.EqualFold(filepath.Base(app.InstallDir), appName) {
					addPath(app.InstallDir)
					if icon == "" && app.IconData != "" {
						icon = app.IconData
					}
				}
			}
		}
	}

	for _, bin := range spec.CLIProbeNames {
		if lp, err := exec.LookPath(bin); err == nil && lp != "" {
			cliFound = true
			break
		}
	}
	return pruneRedundantSubdirs(paths), cliFound, icon
}

// pruneRedundantSubdirs drops subdirectories already covered by a parent entry in the same bundle
// (for example, individual Steam games inside C:\Program Files\Steam\steamapps\common\ when C:\Program Files\Steam is present).
func pruneRedundantSubdirs(paths []string) []string {
	if len(paths) <= 1 {
		return paths
	}
	lows := make([]string, len(paths))
	for i, p := range paths {
		lows[i] = strings.ToLower(strings.TrimRight(filepath.Clean(p), `\/`))
	}
	out := make([]string, 0, len(paths))
	for i, p := range paths {
		covered := false
		for j, other := range lows {
			if i == j || len(other) >= len(lows[i]) {
				continue
			}
			if strings.HasPrefix(lows[i], other+string(filepath.Separator)) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, p)
		}
	}
	return out
}

func isBroadSystemDir(dir, userHome string) bool {
	norm := strings.ToLower(filepath.Clean(dir))
	if len(norm) <= 3 { // e.g. C:\ or /
		return true
	}
	if userHome != "" {
		uh := strings.ToLower(filepath.Clean(userHome))
		if norm == uh ||
			norm == filepath.Join(uh, "appdata") ||
			norm == filepath.Join(uh, "appdata", "roaming") ||
			norm == filepath.Join(uh, "appdata", "local") ||
			norm == filepath.Join(uh, "appdata", "local", "programs") ||
			norm == filepath.Join(uh, "appdata", "local", "microsoft", "windowsapps") ||
			norm == filepath.Join(uh, "appdata", "roaming", "npm") {
			return true
		}
	}
	for _, blocked := range []string{
		`c:\windows`,
		`c:\windows\system32`,
		`c:\program files`,
		`c:\program files (x86)`,
		`c:\programdata`,
		`/usr`,
		`/usr/bin`,
		`/usr/local/bin`,
		`/opt/homebrew/bin`,
		`/applications`,
	} {
		if norm == blocked {
			return true
		}
	}
	return false
}
