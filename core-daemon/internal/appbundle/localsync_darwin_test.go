package appbundle

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func toolTestPaths(t *testing.T, id string) (dataDir, cfg string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PATH", home)
	dataDir = t.TempDir()
	if ResolveUserHome(dataDir) != home {
		t.Fatal("test needs isolated HOME")
	}
	return dataDir, filepath.Join(home, macTools[id].path)
}

func resyncFakeListener(dataDir string, port int) error {
	return ResyncVerifiedLocalTools(dataDir, port, func() error { return nil })
}

func toolRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func toolWrite(t *testing.T, path, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), 0600); err != nil {
		t.Fatal(err)
	}
}

func expectToolState(t *testing.T, d, id string, port int, state, target string) {
	t.Helper()
	for _, row := range LocalToolStatuses(d, port) {
		if row.ID == id {
			if row.State != state || row.Target != target {
				t.Fatalf("expected %s (%s), got %+v", state, target, row)
			}
			return
		}
	}
	t.Fatalf("missing tool %s", id)
}

func TestMacToolCargoDeclinesAmbiguousHTTP(t *testing.T) {
	const id = "cargo_go"
	for _, raw := range []string{
		`http.timeout = 30`,
		`http . timeout = 30`,
		`"http".timeout = 30`,
		"'http'\t .\t'timeout' = 30",
		`"h\u0074tp" = { timeout = 30 }`,
		`["h\u0074tp"]`,
		`[http . proxy]`,
		`[[ "http" ]]`,
		"[http]\n\"pro\\u0078y\" = 'other'",
		"[http]\n'proxy'.url = 'other'",
		"[http]\n[ \"http\" ]",
		"key = \"\"\"\n[http]\n\"\"\"",
		"features = [\n[\"http\"]",
	} {
		d, p := toolTestPaths(t, id)
		toolWrite(t, p, raw)
		if err := ApplyLocalToolSync(id, d, true, 17890); err == nil {
			t.Fatalf("accepted ambiguous Cargo settings %q", raw)
		}
		if toolRead(t, p) != raw {
			t.Fatal("modified Cargo settings after refusing to bind")
		}
		expectToolState(t, d, id, 17890, "off", "")
	}
}

func TestMacToolCargoSupportsUnambiguousTables(t *testing.T) {
	const id = "cargo_go"
	for _, header := range []string{`[http]`, `[ "http" ]`, `['http']`, "[\thttp\t]"} {
		d, p := toolTestPaths(t, id)
		head := header + " # comment containing [] and '''\r\n"
		raw := head + "timeout = 30\r\n[target.'cfg(target_os = \"macos\")']\nrustflags = [\n'-C', 'link-arg=[#]',\n]\n"
		toolWrite(t, p, raw)
		if err := ApplyLocalToolSync(id, d, true, 17890); err != nil {
			t.Fatal(err)
		}
		if err := RetryLocalTool(id, d, 17891); err != nil {
			t.Fatal(err)
		}
		got := toolRead(t, p)
		if !strings.HasPrefix(got, head+"\n# "+model.MacDataName+" managed proxy ") || !strings.Contains(got, "proxy = \"http://127.0.0.1:17891\"\ntimeout = 30") {
			t.Fatal("proxy outside the intended table", got)
		}
		if err := ApplyLocalToolSync(id, d, false, 0); err != nil || toolRead(t, p) != raw {
			t.Fatal("Cargo settings did not round-trip", err)
		}
	}
	d, p := toolTestPaths(t, id)
	raw := "values = [\n  [\"http\"]\n]\n[build]\njobs = 3\n"
	toolWrite(t, p, raw)
	if err := ApplyLocalToolSync(id, d, true, 17890); err != nil {
		t.Fatal(err)
	}
	got := toolRead(t, p)
	if !strings.HasPrefix(got, raw) || !strings.Contains(got, "\n[http]\nproxy = ") {
		t.Fatal("nested array mistaken for an HTTP table")
	}
}

func TestMacToolRetryRequiresExistingClaim(t *testing.T) {
	const id = "git"
	d, p := toolTestPaths(t, id)
	if RetryLocalTool(id, d, 17891) == nil || ForgetLocalTool(id, d) == nil {
		t.Fatal("missing claim accepted")
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("created file without consent")
	}
	if err := ApplyLocalToolSync(id, d, true, 17890); err != nil {
		t.Fatal(err)
	}
	expectToolState(t, d, id, 17890, "managed", "http://127.0.0.1:17890")
	toolWrite(t, p+".lock", "git in progress")
	if resyncFakeListener(d, 17891) == nil || RetryLocalTool(id, d, 17891) == nil {
		t.Fatal("ignored a live Git lock")
	}
	expectToolState(t, d, id, 17891, "stale", "http://127.0.0.1:17890")
	if ForgetLocalTool(id, d) == nil {
		t.Fatal("forgot an owned file because the port changed")
	}
	if err := os.Remove(p + ".lock"); err != nil {
		t.Fatal(err)
	}
	if err := RetryLocalTool(id, d, 17891); err != nil {
		t.Fatal(err)
	}
	expectToolState(t, d, id, 17891, "managed", "http://127.0.0.1:17891")
	if ForgetLocalTool(id, d) == nil || RetryLocalTool(id, d, 65536) == nil {
		t.Fatal("forgot a managed file or accepted invalid port")
	}
}

func TestMacToolForgetPreservesExternalConfiguration(t *testing.T) {
	for id := range macTools {
		for _, deleted := range []bool{false, true} {
			d, p := toolTestPaths(t, id)
			if err := ApplyLocalToolSync(id, d, true, 17890); err != nil {
				t.Fatal(err)
			}
			claim := filepath.Join(d, "tool-sync-"+id+".json")
			before := toolRead(t, claim)
			if deleted {
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
			} else {
				toolWrite(t, p, "# external edit with no proxy\n")
			}
			original, _ := os.Stat(p)
			expectToolState(t, d, id, 17891, "changed", "")
			if RetryLocalTool(id, d, 17891) == nil || ApplyLocalToolSync(id, d, true, 17891) == nil ||
				ApplyLocalToolSync(id, d, false, 0) == nil || toolRead(t, claim) != before {
				t.Fatal("lost ownership allowed a write")
			}
			if err := ForgetLocalTool(id, d); err != nil {
				t.Fatal(err)
			}
			expectToolState(t, d, id, 17891, "off", "")
			if _, err := os.Stat(claim); !os.IsNotExist(err) || RetryLocalTool(id, d, 17891) == nil {
				t.Fatal("claim survived forget")
			}
			info, err := os.Stat(p)
			if deleted {
				if !os.IsNotExist(err) {
					t.Fatal("deleted file was recreated")
				}
			} else if err != nil || !os.SameFile(original, info) || !info.ModTime().Equal(original.ModTime()) ||
				toolRead(t, p) != "# external edit with no proxy\n" {
				t.Fatal("forget wrote to an external configuration")
			}
			if err := ApplyLocalToolSync(id, d, true, 17891); err != nil {
				t.Fatal("explicit fresh binding failed", err)
			}
		}
	}
}

func TestMacToolForgetRechecksOwnershipAndLocks(t *testing.T) {
	const id = "git"
	d, p := toolTestPaths(t, id)
	if err := ApplyLocalToolSync(id, d, true, 17890); err != nil {
		t.Fatal(err)
	}
	owned := toolRead(t, p)
	claim := filepath.Join(d, "tool-sync-"+id+".json")
	before := toolRead(t, claim)
	toolWrite(t, p, strings.ReplaceAll(owned, ":17890", ":17891"))
	expectToolState(t, d, id, 17890, "changed", "")
	assertPaused := func() {
		t.Helper()
		expectToolState(t, d, id, 17890, "paused", "")
		if ForgetLocalTool(id, d) == nil || toolRead(t, claim) != before {
			t.Fatal("forgot a temporarily inaccessible configuration")
		}
	}
	toolWrite(t, p+".lock", "locked")
	assertPaused()
	if err := os.Remove(p + ".lock"); err != nil {
		t.Fatal(err)
	}
	lock, err := os.Open(filepath.Dir(p))
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	assertPaused()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0400); err != nil {
		t.Fatal(err)
	}
	assertPaused()
	if err := os.Chmod(p, 0600); err != nil {
		t.Fatal(err)
	}
	expectToolState(t, d, id, 17890, "changed", "")
	toolWrite(t, p, owned)
	if ForgetLocalTool(id, d) == nil || toolRead(t, claim) != before || toolRead(t, p) != owned {
		t.Fatal("stale confirmation forgot a restored file")
	}
	toolWrite(t, p, owned+"# changed again\n")
	for _, broken := range []string{"{", `{"Current":{"Port":17890}}`, strings.Replace(before, `"Digest":[`, `"Digest":[0,`, 1)} {
		toolWrite(t, claim, broken)
		expectToolState(t, d, id, 17890, "paused", "")
		if ForgetLocalTool(id, d) == nil || toolRead(t, claim) != broken {
			t.Fatal("forgot a damaged ownership record")
		}
	}
}

func TestMacToolSyncNeverAdoptsUnmanagedProxy(t *testing.T) {
	for _, tc := range []struct{ id, original string }{
		{"npm_pnpm", "proxy=http://127.0.0.1:49152\n"},
		{"npm_pnpm", "https-proxy=http://127.0.0.1:2080\n"},
		{"npm_pnpm", "proxy[]=http://127.0.0.1:2080\n"},
		{"npm_pnpm", "[custom]\nregistry=https://example.invalid/\n"},
		{"git", "[http]\n\tproxy =\n[https]\n\tproxy = other:1234\n"},
		{"git", "[http \"https://example.invalid\"]\n\tPROXY = http://127.0.0.1:2080\n"},
		{"python_uv", "[global]\nproxy: http://external.invalid:443\n"},
		{"python_uv", "[ global ]\ntimeout = 5\n"},
		{"python_uv", "[\"global\"]\ntimeout = 5\n"},
		{"cargo_go", "[http]\n\"proxy\"='http://127.0.0.1:2080'\n"},
		{"cargo_go", "http = {proxy='http://127.0.0.1:2080'}\n"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			d, p := toolTestPaths(t, tc.id)
			toolWrite(t, p, tc.original)
			if on, url := InspectLocalToolSync(tc.id, d); on || url != "" {
				t.Fatal("third-party target exposed")
			}
			if err := resyncFakeListener(d, 7280); err != nil {
				t.Fatal(err)
			}
			if err := ApplyLocalToolSync(tc.id, d, false, 0); err != nil {
				t.Fatal(err)
			}
			if err := ApplyLocalToolSync(tc.id, d, true, 2080); err == nil {
				t.Fatal("took over existing proxy")
			}
			if got := toolRead(t, p); got != tc.original {
				t.Fatal("changed unmanaged file")
			}
			if items, err := os.ReadDir(d); err != nil || len(items) != 0 {
				t.Fatal("unexpected record", err)
			}
		})
	}
}

func TestMacToolRefreshRequiresVerifiedPort(t *testing.T) {
	d, _ := toolTestPaths(t, "git")
	none := func() error { t.Fatal("unnecessary listener check"); return nil }
	if err := ResyncVerifiedLocalTools(d, 17890, none); err != nil {
		t.Fatal(err)
	}
	type snapshot struct {
		info os.FileInfo
		data string
	}
	files := make(map[string]snapshot)
	for id, tool := range macTools {
		if err := ApplyLocalToolSync(id, d, true, 17890); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{filepath.Join(ResolveUserHome(d), tool.path), filepath.Join(d, "tool-sync-"+id+".json")} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			files[path] = snapshot{info, toolRead(t, path)}
		}
	}
	if err := ResyncVerifiedLocalTools(d, 17890, none); err != nil {
		t.Fatal(err)
	}
	if err := ResyncVerifiedLocalTools(d, 17891, nil); err == nil {
		t.Fatal("missing listener check accepted")
	}
	failure := errors.New("fixture: no active listener")
	calls := 0
	err := ResyncVerifiedLocalTools(d, 17891, func() error { calls++; return failure })
	if !errors.Is(err, failure) || calls != 1 {
		t.Fatal("failed listener check was skipped or retried", calls, err)
	}
	for _, port := range []int{0, 1023, 65536} {
		if ResyncVerifiedLocalTools(d, port, none) == nil || RetryLocalTool("git", d, port) == nil ||
			ApplyLocalToolSync("git", d, true, port) == nil {
			t.Fatal("invalid destination accepted", port)
		}
	}
	for path, before := range files {
		now, err := os.Stat(path)
		if err != nil || !os.SameFile(before.info, now) || !before.info.ModTime().Equal(now.ModTime()) ||
			toolRead(t, path) != before.data {
			t.Fatal("rejected refresh changed a file", path, err)
		}
	}
	calls = 0
	err = ResyncVerifiedLocalTools(d, 17891, func() error { calls++; return nil })
	if err != nil || calls != 1 {
		t.Fatal("batch verification", calls, err)
	}
	for id := range macTools {
		expectToolState(t, d, id, 17891, "managed", "http://127.0.0.1:17891")
	}
}

func TestMacToolChangesDuringVerification(t *testing.T) {
	for _, target := range []string{"config", "claim"} {
		t.Run(target, func(t *testing.T) {
			const id = "npm_pnpm"
			d, p := toolTestPaths(t, id)
			if err := ApplyLocalToolSync(id, d, true, 17890); err != nil {
				t.Fatal(err)
			}
			claim := filepath.Join(d, "tool-sync-"+id+".json")
			cfg, record := toolRead(t, p), toolRead(t, claim)
			err := ResyncVerifiedLocalTools(d, 17891, func() error {
				if target == "claim" {
					record = "{}"
					toolWrite(t, claim, record)
				} else {
					cfg += "# edited during listener check\n"
					toolWrite(t, p, cfg)
				}
				return nil
			})
			if err == nil || toolRead(t, claim) != record || toolRead(t, p) != cfg {
				t.Fatal("lost concurrent change", err)
			}
		})
	}
}

func TestMacToolDirectoryOrGitLockChangedDuringVerification(t *testing.T) {
	for _, target := range []string{"profile", "home", "lock"} {
		t.Run(target, func(t *testing.T) {
			const id = "git"
			d, p := toolTestPaths(t, id)
			if err := ApplyLocalToolSync(id, d, true, 17890); err != nil {
				t.Fatal(err)
			}
			record := filepath.Join(d, "tool-sync-git.json")
			old, claim := toolRead(t, p), toolRead(t, record)
			err := ResyncVerifiedLocalTools(d, 17891, func() error {
				if target == "lock" {
					toolWrite(t, p+".lock", "external lock")
					return nil
				}
				src := filepath.Dir(p)
				if target == "profile" {
					src = d
				}
				moved := filepath.Join(t.TempDir(), "old")
				if err := os.Rename(src, moved); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(moved, src); err != nil {
					t.Fatal(err)
				}
				return nil
			})
			if err == nil || toolRead(t, p) != old || toolRead(t, record) != claim {
				t.Fatal("write occurred after replacement", err)
			}
			if target == "lock" && toolRead(t, p+".lock") != "external lock" {
				t.Fatal("removed another writer's lock")
			}
		})
	}
}

func TestMacToolRefusesLinksAndMalformedMatchingClaims(t *testing.T) {
	const id = "python_uv"
	for _, problem := range []string{"profile", "home", "subdir", "config hardlink", "claim hardlink", "extra digest", "duplicate key", "extra field"} {
		t.Run(problem, func(t *testing.T) {
			d, p := toolTestPaths(t, id)
			if err := ApplyLocalToolSync(id, d, true, 17890); err != nil {
				t.Fatal(err)
			}
			claim := filepath.Join(d, "tool-sync-"+id+".json")
			before, record := toolRead(t, p), toolRead(t, claim)
			symlink := func(to string) string {
				link := filepath.Join(t.TempDir(), "link")
				if err := os.Symlink(to, link); err != nil {
					t.Fatal(err)
				}
				return link
			}
			switch problem {
			case "profile":
				d = symlink(d)
			case "home":
				t.Setenv("HOME", symlink(ResolveUserHome(d)))
			case "subdir":
				parent := filepath.Dir(p)
				if err := os.Rename(parent, parent+".real"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(parent+".real", parent); err != nil {
					t.Fatal(err)
				}
			case "config hardlink", "claim hardlink":
				path := p
				if problem == "claim hardlink" {
					path = claim
				}
				if err := os.Link(path, path+".copy"); err != nil {
					t.Fatal(err)
				}
			case "extra digest":
				record = strings.Replace(record, "]", ",0]", 1)
				toolWrite(t, claim, record)
			case "duplicate key":
				record = strings.Replace(record, `"Port":`, `"Port":9999,"Port":`, 1)
				toolWrite(t, claim, record)
			case "extra field":
				record = strings.Replace(record, `"Current":`, `"Other":true,"Current":`, 1)
				toolWrite(t, claim, record)
			}
			expectToolState(t, d, id, 17890, "paused", "")
			if RetryLocalTool(id, d, 17891) == nil || resyncFakeListener(d, 17891) == nil ||
				ApplyLocalToolSync(id, d, false, 0) == nil || ForgetLocalTool(id, d) == nil {
				t.Fatal("unsafe tool operation accepted")
			}
			if toolRead(t, p) != before || toolRead(t, claim) != record {
				t.Fatal("unsafe tool operation changed files")
			}
		})
	}
}

func TestMacToolCargoDeclinesShadowedConfig(t *testing.T) {
	const id = "cargo_go"
	d, p := toolTestPaths(t, id)
	const original = "[http]\nproxy = 'http://127.0.0.1:2080'\n"
	other := filepath.Join(filepath.Dir(p), "config")
	toolWrite(t, other, original)
	if err := ApplyLocalToolSync(id, d, true, 17890); err == nil || toolRead(t, other) != original {
		t.Fatal("ignored Cargo's existing config")
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("created ineffective Cargo config")
	}
}

func TestMacToolSyncRoundTrip(t *testing.T) {
	for id, original := range map[string]string{
		"npm_pnpm":  "# unchanged\r\n//example.invalid/:_authToken=fake-secret\r\nregistry=https://example.invalid/",
		"git":       "[user]\nname = fake-secret\n[http]\nversion = HTTP/2",
		"python_uv": "[global]\r\nindex-url = https://fake-secret.invalid/\r\n[install]\r\nno-cache-dir = false",
		"cargo_go":  "[http] # preserve\ntimeout = 17\n[build]\ntarget = 'fake-secret'\n",
	} {
		t.Run(id, func(t *testing.T) {
			d, p := toolTestPaths(t, id)
			toolWrite(t, p, original)
			if err := ApplyLocalToolSync(id, d, true, 2080); err != nil {
				t.Fatal(err)
			}
			if on, url := InspectLocalToolSync(id, d); !on || url != "http://127.0.0.1:2080" {
				t.Fatal(on, url)
			}
			if record := toolRead(t, filepath.Join(d, "tool-sync-"+id+".json")); strings.Contains(record, "fake-secret") {
				t.Fatal("copied user settings")
			}
			published := toolRead(t, p)
			// Even another test profile must not change or clear this binding.
			other := t.TempDir()
			if err := resyncFakeListener(other, 8811); err != nil {
				t.Fatal(err)
			}
			if err := ApplyLocalToolSync(id, other, false, 0); err != nil {
				t.Fatal(err)
			}
			if toolRead(t, p) != published {
				t.Fatal("cross-profile mutation")
			}
			if err := resyncFakeListener(d, 7890); err != nil {
				t.Fatal(err)
			}
			updated := toolRead(t, p)
			count := 1
			if id == "git" || id == "npm_pnpm" {
				count = 2
			}
			if strings.Count(updated, "127.0.0.1:7890") != count || strings.Contains(updated, ":2080") {
				t.Fatal("incomplete update")
			}
			if sec := macTools[id].section; sec != "" && strings.Count(updated, "["+sec+"]") != 1 {
				t.Fatal("duplicate section")
			}
			if err := ApplyLocalToolSync(id, d, false, 0); err != nil {
				t.Fatal(err)
			}
			if toolRead(t, p) != original {
				t.Fatal("settings did not round-trip")
			}
			if info, err := os.Stat(p); err != nil || info.Mode().Perm() != 0600 {
				t.Fatal("permissions changed", err)
			}
			if err := resyncFakeListener(d, 1999); err != nil || toolRead(t, p) != original {
				t.Fatal("resync recreated entry", err)
			}
		})
	}
}

func TestMacToolSyncMissingFileAndConcurrentResync(t *testing.T) {
	for id := range macTools {
		t.Run(id, func(t *testing.T) {
			d, p := toolTestPaths(t, id)
			if err := ApplyLocalToolSync(id, d, true, 1024); err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			for i := 0; i < 4; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if err := resyncFakeListener(d, 2000+i); err != nil {
						t.Error(err)
					}
				}()
			}
			wg.Wait()
			on, url := InspectLocalToolSync(id, d)
			if !on || !strings.Contains(toolRead(t, p), url) {
				t.Fatal("inconsistent binding")
			}
			if err := ApplyLocalToolSync(id, d, false, 0); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Fatal("did not restore missing file", err)
			}
		})
	}
}

func TestMacToolPreservesUnrelatedEdits(t *testing.T) {
	for id := range macTools {
		t.Run(id, func(t *testing.T) {
			d, p := toolTestPaths(t, id)
			if err := ApplyLocalToolSync(id, d, true, 17890); err != nil {
				t.Fatal(err)
			}
			original := toolRead(t, p)
			added := "# local user comment\n"
			if id == "git" {
				added += "[user]\n\tname = Tester\n"
			}
			if id == "npm_pnpm" {
				added += "color=true\n"
			}
			toolWrite(t, p, original+added)
			expectToolState(t, d, id, 17890, "managed", "http://127.0.0.1:17890")
			if err := RetryLocalTool(id, d, 17891); err != nil {
				t.Fatal(err)
			}
			if err := ApplyLocalToolSync(id, d, false, 0); err != nil || toolRead(t, p) != added {
				t.Fatal("outside edits lost", err)
			}
		})
	}
}

func TestMacToolNeverMovesForeignSectionKeys(t *testing.T) {
	d, p := toolTestPaths(t, "git")
	if err := ApplyLocalToolSync("git", d, true, 17890); err != nil {
		t.Fatal(err)
	}
	raw := toolRead(t, p) + "\tsslVerify = true\n"
	toolWrite(t, p, raw)
	if err := ApplyLocalToolSync("git", d, false, 0); !errors.Is(err, ErrToolChanged) || toolRead(t, p) != raw {
		t.Fatal("removed section in use", err)
	}
}

func TestMacToolSyncRejectsOutsideEdits(t *testing.T) {
	const id = "npm_pnpm"
	for _, edit := range []string{"second key", "additional proxy", "deleted", "corrupt record", "symlink"} {
		t.Run(edit, func(t *testing.T) {
			d, p := toolTestPaths(t, id)
			if err := ApplyLocalToolSync(id, d, true, 2080); err != nil {
				t.Fatal(err)
			}
			raw := toolRead(t, p)
			switch edit {
			case "second key":
				toolWrite(t, p, strings.Replace(raw, "https-proxy=http://127.0.0.1:2080", "https-proxy=http://127.0.0.1:49152", 1))
			case "additional proxy":
				toolWrite(t, p, raw+"proxy=http://127.0.0.1:5000\n")
			case "deleted":
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
			case "corrupt record":
				toolWrite(t, filepath.Join(d, "tool-sync-"+id+".json"), "{")
			case "symlink":
				if err := os.Rename(p, p+".real"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(p+".real", p); err != nil {
					t.Fatal(err)
				}
			}
			before, _ := os.ReadFile(p)
			if on, _ := InspectLocalToolSync(id, d); on {
				t.Fatal("ownership should be lost")
			}
			if err := resyncFakeListener(d, 7890); err == nil {
				t.Fatal("silent conflict")
			}
			if err := ApplyLocalToolSync(id, d, false, 0); err == nil {
				t.Fatal("silent removal")
			}
			after, err := os.ReadFile(p)
			if !bytes.Equal(before, after) || edit == "deleted" && !os.IsNotExist(err) {
				t.Fatal("changed external settings")
			}
		})
	}
}

func TestMacToolSyncRecoveryAndGitLock(t *testing.T) {
	const id = "git"
	d, p := toolTestPaths(t, id)
	if err := ApplyLocalToolSync(id, d, true, 2080); err != nil {
		t.Fatal(err)
	}
	old := toolRead(t, p)
	claim := filepath.Join(d, "tool-sync-git.json")
	record := toolRead(t, claim)
	toolWrite(t, p+".lock", "external lock")
	if err := resyncFakeListener(d, 7890); err == nil {
		t.Fatal("ignored git lock")
	}
	if got := toolRead(t, p); got != old || toolRead(t, p+".lock") != "external lock" || toolRead(t, claim) != record {
		t.Fatal("lock not respected")
	}
	if on, url := InspectLocalToolSync(id, d); !on || !strings.HasSuffix(url, ":2080") {
		t.Fatal("lost existing claim")
	}
	if err := os.Remove(p + ".lock"); err != nil {
		t.Fatal(err)
	}
	// Simulate interruption immediately after the config rename.
	var rec, prev toolRecord
	if err := json.Unmarshal([]byte(record), &prev); err != nil {
		t.Fatal(err)
	}
	if err := resyncFakeListener(d, 7890); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(toolRead(t, claim)), &rec); err != nil {
		t.Fatal(err)
	}
	pending, err := json.Marshal(toolRecord{Current: prev.Current, Pending: rec.Current})
	if err != nil {
		t.Fatal(err)
	}
	toolWrite(t, claim, string(pending))
	if on, url := InspectLocalToolSync(id, d); !on || !strings.HasSuffix(url, ":7890") {
		t.Fatal("did not recognize pending write")
	}
	if err := ApplyLocalToolSync(id, d, false, 0); err != nil {
		t.Fatal(err)
	}
}

func TestMacToolSyncRefusesUnsafeAndInterruptedWrites(t *testing.T) {
	const id = "git"
	d, p := toolTestPaths(t, id)
	if err := ApplyLocalToolSync(id, d, true, 65536); err == nil {
		t.Fatal("invalid port accepted")
	}
	toolWrite(t, p+".lock", "occupied")
	if err := ApplyLocalToolSync(id, d, true, 2080); err == nil {
		t.Fatal("acquired an occupied git lock")
	}
	if err := resyncFakeListener(d, 4567); err != nil {
		t.Fatal("failed bind was retained", err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("persisted unauthorized proxy", err)
	}
	if err := os.Remove(p + ".lock"); err != nil {
		t.Fatal(err)
	}
	toolWrite(t, p, "[user]\nname = Example\n")
	if err := os.Chmod(p, 0400); err != nil {
		t.Fatal(err)
	}
	if err := ApplyLocalToolSync(id, d, true, 2080); err == nil {
		t.Fatal("replaced read-only file")
	}
	if err := os.Chmod(p, 0600); err != nil {
		t.Fatal(err)
	}
	dir, err := os.OpenRoot(filepath.Dir(p))
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	b, info, err := readToolConfig(dir, filepath.Base(p))
	if err != nil {
		t.Fatal(err)
	}
	toolWrite(t, p, "[user]\nname = Updated\n")
	if err := replaceToolConfig(dir, filepath.Base(p), b, info, []byte("ignored"), false); err == nil {
		t.Fatal("overwrote concurrent edit")
	}
	if !strings.Contains(toolRead(t, p), "Updated") {
		t.Fatal("lost concurrent edit")
	}
}

func TestMacToolSyncRefusesLinkedState(t *testing.T) {
	const id = "npm_pnpm"
	d, p := toolTestPaths(t, id)
	if err := ApplyLocalToolSync(id, d, true, 2080); err != nil {
		t.Fatal(err)
	}
	original := toolRead(t, p)
	other := t.TempDir()
	meta := "tool-sync-" + id + ".json"
	if err := os.Symlink(filepath.Join(d, meta), filepath.Join(other, meta)); err != nil {
		t.Fatal(err)
	}
	if err := resyncFakeListener(other, 7890); err == nil {
		t.Fatal("accepted linked record")
	}
	if toolRead(t, p) != original {
		t.Fatal("linked profile changed active binding")
	}
}

func TestMacToolSyncPipKeepsIndentedSettingsIndependent(t *testing.T) {
	const id = "python_uv"
	for _, end := range []string{"", "\r\n[install]\r\nno-cache-dir = true"} {
		d, p := toolTestPaths(t, id)
		pre := "[global]\r\n  timeout = 3"
		toolWrite(t, p, pre+end)
		if err := ApplyLocalToolSync(id, d, true, 17890); err != nil {
			t.Fatal(err)
		}
		b := toolRead(t, p)
		if !strings.HasPrefix(b, pre) || !strings.Contains(b, "\nproxy = http://127.0.0.1:17890\n"+strings.TrimPrefix(end, "\r\n")) {
			t.Fatal("pip proxy may have changed existing option scope")
		}
		if err := ApplyLocalToolSync(id, d, false, 0); err != nil {
			t.Fatal(err)
		}
		if toolRead(t, p) != pre+end {
			t.Fatal("pip options not restored")
		}
	}
}
