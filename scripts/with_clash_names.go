// Build against isolated module copies. Each adaptation has one versioned
// definition in adapters/ with its regression case and retirement condition.
package main

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"fmt"
	"go/format"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

//go:embed adapters/*.json macos/common macos/route macos/protocol
var sources embed.FS

type edit struct {
	Before, After string
	Count         int
}
type adapter struct {
	ID, Module, Version, File, Purpose, Regression, RemoveWhen string
	DarwinOnly                                                 bool
	Edits                                                      []edit
}

func plan(darwin bool) ([]adapter, error) {
	names, err := fs.Glob(sources, "adapters/*.json")
	if err != nil || len(names) == 0 {
		return nil, fmt.Errorf("missing dependency adapters")
	}
	var selected []adapter
	for _, name := range names {
		raw, err := sources.ReadFile(name)
		if err != nil {
			return nil, err
		}
		var a adapter
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&a); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if name != "adapters/"+a.ID+".json" || a.Version == "" || !fs.ValidPath(a.File) || a.Regression == "" || a.RemoveWhen == "" || a.Purpose == "" || len(a.Edits) == 0 {
			return nil, fmt.Errorf("incomplete adapter %s", name)
		}
		switch a.Module {
		case "github.com/sagernet/sing-box", "github.com/sagernet/sing-tun", "github.com/sagernet/sing-quic", "github.com/metacubex/restls-client-go":
		default:
			return nil, fmt.Errorf("%s: unsupported module", a.ID)
		}
		if !a.DarwinOnly || darwin {
			selected = append(selected, a)
		}
	}
	return selected, nil
}

func (a adapter) apply(source []byte, version string) ([]byte, error) {
	if version != a.Version {
		return nil, fmt.Errorf("%s: %s verified for %s, found %s; review %s", a.ID, a.Module, a.Version, version, a.Regression)
	}
	text := strings.ReplaceAll(string(source), "\r\n", "\n")
	for i, e := range a.Edits {
		if count := strings.Count(text, e.Before); e.Before == "" || e.Count <= 0 || count != e.Count {
			return nil, fmt.Errorf("%s: %s edit %d expected %d matches, found %d; review %s", a.ID, a.File, i+1, e.Count, count, a.Regression)
		}
		text = strings.ReplaceAll(text, e.Before, e.After)
	}
	result, err := format.Source([]byte(text))
	if err != nil {
		return nil, fmt.Errorf("%s: format %s: %w", a.ID, a.File, err)
	}
	if bytes.Equal(source, result) {
		return nil, fmt.Errorf("%s: adapter made no change", a.ID)
	}
	return result, nil
}

func (a adapter) patch(dir, version string) error {
	path := filepath.Join(dir, filepath.FromSlash(a.File))
	old, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("%s: %w", a.ID, err)
	}
	result, err := a.apply(old, version)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, result, 0644); err != nil {
		return err
	}
	before, after := sha256.Sum256(old), sha256.Sum256(result)
	fmt.Fprintf(os.Stderr, "[adapter] %s %s@%s %s %d edits %+d bytes %x -> %x (%s)\n", a.ID, filepath.Base(a.Module), version, a.File, len(a.Edits), len(result)-len(old), before[:6], after[:6], a.Regression)
	return nil
}

type dependency struct {
	Path, Dir, Version string
	Replace            json.RawMessage
}

func lookup(dep string) (dependency, error) {
	cmd := exec.Command("go", "list", "-mod=readonly", "-m", "-json", dep)
	cmd.Stderr = os.Stderr
	cmd.Env = append(cmd.Environ(), "GOWORK=off")
	output, err := cmd.Output()
	if err != nil {
		return dependency{}, err
	}
	var d dependency
	if json.Unmarshal(output, &d) != nil || d.Path != dep || len(d.Replace) > 0 || !filepath.IsAbs(d.Dir) {
		return d, fmt.Errorf("cannot locate pinned module %s", dep)
	}
	return d, nil
}

func build() error {
	wd, err := os.Getwd()
	if err != nil {
		return err
	}
	module := filepath.Base(wd)
	manifest := len(os.Args) == 2 && os.Args[1] == "--manifest"
	if (!manifest && len(os.Args) < 3) || (module != "core-daemon" && module != "core-shared" && module != "libcore") {
		return fmt.Errorf("run with_clash_names.go from core-daemon, core-shared or libcore with a build command")
	}
	target := os.Getenv("HACBOX_TARGET_OS")
	if target == "" {
		target = runtime.GOOS
	}
	darwin := module != "libcore" && target == "darwin"
	adapters, err := plan(darwin)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "hacbox-clash-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	modules := []string{"core-shared"}
	if module != "core-shared" {
		modules = append(modules, module)
	}
	for _, name := range modules {
		if err := os.CopyFS(filepath.Join(tmp, name), os.DirFS(filepath.Join(wd, "..", name))); err != nil {
			return err
		}
	}
	run := func(cmd *exec.Cmd) error {
		cmd.Dir = filepath.Join(tmp, module)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		cmd.Env = append(cmd.Environ(), "GOWORK=off")
		if module != "libcore" {
			for _, name := range []string{"OS", "ARCH"} {
				if target := os.Getenv("HACBOX_TARGET_" + name); target != "" {
					cmd.Env = append(cmd.Env, "GO"+name+"="+target)
				}
			}
		}
		return cmd.Run()
	}
	copied := map[string]string{}
	for _, a := range adapters {
		name := filepath.Base(a.Module)
		dir := filepath.Join(tmp, name)
		if _, ok := copied[a.Module]; !ok {
			d, err := lookup(a.Module)
			if err != nil {
				return fmt.Errorf("%s: %w", a.ID, err)
			}
			if err := os.CopyFS(dir, os.DirFS(d.Dir)); err != nil {
				return err
			}
			if err := run(exec.Command("go", "mod", "edit", "-replace="+a.Module+"=../"+name)); err != nil {
				return err
			}
			copied[a.Module] = d.Version
		}
		if err := a.patch(dir, copied[a.Module]); err != nil {
			return err
		}
	}
	if darwin {
		extra, err := fs.Sub(sources, "macos")
		if err != nil {
			return err
		}
		if err := os.CopyFS(filepath.Join(tmp, "sing-box"), extra); err != nil {
			return err
		}
	}
	if manifest {
		// Only report a plan after the same version and source checks used by
		// the package builder have run. Never include checkout or cache paths.
		type entry struct{ ID, Module, Version, File, Regression, RemoveWhen string }
		entries := make([]entry, 0, len(adapters))
		for _, a := range adapters {
			entries = append(entries, entry{a.ID, a.Module, copied[a.Module], a.File, a.Regression, a.RemoveWhen})
		}
		return json.NewEncoder(os.Stdout).Encode(entries)
	}
	return run(exec.Command(os.Args[1], os.Args[2:]...))
}

func main() {
	if err := build(); err != nil {
		fmt.Fprintln(os.Stderr, "Radium dependency adaptation:", err)
		os.Exit(1)
	}
}
