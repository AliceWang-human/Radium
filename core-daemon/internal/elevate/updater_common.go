package elevate

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// WindowsUpdatePlan is written by HacBox Desktop to hand off in-place upgrade
// execution to a native PE-stamped hacbox-core.exe binary (no PowerShell/VBS).
type WindowsUpdatePlan struct {
	PidToWait    int      `json:"pidToWait"`
	SourceDir    string   `json:"sourceDir,omitempty"`
	InstallDir   string   `json:"installDir"`
	StageDir     string   `json:"stageDir,omitempty"`
	PkgPath      string   `json:"pkgPath,omitempty"`
	MsiPath      string   `json:"msiPath,omitempty"`
	ExePath      string   `json:"exePath"`
	LogPath      string   `json:"logPath,omitempty"`
	EndpointPath string   `json:"endpointPath,omitempty"`
	RelaunchArgs []string `json:"relaunchArgs,omitempty"`
	KeepSource   bool     `json:"keepSource,omitempty"`
}

// ExtractZip extracts a ZIP archive safely into destDir with Zip-Slip path guards.
func ExtractZip(zipPath, destDir string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	defer zr.Close()

	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return fmt.Errorf("resolve destination: %w", err)
	}
	if err := os.MkdirAll(absDest, 0o755); err != nil {
		return fmt.Errorf("create destination: %w", err)
	}
	destPrefix := absDest
	if !strings.HasSuffix(destPrefix, string(os.PathSeparator)) {
		destPrefix += string(os.PathSeparator)
	}

	for _, f := range zr.File {
		rel := filepath.Clean(strings.ReplaceAll(f.Name, "\\", "/"))
		if rel == "." || rel == "" {
			continue
		}
		target := filepath.Join(absDest, rel)
		absTarget, err := filepath.Abs(target)
		if err != nil {
			return fmt.Errorf("invalid zip entry %q: %w", f.Name, err)
		}
		if absTarget != absDest && !strings.HasPrefix(absTarget, destPrefix) {
			return fmt.Errorf("unsafe zip entry path: %q", f.Name)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(absTarget, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(absTarget), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		mode := f.Mode()
		if mode == 0 {
			mode = 0o644
		}
		out, err := os.OpenFile(absTarget, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
		if err != nil {
			_ = rc.Close()
			return err
		}
		_, copyErr := io.Copy(out, rc)
		closeErr := out.Close()
		_ = rc.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}
