package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/userfile"
	"github.com/hacrubin/hacbox/core-shared/controller"
)

type dashboardFileDigest struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type dashboardManifest struct {
	Stamp string                         `json:"stamp"`
	Files map[string]dashboardFileDigest `json:"files"`
}

var indexAssetRefPattern = regexp.MustCompile(`(?i)(?:src|href)=["'](\./[^"'?#]+)["']`)

// ResolveBundledDashboardDir locates the bundled sing-box dashboard directory
// next to the ruleset assets or executable. Returns "" when not bundled.
func ResolveBundledDashboardDir(rulesetDir, execPath string) string {
	var candidates []string
	if rulesetDir != "" {
		candidates = append(candidates, filepath.Join(filepath.Dir(rulesetDir), controller.DashboardPath))
	}
	if execPath != "" {
		exeDir := filepath.Dir(execPath)
		candidates = append(candidates,
			filepath.Join(exeDir, controller.DashboardPath),
			filepath.Join(filepath.Dir(exeDir), controller.DashboardPath),
		)
	}
	for _, c := range candidates {
		if info, err := os.Stat(filepath.Join(c, "index.html")); err == nil && !info.IsDir() {
			return c
		}
	}
	return ""
}

// VerifyInstalledDashboardDir checks that destDir contains an offline install
// (without .etag) backed by a valid manifest whose every file matches both byte
// size and SHA-256 digest, and that all local assets referenced by index.html exist.
func VerifyInstalledDashboardDir(workingDir string) bool {
	if workingDir == "" {
		return false
	}
	destDir := filepath.Join(workingDir, controller.DashboardPath)
	if _, etagErr := os.Stat(filepath.Join(destDir, ".etag")); !os.IsNotExist(etagErr) {
		return false
	}
	manifestPath := filepath.Join(workingDir, controller.DashboardPath+".manifest")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return false
	}
	var m dashboardManifest
	if err := json.Unmarshal(raw, &m); err != nil || strings.TrimSpace(m.Stamp) == "" || len(m.Files) == 0 {
		return false
	}
	return verifyFilesAgainstMap(destDir, m.Files) && verifyIndexAndAssetRefs(destDir, m.Files)
}

// EnsureBundledDashboard unpacks bundled sing-box-dashboard assets into
// <workingDir>/sb-dashboard without a .etag file so sing-box serves them in
// user-provided offline mode. Every unpacked file size + SHA-256 digest and
// index.html asset reference is verified; upgrades swap both directory and
// manifest atomically and roll back both on failure.
func EnsureBundledDashboard(workingDir, bundledDir string) bool {
	if workingDir == "" || bundledDir == "" {
		return false
	}
	stampValue, expectedFiles, relFiles, err := computeDashboardInventory(bundledDir)
	if err != nil || len(relFiles) == 0 {
		return false
	}
	if !verifyIndexAndAssetRefs(bundledDir, expectedFiles) {
		return false
	}

	destDir := filepath.Join(workingDir, controller.DashboardPath)
	manifestPath := filepath.Join(workingDir, controller.DashboardPath+".manifest")
	if isCompleteManifestInstall(destDir, manifestPath, stampValue, expectedFiles) {
		return true
	}

	if err := os.MkdirAll(workingDir, 0o755); err != nil {
		return false
	}
	tmpDir := destDir + ".unpack"
	_ = os.RemoveAll(tmpDir)
	if err := os.MkdirAll(tmpDir, 0o755); err != nil {
		return false
	}
	for _, rel := range relFiles {
		srcPath := filepath.Join(bundledDir, rel)
		dstPath := filepath.Join(tmpDir, rel)
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
			_ = os.RemoveAll(tmpDir)
			return false
		}
		if err := copyRegularFile(srcPath, dstPath); err != nil {
			_ = os.RemoveAll(tmpDir)
			return false
		}
	}
	if !verifyFilesAgainstMap(tmpDir, expectedFiles) || !verifyIndexAndAssetRefs(tmpDir, expectedFiles) {
		_ = os.RemoveAll(tmpDir)
		return false
	}

	manifestBytes, err := json.Marshal(dashboardManifest{
		Stamp: stampValue,
		Files: expectedFiles,
	})
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return false
	}
	manifestTmp := manifestPath + ".tmp"
	if err := os.WriteFile(manifestTmp, manifestBytes, 0o644); err != nil {
		_ = os.RemoveAll(tmpDir)
		return false
	}

	// Swap atomically: move previous directory and manifest aside before moving
	// the staged copies in, and restore both if either commit fails.
	prevDir := destDir + ".prev"
	prevManifest := manifestPath + ".prev"
	_ = os.RemoveAll(prevDir)
	_ = os.Remove(prevManifest)
	hadPrevDir := false
	hadPrevManifest := false
	if _, statErr := os.Stat(manifestPath); statErr == nil {
		if err := os.Rename(manifestPath, prevManifest); err != nil {
			_ = os.RemoveAll(tmpDir)
			_ = os.Remove(manifestTmp)
			return false
		}
		hadPrevManifest = true
	}
	rollback := func() {
		_ = os.RemoveAll(tmpDir)
		_ = os.Remove(manifestTmp)
		if hadPrevDir {
			_ = os.RemoveAll(destDir)
			_ = os.Rename(prevDir, destDir)
		}
		if hadPrevManifest {
			_ = os.Remove(manifestPath)
			_ = os.Rename(prevManifest, manifestPath)
		}
	}
	if _, statErr := os.Stat(destDir); statErr == nil {
		if err := os.Rename(destDir, prevDir); err != nil {
			rollback()
			return false
		}
		hadPrevDir = true
	}
	if err := os.Rename(tmpDir, destDir); err != nil {
		rollback()
		return false
	}
	if err := os.Rename(manifestTmp, manifestPath); err != nil {
		rollback()
		return false
	}
	if hadPrevDir {
		_ = os.RemoveAll(prevDir)
	}
	if hadPrevManifest {
		_ = os.Remove(prevManifest)
	}
	if filepath.Base(workingDir) == "runtime" {
		_ = userfile.RestoreRuntimeOwnership(filepath.Dir(workingDir))
	}
	return true
}

func isCompleteManifestInstall(destDir, manifestPath, expectedStamp string, expectedFiles map[string]dashboardFileDigest) bool {
	if _, etagErr := os.Stat(filepath.Join(destDir, ".etag")); !os.IsNotExist(etagErr) {
		return false
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return false
	}
	var m dashboardManifest
	if err := json.Unmarshal(raw, &m); err != nil || m.Stamp != expectedStamp || len(m.Files) != len(expectedFiles) {
		return false
	}
	for rel, want := range expectedFiles {
		got, ok := m.Files[rel]
		if !ok || got != want {
			return false
		}
	}
	return verifyFilesAgainstMap(destDir, expectedFiles) && verifyIndexAndAssetRefs(destDir, expectedFiles)
}

func verifyFilesAgainstMap(dir string, expected map[string]dashboardFileDigest) bool {
	sawIndex := false
	for rel, want := range expected {
		if want.Size < 0 || len(want.SHA256) != 64 || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, ".") || strings.Contains(rel, "/.") {
			return false
		}
		clean := filepath.Clean(filepath.FromSlash(rel))
		if !filepath.IsLocal(clean) {
			return false
		}
		fullPath := filepath.Join(dir, clean)
		info, err := os.Stat(fullPath)
		if err != nil || info.IsDir() || info.Size() != want.Size {
			return false
		}
		actualHash, err := hashRegularFileSHA256(fullPath)
		if err != nil || actualHash != want.SHA256 {
			return false
		}
		if rel == "index.html" {
			if want.Size == 0 {
				return false
			}
			sawIndex = true
		}
	}
	return sawIndex
}

func verifyIndexAndAssetRefs(dir string, manifested map[string]dashboardFileDigest) bool {
	indexPath := filepath.Join(dir, "index.html")
	info, err := os.Stat(indexPath)
	if err != nil || info.IsDir() || info.Size() == 0 {
		return false
	}
	raw, err := os.ReadFile(indexPath)
	if err != nil {
		return false
	}
	matches := indexAssetRefPattern.FindAllSubmatch(raw, -1)
	for _, m := range matches {
		ref := strings.TrimPrefix(string(m[1]), "./")
		if ref == "" || strings.Contains(ref, "..") {
			continue
		}
		clean := filepath.Clean(filepath.FromSlash(ref))
		if !filepath.IsLocal(clean) {
			return false
		}
		slashRef := filepath.ToSlash(clean)
		if manifested != nil {
			if digest, ok := manifested[slashRef]; !ok || digest.Size == 0 {
				return false
			}
		}
		refInfo, statErr := os.Stat(filepath.Join(dir, clean))
		if statErr != nil || refInfo.IsDir() || refInfo.Size() == 0 {
			return false
		}
	}
	return true
}

func computeDashboardInventory(root string) (string, map[string]dashboardFileDigest, []string, error) {
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		name := d.Name()
		if path != root && strings.HasPrefix(name, ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		files = append(files, rel)
		return nil
	})
	if err != nil {
		return "", nil, nil, err
	}
	sort.Strings(files)
	digests := make(map[string]dashboardFileDigest, len(files))
	h := sha256.New()
	for _, rel := range files {
		fullPath := filepath.Join(root, rel)
		info, err := os.Stat(fullPath)
		if err != nil {
			return "", nil, nil, err
		}
		fileHash, err := hashRegularFileSHA256(fullPath)
		if err != nil {
			return "", nil, nil, err
		}
		slash := filepath.ToSlash(rel)
		digests[slash] = dashboardFileDigest{
			Size:   info.Size(),
			SHA256: fileHash,
		}
		_, _ = io.WriteString(h, slash)
		_, _ = h.Write([]byte{0})
		_, _ = io.WriteString(h, strconv.FormatInt(info.Size(), 10))
		_, _ = io.WriteString(h, "|")
		_, _ = io.WriteString(h, fileHash)
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))[:24], digests, files, nil
}

func hashRegularFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyRegularFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
