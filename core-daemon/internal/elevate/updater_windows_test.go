//go:build windows

package elevate

import (
	"archive/zip"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"unsafe"
)

func TestShellExecuteInfoWLayout(t *testing.T) {
	size := unsafe.Sizeof(shellExecuteInfoW{})
	if runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64" {
		if size != 112 {
			t.Fatalf("expected 64-bit SHELLEXECUTEINFOW size 112, got %d", size)
		}
	}
}

func TestExtractZipAndZipSlipGuard(t *testing.T) {
	dir := t.TempDir()
	goodZip := filepath.Join(dir, "good.zip")
	f, err := os.Create(goodZip)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("HacBox/resources/app.asar")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("payload"))
	_ = zw.Close()
	_ = f.Close()

	dest := filepath.Join(dir, "out")
	if err := ExtractZip(goodZip, dest); err != nil {
		t.Fatalf("ExtractZip failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "HacBox", "resources", "app.asar"))
	if err != nil || string(got) != "payload" {
		t.Fatalf("unexpected extracted payload: %q err=%v", string(got), err)
	}

	// Verify Zip-Slip is rejected
	badZip := filepath.Join(dir, "bad.zip")
	bf, err := os.Create(badZip)
	if err != nil {
		t.Fatal(err)
	}
	bzw := zip.NewWriter(bf)
	bw, _ := bzw.Create("../escape.txt")
	_, _ = bw.Write([]byte("evil"))
	_ = bzw.Close()
	_ = bf.Close()

	if err := ExtractZip(badZip, filepath.Join(dir, "out-bad")); err == nil {
		t.Fatal("expected Zip-Slip path to be rejected")
	}
}

func TestDiffCoreBinariesAndMirrorDirectory(t *testing.T) {
	src := t.TempDir()
	dst := t.TempDir()

	srcBin := filepath.Join(src, "resources", "bin")
	dstBin := filepath.Join(dst, "resources", "bin")
	_ = os.MkdirAll(srcBin, 0o755)
	_ = os.MkdirAll(dstBin, 0o755)

	_ = os.WriteFile(filepath.Join(srcBin, "WinDivert.dll"), []byte("same-dll"), 0o644)
	_ = os.WriteFile(filepath.Join(dstBin, "WinDivert.dll"), []byte("same-dll"), 0o644)
	_ = os.WriteFile(filepath.Join(srcBin, "hacbox-core.exe"), []byte("core-v2"), 0o644)
	_ = os.WriteFile(filepath.Join(dstBin, "hacbox-core.exe"), []byte("core-v1"), 0o644)
	_ = os.WriteFile(filepath.Join(src, "resources", "app.asar"), []byte("asar-v2"), 0o644)

	changed, skipRel := diffCoreBinaries(src, dst)
	if len(changed) != 1 || changed[0] != "hacbox-core.exe" {
		t.Fatalf("expected only hacbox-core.exe changed, got %v", changed)
	}
	if !skipRel[filepath.Join("resources", "bin", "windivert.dll")] {
		t.Fatalf("expected identical WinDivert.dll to be skipped, got %v", skipRel)
	}

	logger := &updateLogger{}
	if err := mirrorDirectory(src, dst, skipRel, true, logger); err != nil {
		t.Fatalf("mirrorDirectory failed: %v", err)
	}
	gotCore, _ := os.ReadFile(filepath.Join(dstBin, "hacbox-core.exe"))
	gotAsar, _ := os.ReadFile(filepath.Join(dst, "resources", "app.asar"))
	if string(gotCore) != "core-v2" || string(gotAsar) != "asar-v2" {
		t.Fatalf("mirror mismatch: core=%q asar=%q", string(gotCore), string(gotAsar))
	}

	// Verify ApplyWindowsUpdate non-elevated mirror path with KeepSource & no relaunch exe
	planPath := filepath.Join(t.TempDir(), "plan.json")
	plan := WindowsUpdatePlan{
		SourceDir:  src,
		InstallDir: dst,
		KeepSource: true,
	}
	b, _ := json.Marshal(plan)
	_ = os.WriteFile(planPath, b, 0o644)
	if err := ApplyWindowsUpdate(planPath, false); err != nil {
		t.Fatalf("ApplyWindowsUpdate failed: %v", err)
	}
}

func TestMirrorDirectoryRollsBackOnMidMirrorConflict(t *testing.T) {
	src := t.TempDir()
	dst := t.TempDir()

	// Pre-populate original v1 files in dst plus a directory colliding with a later file in src.
	_ = os.WriteFile(filepath.Join(dst, "A_HacBox.exe"), []byte("old-exe-v1"), 0o644)
	_ = os.MkdirAll(filepath.Join(dst, "Z_conflict"), 0o755)

	_ = os.WriteFile(filepath.Join(src, "A_HacBox.exe"), []byte("new-exe-v2"), 0o644)
	_ = os.WriteFile(filepath.Join(src, "B_brand_new.dll"), []byte("new-dll"), 0o644)
	_ = os.WriteFile(filepath.Join(src, "Z_conflict"), []byte("file-colliding-with-dir"), 0o644)

	err := mirrorDirectory(src, dst, map[string]bool{}, false, &updateLogger{})
	if err == nil {
		t.Fatalf("expected mirrorDirectory to fail on file/directory collision")
	}
	gotExe, readErr := os.ReadFile(filepath.Join(dst, "A_HacBox.exe"))
	if readErr != nil || string(gotExe) != "old-exe-v1" {
		t.Fatalf("expected A_HacBox.exe preserved/rolled back to v1, got %q err=%v", string(gotExe), readErr)
	}
	if _, statErr := os.Stat(filepath.Join(dst, "B_brand_new.dll")); !os.IsNotExist(statErr) {
		t.Fatalf("expected partial new file B_brand_new.dll to be rolled back")
	}
}

func TestRollbackPreservesBackupWhenRestoreFails(t *testing.T) {
	src := t.TempDir()
	dst := t.TempDir()
	target := filepath.Join(dst, "HacBox.exe")
	if err := os.WriteFile(target, []byte("old-v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "HacBox.exe"), []byte("new-v2"), 0o600); err != nil {
		t.Fatal(err)
	}
	journal, err := mirrorDirectoryTransactional(src, dst, nil, &updateLogger{})
	if err != nil {
		t.Fatal(err)
	}
	defer journal.commit()

	// Lock replaced file read-only so rollback restore fails.
	if err := os.Chmod(target, 0o400); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(target, 0o600)

	rbErr := journal.rollback(&updateLogger{})
	if rbErr == nil {
		t.Fatal("expected rollback error when target file is read-only")
	}
	saved, readErr := os.ReadFile(filepath.Join(journal.backupDir, "HacBox.exe"))
	if readErr != nil || string(saved) != "old-v1" {
		t.Fatalf("expected backup preserved after failed rollback, got %q err=%v", string(saved), readErr)
	}
}
