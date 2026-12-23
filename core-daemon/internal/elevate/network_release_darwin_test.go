//go:build darwin && mac_release

package elevate

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/macnet"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacLegacyHelperOnlyUpgradeRefused(t *testing.T) {
	if err := RequestPhase11HelperInstall(); err == nil || err.Error() != "mac_network_full_upgrade_required" {
		t.Fatal("legacy core cannot use the socket-pair helper")
	}
}

func TestMacGrantAccount(t *testing.T) {
	if !canExecuteHelper(80, nil) || !canExecuteHelper(20, []int{20, 80}) || canExecuteHelper(20, []int{20, 81}) {
		t.Fatal("grant would not match executable group")
	}
}

func TestMacVerifyInstallBinary(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "fixture")
	data := []byte("offline fixture")
	if err := os.WriteFile(path, data, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	sha := fmt.Sprintf("%x", sha256.Sum256(data))
	n := int64(len(data))
	for _, tc := range []struct {
		path, digest string
		size         int64
		ok           bool
	}{
		{path, sha, n, true}, {path, sha, 0, true}, {path, sha, n + 1, false}, {path, strings.Repeat("0", 64), n, false},
		{path + ".link", sha, n, false}, {dir, sha, 0, false}, {path + ".missing", sha, n, false},
	} {
		if err := verifyInstallBinary(tc.path, tc.digest, tc.size); (err == nil) != tc.ok {
			t.Fatalf("%+v gave %v", tc, err)
		}
	}
}

func TestMacServiceInstallBoundary(t *testing.T) {
	digest := strings.Repeat("a", 64)
	hash := strings.Repeat("3", 40)
	for _, tc := range []struct {
		uid          int
		hash, digest string
	}{
		{0, hash, digest}, {-1, hash, digest}, {501, "", digest}, {501, hash, ""}, {501, "$" + hash[1:], digest}, {501, hash, digest[:63] + "\n"},
	} {
		if _, e := installCommand(tc.uid, tc.hash, tc.digest); e == nil {
			t.Fatal("accepted invalid installer input")
		}
	}
	cmd, err := installCommand(501, hash, digest)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cmd, helperSource) || !strings.Contains(cmd, "/usr/bin/shasum -a 256 -c -") || !strings.Contains(cmd, "install 501 "+hash) || !strings.Contains(authorizeScript, "with administrator privileges") {
		t.Fatal("installer lost integrity checks")
	}
	if strings.Index(cmd, "shasum") > strings.Index(cmd, "install 501") || strings.Contains(cmd, "sudo") {
		t.Fatal("unexpected privileged path")
	}
	// Syntax validation only. Do not run any part of the installer.
	shell := exec.Command("/bin/sh", "-n")
	shell.Stdin = strings.NewReader(cmd)
	if e := shell.Run(); e != nil {
		t.Fatal(e)
	}
	if err = RequestInstallService("/tmp/other", "/tmp", "/tmp"); err != installLocation {
		t.Fatal("development build allowed to install", err)
	}
}

func TestMacServiceRevokeBoundary(t *testing.T) {
	digest, hash := strings.Repeat("a", 64), strings.Repeat("c", 40)
	if err := RequestUninstallService(macnet.Core); err != installLocation {
		t.Fatal("development build allowed to revoke", err)
	}
	if _, err := serviceCommand("revoke;", 501, hash, digest); err == nil {
		t.Fatal("unexpected operation allowed")
	}
	if !strings.Contains(revokeScript, "with administrator privileges") || !strings.Contains(revokeScript, "撤销") {
		t.Fatal("revoke must request distinct administrator approval")
	}
	for _, tc := range []struct {
		name    string
		want    error
		prompts int
	}{
		{"busy", macnet.ErrBusy, 0},
		{"unavailable", macnet.ErrUnavailable, 0},
		{"recovery", macnet.ErrPending, 0},
		{"identity", revokeFailure, 0},
		{"malformed", revokeFailure, 0},
		{"replaced", revokeFailure, 0},
		{"cancelled", revokeFailure, 1},
		{"competing lease", macnet.ErrBusy, 1},
		{"late record", macnet.ErrPending, 1},
		{"idle", nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "busy" {
				installMu.Lock()
				defer installMu.Unlock()
			}
			probe := func() error {
				switch tc.name {
				case "busy":
					t.Fatal("competing request allowed")
				case "unavailable":
					return macnet.ErrUnavailable
				case "recovery":
					return macnet.ErrPending
				}
				return nil
			}
			identity := func() (string, error) {
				switch tc.name {
				case "identity":
					return "", macnet.ErrUnavailable
				case "malformed":
					return hash[:39] + ";", nil
				}
				return hash, nil
			}
			verified := false
			verify := func(path, sha string, size int64) error {
				if path != helperSource || sha != digest || size != 0 {
					t.Fatal("revoke helper verification mismatch")
				}
				if tc.name == "replaced" {
					return installFailure
				}
				verified = true
				return nil
			}
			calls := 0
			authorize := func(ctx context.Context, cmd string) error {
				calls++
				_, bounded := ctx.Deadline()
				if !verified || !bounded || !strings.HasSuffix(cmd, "revoke 501 "+hash) ||
					!strings.Contains(cmd, "/usr/bin/shasum -a 256 -c -") || !strings.Contains(cmd, "/usr/bin/codesign --verify --strict") {
					t.Fatal("unexpected revoke command")
				}
				return tc.want
			}
			if err := requestRevoke(501, digest, probe, identity, verify, authorize); err != tc.want || calls != tc.prompts {
				t.Fatalf("got %v with %d prompts", err, calls)
			}
		})
	}
}

func TestMacGrantReadinessIndependentOfWorker(t *testing.T) {
	for _, tt := range []struct {
		installed, running bool
		err                error
		granted, ready     bool
		message            string
	}{
		{false, false, macnet.ErrUnavailable, false, false, "mac_network_service_required"},
		{true, false, macnet.ErrUnavailable, false, false, "mac_network_update_required"},
		{true, false, nil, true, true, ""},
		{true, true, nil, true, true, ""},
		{true, true, macnet.ErrPending, true, false, "mac_network_recovery_pending"},
	} {
		s := grantStatus(model.PrivilegeStatus{}, tt.installed, tt.running, tt.err)
		if s.ServiceInstalled != tt.installed || s.ServiceRunning != tt.running || s.MacSetuidGranted != tt.granted || s.TunReady != tt.ready || s.Message != tt.message {
			t.Fatalf("%+v: %+v", tt, s)
		}
	}
}
