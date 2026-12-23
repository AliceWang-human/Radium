//go:build windows

package winbridge

import (
	"path/filepath"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestBridgeUpdateMatcherHotSwapsLiveSession(t *testing.T) {
	dir := t.TempDir()
	codeExe := filepath.Join(dir, "Code.exe")
	helperExe := filepath.Join(dir, "resources", "app", "bin", "helper.exe")

	b := New()
	sess := &bridgeSession{
		bridge:      b,
		gen:         1,
		standbyOnly: false,
	}
	sess.matcher.Store(newProcessMatcher(false, []model.PerAppEntry{
		{ID: "p1", Name: "VS Code", MatchMode: model.MatchModeProcessName, Pattern: "Code.exe", Enabled: true},
	}))
	b.session = sess

	if !sess.matcher.Load().shouldIntercept(codeExe) {
		t.Fatalf("expected initial matcher to match Code.exe")
	}
	if sess.matcher.Load().shouldIntercept(helperExe) {
		t.Fatalf("expected initial matcher NOT to match custom-dir helper.exe")
	}

	updated := b.UpdateMatcher(false, []model.PerAppEntry{
		{ID: "p1", Name: "VS Code", MatchMode: model.MatchModeProcessName, Pattern: "Code.exe", Enabled: true},
		{ID: "d1", Name: "VS Code", MatchMode: model.MatchModeDirPrefix, Pattern: dir, Enabled: true},
	})
	if !updated {
		t.Fatalf("expected UpdateMatcher to succeed on live non-standby session")
	}
	if !sess.matcher.Load().shouldIntercept(helperExe) {
		t.Fatalf("expected hot-swapped matcher to match custom-dir helper.exe")
	}

	// Standby session must return false so caller falls back to opening WinDivert.
	sess.standbyOnly = true
	if b.UpdateMatcher(false, []model.PerAppEntry{
		{ID: "p1", Name: "VS Code", MatchMode: model.MatchModeProcessName, Pattern: "Code.exe", Enabled: true},
	}) {
		t.Fatalf("expected UpdateMatcher to return false for standby session")
	}
}
