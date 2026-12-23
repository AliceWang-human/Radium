package cloudsync

import (
	"encoding/json"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"net/http"
	"strings"
	"testing"
)

func TestMacCloudNoDeviceSnapshot(t *testing.T) {
	local := model.DefaultAppSettings()
	local.TunStack = "local-stack"
	local.TunMtu = 8765
	local.PerAppEntries = []model.PerAppEntry{{ExecPath: "/private/fixture-only"}}
	local.WebdavPassword = "dav-sentinel"
	local.SyncEncryptionPassword = "sync-sentinel"
	local.OverrideJson = "old-override"
	local.PolicyGroupsEnabled = true
	payload := BuildPayload(local, nil, nil, nil, map[string]json.RawMessage{
		"darwin": json.RawMessage(`{"local":"mac-sentinel"}`), "android": json.RawMessage(`{"platform":"android"}`),
	})
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"fixture-only", "mac-sentinel", "dav-sentinel", "sync-sentinel", "local-stack", "8765"} {
		if strings.Contains(string(raw), marker) {
			t.Fatal("device data in cloud payload")
		}
	}
	if payload.PlatformSnapshots["android"] == nil || payload.PlatformSnapshots["darwin"] != nil || payload.DeviceName != model.MacProductName {
		t.Fatal("invalid snapshot preservation")
	}
	payload.SharedSettings.OverrideJson = ""
	payload.SharedSettings.PolicyGroupsEnabled = false
	payload.SharedSettings.TunStack = "remote-stack"
	payload.SharedSettings.TunMtu = 1443
	payload.PlatformSnapshots["darwin"] = json.RawMessage(`{"perAppEnabled":true}`)
	merged := MergePayloadIntoSettings(local, &payload)
	if merged.TunStack != local.TunStack || merged.TunMtu != local.TunMtu || merged.PerAppEnabled != local.PerAppEnabled || merged.OverrideJson != "" || merged.PolicyGroupsEnabled {
		t.Fatal("portable/device settings mismatch")
	}
}

func TestMacCloudRejectAmbiguousDocuments(t *testing.T) {
	payload := BuildPayload(model.DefaultAppSettings(), nil, nil, nil, nil)
	enc, err := EncodeEnvelope(payload, "test")
	if err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*Envelope){
		func(e *Envelope) { e.SchemaVersion++ }, func(e *Envelope) { e.Nonce = "" }, func(e *Envelope) { e.Salt = "eA==" },
		func(e *Envelope) { e.KDF = "unsupported" }, func(e *Envelope) { e.Iterations = 0 }, func(e *Envelope) { e.Payload = &payload },
	} {
		var e Envelope
		json.Unmarshal(enc, &e)
		edit(&e)
		raw, _ := json.Marshal(e)
		if _, err := DecodeEnvelope(raw, "test"); err == nil {
			t.Fatal("accepted malformed envelope")
		}
	}
	for _, bad := range []string{
		`{"schemaVersion":1,"payload":{"schemaVersion":1,"groups":[]}}`,
		`{"schemaVersion":1,"schemaVersion":1,"payload":{}}`,
		`{"schemaVersion":1,"payload":{"schemaVersion":1,"groups":[],"profiles":[],"rules":[],"sharedSettings":null}}`,
	} {
		if _, err := DecodeEnvelope([]byte(bad), ""); err == nil {
			t.Fatal("accepted partial document")
		}
	}
	raw, _ := EncodeEnvelope(payload, "")
	if _, err := DecodeEnvelope(raw, ""); err != nil {
		t.Fatal("legacy document rejected", err)
	}
}

func TestMacWebDAVCredentialBoundary(t *testing.T) {
	for _, url := range []string{"http://example.invalid/dav", "https://user:fixture@example.invalid/dav", "https://example.invalid/?key=fixture", "https://example.invalid/path#fixture", "https://example.invalid/file%2ejson", "https://a.invalid/#", "https://example.invalid/path with spaces"} {
		if PublicMacWebDAVURL(url) != "" {
			t.Fatal("unsafe URL in snapshot")
		}
		if _, _, err := webdavFileURL(WebDAVConfig{BaseURL: url}); err == nil || strings.Contains(err.Error(), "fixture") {
			t.Fatal("unsafe destination")
		}
	}
	client := NewHTTPClient(nil, 0)
	if client.CheckRedirect == nil || client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("automatic credential redirect")
	}
}
