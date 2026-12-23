package cloudsync

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestEnvelopeEncryptDecryptAndCrossPlatformMerge(t *testing.T) {
	local := model.DefaultAppSettings()
	local.MixedPort = 7890
	local.WinBridgeBundles = []string{"antigravity", "git"}
	local.SyncProvider = ProviderWebDAV
	local.WebdavPassword = "keep-local-webdav-secret"

	androidSnap := json.RawMessage(`{"perAppEnabled":true,"perAppBypassMode":true,"perAppPackages":["com.tencent.mm"]}`)
	payload := BuildPayload(
		local,
		[]model.ProxyGroup{{ID: 1, Name: "SubA", Type: model.GroupSubscription, SubscriptionUrl: "https://sub.example/a"}},
		[]model.ProxyProfile{{ID: 10, GroupID: 1, Name: "US Hy2", Protocol: model.ProtocolHysteria2, Config: model.ProxyConfig{Protocol: model.ProtocolHysteria2, Server: "us.example.com", ServerPort: 443}}},
		[]model.RoutingRule{{ID: 1, Name: "Android Rule", Enabled: true, Packages: "com.android.chrome", Outbound: "direct"}},
		map[string]json.RawMessage{"android": androidSnap},
	)

	// Verify encrypted round-trip
	rawEnc, err := EncodeEnvelope(payload, "my-secret-passphrase")
	if err != nil {
		t.Fatalf("EncodeEnvelope encrypted: %v", err)
	}
	if strings.Contains(string(rawEnc), "us.example.com") {
		t.Fatalf("encrypted envelope leaked server host in plaintext")
	}
	meta, err := ParseRemoteMeta(rawEnc)
	if err != nil || !meta.Encrypted || meta.ProfileCount != 1 {
		t.Fatalf("ParseRemoteMeta unexpected: %+v err=%v", meta, err)
	}
	if _, err := DecodeEnvelope(rawEnc, ""); !errors.Is(err, ErrPasswordNeeded) {
		t.Fatalf("expected ErrPasswordNeeded, got %v", err)
	}
	if _, err := DecodeEnvelope(rawEnc, "wrong-password"); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed, got %v", err)
	}
	dec, err := DecodeEnvelope(rawEnc, "my-secret-passphrase")
	if err != nil {
		t.Fatalf("DecodeEnvelope valid passphrase: %v", err)
	}
	if len(dec.Profiles) != 1 || dec.Profiles[0].Name != "US Hy2" {
		t.Fatalf("decoded profiles mismatch: %+v", dec.Profiles)
	}
	if string(dec.PlatformSnapshots["android"]) != string(androidSnap) {
		t.Fatalf("android platform snapshot was not preserved")
	}

	// Apply on a different machine and verify local port + credentials stay intact
	otherMachine := model.DefaultAppSettings()
	otherMachine.MixedPort = 2080
	otherMachine.SyncProvider = ProviderWebDAV
	otherMachine.WebdavPassword = "local-webdav-secret"
	dec.SharedSettings.OutboundMode = "GLOBAL"
	dec.SharedSettings.RemoteDns = "https://8.8.8.8/dns-query"
	merged := MergePayloadIntoSettings(otherMachine, dec)
	if merged.MixedPort != 2080 {
		t.Fatalf("expected local MixedPort 2080 preserved, got %d", merged.MixedPort)
	}
	if merged.WebdavPassword != "local-webdav-secret" {
		t.Fatalf("expected local sync credentials preserved")
	}
	if merged.OutboundMode != "GLOBAL" || merged.RemoteDns != "https://8.8.8.8/dns-query" {
		t.Fatalf("expected shared settings applied: %+v", merged)
	}
	if runtime.GOOS == "windows" && len(merged.WinBridgeBundles) != 2 {
		t.Fatalf("expected windows platform snapshot restored, got %+v", merged.WinBridgeBundles)
	}
}

func TestWebDAVRoundTrip(t *testing.T) {
	var mu sync.Mutex
	files := map[string][]byte{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "alice" || pass != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case "PROPFIND":
			w.WriteHeader(207)
		case "MKCOL":
			w.WriteHeader(http.StatusCreated)
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			files[r.URL.Path] = b
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			b, ok := files[r.URL.Path]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(b)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	cfg := WebDAVConfig{
		BaseURL:  srv.URL + "/dav/HacBox",
		Username: "alice",
		Password: "secret",
		FileName: DefaultFileName,
	}
	client := srv.Client()
	ctx := context.Background()

	if err := WebDAVTest(ctx, client, cfg); err != nil {
		t.Fatalf("WebDAVTest failed: %v", err)
	}
	if _, err := WebDAVDownload(ctx, client, cfg); !errors.Is(err, ErrRemoteNotFound) {
		t.Fatalf("expected ErrRemoteNotFound before upload, got %v", err)
	}
	payload := []byte(`{"schemaVersion":1,"encrypted":false}`)
	if err := WebDAVUpload(ctx, client, cfg, payload); err != nil {
		t.Fatalf("WebDAVUpload failed: %v", err)
	}
	got, err := WebDAVDownload(ctx, client, cfg)
	if err != nil {
		t.Fatalf("WebDAVDownload failed: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("WebDAVDownload = %q, want %q", string(got), string(payload))
	}
}

func TestMergeSettingsClearsExplicitEmptyPerAppListsAndProjectsMode(t *testing.T) {
	local := model.DefaultAppSettings()
	local.PerAppEnabled = true
	local.PerAppBypassMode = true
	local.PerAppEntries = []model.PerAppEntry{{ID: "a", Name: "A", Pattern: "a.exe"}}
	local.PerAppBypassEntries = []model.PerAppEntry{{ID: "a", Name: "A", Pattern: "a.exe"}}
	local.PerAppProxyEntries = []model.PerAppEntry{{ID: "b", Name: "B", Pattern: "b.exe"}}
	local.TunAppBundles = []string{"browser"}
	local.TunBypassBundles = []string{"browser"}
	local.TunProxyBundles = []string{"dev_tools"}

	// Remote explicitly switches to proxy-only mode with BOTH lists cleared to empty.
	remoteSettings := model.DefaultAppSettings()
	remoteSettings.PerAppEnabled = true
	remoteSettings.PerAppBypassMode = false
	remoteSettings.PerAppEntries = nil
	remoteSettings.PerAppBypassEntries = nil
	remoteSettings.PerAppProxyEntries = nil
	remoteSettings.TunAppBundles = nil
	remoteSettings.TunBypassBundles = nil
	remoteSettings.TunProxyBundles = nil

	payload := BuildPayload(remoteSettings, nil, nil, nil, nil)
	merged := MergePayloadIntoSettings(local, &payload)

	if runtime.GOOS == "darwin" {
		if !merged.PerAppBypassMode || !reflect.DeepEqual(merged.PerAppEntries, local.PerAppEntries) || !reflect.DeepEqual(merged.TunAppBundles, local.TunAppBundles) {
			t.Fatal("remote list changed Mac settings")
		}
		return
	}
	if merged.PerAppBypassMode {
		t.Fatalf("expected PerAppBypassMode=false after merge")
	}
	if len(merged.PerAppEntries) != 0 || len(merged.PerAppBypassEntries) != 0 || len(merged.PerAppProxyEntries) != 0 {
		t.Fatalf("expected all per-app entry lists cleared, got active=%v bypass=%v proxy=%v",
			merged.PerAppEntries, merged.PerAppBypassEntries, merged.PerAppProxyEntries)
	}
	if len(merged.TunAppBundles) != 0 || len(merged.TunBypassBundles) != 0 || len(merged.TunProxyBundles) != 0 {
		t.Fatalf("expected all tun bundle lists cleared, got active=%v bypass=%v proxy=%v",
			merged.TunAppBundles, merged.TunBypassBundles, merged.TunProxyBundles)
	}
}

func TestLegacyNullSnapshotProjectsTargetModeList(t *testing.T) {
	bypassList := []model.PerAppEntry{{ID: "b", Name: "bypass-app", Enabled: true, Pattern: "bypass.exe"}}
	proxyList := []model.PerAppEntry{{ID: "p", Name: "proxy-app", Enabled: true, Pattern: "proxy.exe"}}
	local := model.DefaultAppSettings()
	local.PerAppEnabled = true
	local.PerAppBypassMode = true
	local.PerAppDualInit = true
	local.PerAppEntries = bypassList
	local.PerAppBypassEntries = bypassList
	local.PerAppProxyEntries = proxyList
	local.TunAppBundles = []string{"bypass-bundle"}
	local.TunBypassBundles = []string{"bypass-bundle"}
	local.TunProxyBundles = []string{"proxy-bundle"}

	payload := BuildPayload(local, nil, nil, nil, nil)
	payload.PlatformSnapshots[runtime.GOOS] = json.RawMessage(`{"perAppEnabled":true,"perAppBypassMode":false,"perAppEntries":null,"tunAppBundles":null}`)
	merged := MergePayloadIntoSettings(local, &payload)
	if runtime.GOOS == "darwin" {
		if !merged.PerAppBypassMode || !reflect.DeepEqual(merged.PerAppEntries, bypassList) || !reflect.DeepEqual(merged.TunAppBundles, local.TunAppBundles) {
			t.Fatal("legacy remote list changed Mac settings")
		}
		return
	}
	if merged.PerAppBypassMode {
		t.Fatal("expected PerAppBypassMode=false")
	}
	if len(merged.PerAppEntries) != 1 || merged.PerAppEntries[0].Name != "proxy-app" {
		t.Fatalf("expected proxy-app projected, got %+v", merged.PerAppEntries)
	}
	if len(merged.TunAppBundles) != 1 || merged.TunAppBundles[0] != "proxy-bundle" {
		t.Fatalf("expected proxy-bundle projected, got %+v", merged.TunAppBundles)
	}
}
