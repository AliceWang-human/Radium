//go:build with_clash_api

package engine

import (
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-shared/controller"
)

// Verify real listeners and browser preflights without changing the system proxy.
func TestExternalControllerLifecycle(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	settings := controller.Settings{Enabled: true, Port: ln.Addr().(*net.TCPAddr).Port, PanelURL: "https://panel.example/ui", Secret: strings.Repeat("x", 32)}
	ln.Close()
	engine := New(t.TempDir(), t.TempDir())
	defer engine.Stop()
	const raw = `{"log":{"level":"info"},"outbounds":[{"type":"direct","tag":"direct"}]}`
	if err := engine.StartWithController(raw, settings); err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{DisableKeepAlives: true}
	client := http.Client{Transport: transport, Timeout: 2 * time.Second}
	check := func(method, path, key, origin string, want int) {
		t.Helper()
		req, err := http.NewRequest(method, "http://"+settings.Address()+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if method == "OPTIONS" {
			req.Header.Set("Access-Control-Request-Method", "GET")
			req.Header.Set("Access-Control-Request-Headers", "authorization")
			req.Header.Set("Access-Control-Request-Private-Network", "true")
		}
		res, err := client.Do(req)
		if err != nil {
			if want == 0 {
				return
			}
			t.Fatal(err)
		}
		defer res.Body.Close()
		if want == 0 || want > 0 && res.StatusCode != want {
			t.Fatalf("%s %s: got %d, want %d", method, path, res.StatusCode, want)
		}
		if method == "OPTIONS" {
			allowed := res.Header.Get("Access-Control-Allow-Origin")
			if origin == "https://panel.example" {
				if allowed != origin || res.Header.Get("Access-Control-Allow-Private-Network") != "true" {
					t.Fatalf("preflight: %v", res.Header)
				}
			} else if allowed != "" {
				t.Fatalf("allowed unexpected origin %q", allowed)
			}
		}
		body, _ := io.ReadAll(res.Body)
		if strings.Contains(string(body), settings.Secret) {
			t.Fatal("secret in response")
		}
	}
	check("GET", "/version", "", "", 401)
	check("GET", "/version", "wrong", "", 401)
	for _, path := range []string{"/version", "/proxies", "/connections", "/configs"} {
		check("GET", path, settings.Secret, "", 200)
	}
	check("OPTIONS", "/proxies", "", "https://panel.example", -1)
	check("OPTIONS", "/proxies", "", "https://untrusted.example", -1)
	old := settings.Secret
	settings.Secret = strings.Repeat("y", 32)
	if err := engine.StartWithController(raw, settings); err != nil {
		t.Fatal(err)
	}
	check("GET", "/version", old, "", 401)
	check("GET", "/version", settings.Secret, "", 200)
	if err := engine.Start(raw); err != nil {
		t.Fatal(err)
	}
	check("GET", "/version", settings.Secret, "", 0)
}

// Use local dashboard files so the test never downloads anything.
func TestIndependentControllers(t *testing.T) {
	dir := t.TempDir()
	dashDir := filepath.Join(dir, controller.DashboardPath)
	if err := os.MkdirAll(dashDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dashDir, "index.html"), []byte("test dashboard"), 0600); err != nil {
		t.Fatal(err)
	}
	engine := New(dir, t.TempDir())
	defer engine.Stop()
	const raw = `{"log":{"level":"info"},"outbounds":[{"type":"direct","tag":"direct"}]}`
	settings := controller.Defaults()
	settings.Enabled, settings.Native.Enabled = true, true
	settings.Secret, settings.Native.Secret = strings.Repeat("a", 32), strings.Repeat("b", 32)
	var ports []net.Listener
	for _, port := range []*int{&settings.Port, &settings.Native.Port} {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		*port = l.Addr().(*net.TCPAddr).Port
		ports = append(ports, l)
	}
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 3 * time.Second}
	check := func(address, path, key, want string) {
		t.Helper()
		method, body := http.MethodGet, ""
		if path == "/daemon.StartedService/GetVersion" {
			method, body = http.MethodPost, "\x00\x00\x00\x00\x00"
		}
		req, err := http.NewRequest(method, "http://"+address+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/grpc-web+proto")
			req.Header.Set("X-Grpc-Web", "1")
		}
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		// gRPC-Web puts status in headers on trailers-only error responses.
		if status := res.Header.Get("Grpc-Status"); status != "" {
			data = append(data, "grpc-status: "+status...)
		}
		if err != nil || res.StatusCode != http.StatusOK || !strings.Contains(strings.ToLower(string(data)), want) {
			t.Fatalf("%s: %s %q (%v)", path, res.Status, data, err)
		}
	}
	for _, l := range ports {
		l.Close()
	}
	start := func() {
		t.Helper()
		if err := engine.StartWithController(raw, settings); err != nil {
			t.Fatal(err)
		}
	}
	start()
	const version = "/daemon.StartedService/GetVersion"
	check(settings.Address(), "/version", settings.Secret, "version")
	check(settings.Native.Address(), "/dashboard/", "", "test dashboard")
	check(settings.Native.Address(), version, "", "grpc-status: 16")
	check(settings.Native.Address(), version, settings.Secret, "grpc-status: 16")
	check(settings.Native.Address(), version, settings.Native.Secret, "grpc-status: 0")
	settings.Enabled = false
	start()
	check(settings.Native.Address(), version, settings.Native.Secret, "grpc-status: 0")
	settings.Native.Enabled = false
	start()
	for _, address := range []string{settings.Address(), settings.Native.Address()} {
		l, err := net.Listen("tcp4", address)
		if err != nil {
			t.Fatal(err)
		}
		l.Close()
	}
}

func TestEnsureBundledDashboardReplacesEtag(t *testing.T) {
	bundled := filepath.Join(t.TempDir(), controller.DashboardPath)
	if err := os.MkdirAll(filepath.Join(bundled, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundled, "index.html"), []byte("<html>bundled</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundled, "assets", "app.js"), []byte("console.log(1)"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundled, ".nojekyll"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	work := t.TempDir()
	existing := filepath.Join(work, controller.DashboardPath)
	if err := os.MkdirAll(existing, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(existing, ".etag"), []byte("old-etag"), 0o644); err != nil {
		t.Fatal(err)
	}

	if !EnsureBundledDashboard(work, bundled) {
		t.Fatal("expected bundled dashboard unpack to succeed")
	}
	if _, err := os.Stat(filepath.Join(existing, ".etag")); !os.IsNotExist(err) {
		t.Fatal("bundled dashboard must not retain .etag")
	}
	if _, err := os.Stat(filepath.Join(existing, ".nojekyll")); !os.IsNotExist(err) {
		t.Fatal("dotfiles must not be copied into runtime dashboard dir")
	}
	raw, err := os.ReadFile(filepath.Join(existing, "index.html"))
	if err != nil || string(raw) != "<html>bundled</html>" {
		t.Fatalf("unexpected index.html: %q (%v)", raw, err)
	}
}

func TestEnsureBundledDashboardRepairsMissingAsset(t *testing.T) {
	bundled := filepath.Join(t.TempDir(), controller.DashboardPath)
	if err := os.MkdirAll(filepath.Join(bundled, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	const html = `<!doctype html><html><head><script type="module" src="./assets/index-abc.js"></script></head><body><div id="root"></div></body></html>`
	if err := os.WriteFile(filepath.Join(bundled, "index.html"), []byte(html), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundled, "assets", "index-abc.js"), []byte("console.log('ok')"), 0o644); err != nil {
		t.Fatal(err)
	}

	work := t.TempDir()
	if !EnsureBundledDashboard(work, bundled) {
		t.Fatal("initial unpack should succeed")
	}
	if !VerifyInstalledDashboardDir(work) {
		t.Fatal("installed dir should verify cleanly")
	}

	// Simulate an interrupted/corrupted runtime install missing its primary JS bundle.
	installedAsset := filepath.Join(work, controller.DashboardPath, "assets", "index-abc.js")
	if err := os.Remove(installedAsset); err != nil {
		t.Fatal(err)
	}
	if VerifyInstalledDashboardDir(work) {
		t.Fatal("VerifyInstalledDashboardDir must reject missing JS bundle")
	}
	if !EnsureBundledDashboard(work, bundled) {
		t.Fatal("EnsureBundledDashboard should detect missing JS bundle and repair it")
	}
	if _, err := os.Stat(installedAsset); err != nil {
		t.Fatalf("missing JS bundle was not restored: %v", err)
	}

	// Verify same-size corruption (all-zero payload of identical byte length) is detected
	// and repaired automatically via SHA-256 manifest verification.
	originalJS := []byte("console.log('ok')")
	if err := os.WriteFile(installedAsset, make([]byte, len(originalJS)), 0o644); err != nil {
		t.Fatal(err)
	}
	if VerifyInstalledDashboardDir(work) {
		t.Fatal("VerifyInstalledDashboardDir must reject same-size corrupted JS asset")
	}
	if !EnsureBundledDashboard(work, bundled) {
		t.Fatal("EnsureBundledDashboard should detect same-size corruption and repair it")
	}
	repaired, err := os.ReadFile(installedAsset)
	if err != nil || string(repaired) != string(originalJS) {
		t.Fatalf("same-size corrupted JS asset was not restored: %q (%v)", repaired, err)
	}

	// Deleting the manifest without a bundled source must never bypass verification.
	if err := os.Remove(filepath.Join(work, controller.DashboardPath+".manifest")); err != nil {
		t.Fatal(err)
	}
	if VerifyInstalledDashboardDir(work) {
		t.Fatal("VerifyInstalledDashboardDir must fail when manifest is missing")
	}

	// A broken bundled source missing a referenced asset must never report ready.
	brokenSrc := filepath.Join(t.TempDir(), controller.DashboardPath)
	if err := os.MkdirAll(brokenSrc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(brokenSrc, "index.html"), []byte(html), 0o644); err != nil {
		t.Fatal(err)
	}
	if EnsureBundledDashboard(t.TempDir(), brokenSrc) {
		t.Fatal("EnsureBundledDashboard must fail when bundled source is missing referenced ./assets/* script")
	}
}

func TestMappedIPv6BrowserOriginCORS(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	settings := controller.Settings{
		Enabled:  true,
		Port:     port,
		Secret:   strings.Repeat("v", 32),
		PanelURL: "https://[::ffff:192.0.2.1]:8443/a",
	}
	eng := New(t.TempDir(), t.TempDir())
	defer eng.Stop()
	const raw = `{"log":{"level":"info"},"outbounds":[{"type":"direct","tag":"direct"}]}`
	if err := eng.StartWithController(raw, settings); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodOptions, "http://"+settings.Address()+"/proxies", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "https://[::ffff:c000:201]:8443")
	req.Header.Set("Access-Control-Request-Method", "GET")
	req.Header.Set("Access-Control-Request-Headers", "authorization")
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 2 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if got := res.Header.Get("Access-Control-Allow-Origin"); got != "https://[::ffff:c000:201]:8443" {
		t.Fatalf("mapped IPv6 Origin preflight failed: got %q, want %q", got, "https://[::ffff:c000:201]:8443")
	}
}

func TestUDPInboundAllowsNativeTCPAPIOnSamePort(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	raw := `{"inbounds":[{"type":"direct","tag":"udp-in","network":"udp","listen":"127.0.0.1","listen_port":` +
		strconv.Itoa(port) + `,"override_address":"127.0.0.1","override_port":10053}],"outbounds":[{"type":"direct","tag":"direct"}]}`
	settings := controller.Defaults()
	settings.Native = controller.NativeSettings{
		Enabled:   true,
		Port:      port,
		Secret:    strings.Repeat("u", 16),
		Dashboard: false,
	}
	if controller.ConfigHasPortConflict(raw, port, true) {
		t.Fatal("structural check rejected valid UDP inbound + TCP native API pair")
	}
	if err := controller.CheckEffectiveConflicts(raw, settings); err != nil {
		t.Fatalf("effective check rejected valid UDP inbound + TCP native API pair: %v", err)
	}
	eng := New(t.TempDir(), t.TempDir())
	defer eng.Stop()
	if err := eng.CheckConfigWithController(raw, settings); err != nil {
		t.Fatalf("CheckConfigWithController rejected valid UDP/TCP pair: %v", err)
	}
	if err := eng.StartWithController(raw, settings); err != nil {
		t.Fatalf("StartWithController failed for valid UDP/TCP pair: %v", err)
	}
}

func TestCanonicalIPv6BrowserOriginCORS(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	settings := controller.Settings{
		Enabled:  true,
		Port:     port,
		Secret:   strings.Repeat("v", 32),
		PanelURL: "https://[2001:0db8::1]:8443/a",
	}
	eng := New(t.TempDir(), t.TempDir())
	defer eng.Stop()
	const raw = `{"log":{"level":"info"},"outbounds":[{"type":"direct","tag":"direct"}]}`
	if err := eng.StartWithController(raw, settings); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodOptions, "http://"+settings.Address()+"/proxies", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", "https://[2001:db8::1]:8443")
	req.Header.Set("Access-Control-Request-Method", "GET")
	req.Header.Set("Access-Control-Request-Headers", "authorization")
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 2 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if got := res.Header.Get("Access-Control-Allow-Origin"); got != "https://[2001:db8::1]:8443" {
		t.Fatalf("canonical IPv6 Origin preflight failed: got %q, want %q", got, "https://[2001:db8::1]:8443")
	}
}
