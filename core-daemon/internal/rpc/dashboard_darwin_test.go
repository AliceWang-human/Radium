package rpc

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/controller"
)

func TestMacLocalDashboardLifecycle(t *testing.T) {
	if !model.IsMacRelease() {
		t.Skip("macOS release")
	}
	s, _ := continuityServer(t)
	if _, err := s.openDashboard(); err == nil {
		t.Fatal("opened without a controller")
	}
	continuitySubscription(t, s, "NODES_ONLY")
	resources := os.Getenv("RADIUM_TEST_RESOURCES")
	if resources == "" {
		resources = t.TempDir()
		dir := filepath.Join(resources, controller.DashboardPath)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for file, contents := range map[string]string{"index.html": `<script type="module" src="./radium.js"></script>`, "radium.js": "// sample"} {
			if err := os.WriteFile(filepath.Join(dir, file), []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	s.execPath = filepath.Join(resources, "bin", "boreal-core")
	port := freeControllerPort(t)
	if _, err := s.store.UpdateSettings(func(st *model.AppSettings) {
		st.ExternalController.Native = controller.NativeSettings{Enabled: true, Dashboard: true, Port: port, Secret: "sample-local-controller"}
	}); err != nil {
		t.Fatal(err)
	}
	runContinuity(t, s, "RULE")
	status := s.currentStatus()
	if !status.NativeDashboardReady || status.ActiveNativePort != port {
		t.Fatal("packaged panel not active", status.ActiveNativePort)
	}
	client := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	origin := "http://127.0.0.1:" + strconv.Itoa(port)
	resp, err := client.Get(origin + "/dashboard/")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(b), "./radium.js") || strings.Contains(string(b), "registerSW.js") {
		t.Fatal("wrong dashboard page", resp.StatusCode)
	}
	for i := 0; i < 2; i++ {
		ticket, err := s.openDashboard()
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			if _, err = s.openDashboard(); err != nil {
				t.Fatal(err)
			}
		} else if err := s.stopCore(); err != nil {
			t.Fatal(err)
		}
		req, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:"+strconv.Itoa(ticket.Handoff)+"/bootstrap", strings.NewReader(ticket.Nonce))
		req.Header.Set("Origin", origin)
		if res, err := client.Do(req); err == nil {
			res.Body.Close()
			if res.StatusCode == 200 {
				t.Fatal("retired dashboard grant served")
			}
		}
	}
	if _, err := s.openDashboard(); err == nil {
		t.Fatal("opened after stop")
	}
}
