//go:build mac_release

package config_test

import (
	"encoding/json"
	"regexp"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/controller"
)

func TestMacApplicationBundleBoundary(t *testing.T) {
	const app = "/Applications/Team.apps/Editor.app"
	const exec = app + "/Contents/Frameworks/Helper.app/Contents/MacOS/Helper"
	for _, pattern := range []string{app, exec} {
		rx, _ := config.CompilePerAppEntryRegex(model.PerAppEntry{MatchMode: model.MatchModeBundlePrefix, Pattern: pattern})
		match := regexp.MustCompile(rx)
		if !match.MatchString(exec) || !match.MatchString(app) ||
			match.MatchString("/Applications/Team.app/Contents/MacOS/Other") ||
			match.MatchString(app+".backup/Contents/MacOS/Editor") {
			t.Fatalf("wrong bundle match for %q: %s", pattern, rx)
		}
	}
}

// Only construct and close the sing-box instance. Do not start a device,
// contact the privileged service or depend on a real application install.
func TestMacApplicationRouteConfig(t *testing.T) {
	app := "/Applications/Example Editor.app"
	st := model.DefaultAppSettings()
	st.TunEnabled, st.PerAppEnabled, st.OutboundMode = true, true, "GLOBAL"
	st.PerAppEntries = []model.PerAppEntry{
		{MatchMode: model.MatchModeBundlePrefix, Pattern: app, Enabled: true},
		{MatchMode: model.MatchModeProcessName, Pattern: "example-cli", Enabled: true},
		{MatchMode: model.MatchModeProcessName, Pattern: "inactive-cli", Enabled: false},
	}
	cfg := model.DefaultProxyConfig()
	cfg.Protocol, cfg.Server, cfg.ServerPort = model.ProtocolSOCKS5, "192.0.2.1", 1080
	eng := engine.New(t.TempDir(), t.TempDir())
	type rule struct {
		Inbound  []string
		Rules    []rule
		Invert   bool
		Outbound string
		Regex    []string `json:"process_path_regex"`
		Names    []string `json:"process_name"`
	}
	for _, bypass := range []bool{true, false} {
		st.PerAppBypassMode = bypass
		raw, err := buildSingleNodeRuntimeConfig(cfg, st, nil, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		if err = eng.CheckConfigWithNetworkMode(raw, controller.Settings{}, true); err != nil {
			t.Fatal(err)
		}
		var document struct{ Route struct{ Rules []rule } }
		if err = json.Unmarshal([]byte(raw), &document); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, r := range document.Route.Rules {
			if len(r.Rules) != 2 || len(r.Rules[1].Rules) != 2 {
				continue
			}
			gate, list := r.Rules[0], r.Rules[1]
			if len(gate.Inbound) != 1 || gate.Inbound[0] != "tun-in" || list.Invert == bypass || r.Outbound != "direct" {
				t.Fatal("wrong scope or direction")
			}
			paths, names := list.Rules[0].Regex, list.Rules[1].Names
			if len(paths) != 1 || len(names) != 1 || names[0] != "example-cli" {
				t.Fatal("missing or inactive entry")
			}
			rx := regexp.MustCompile(paths[0])
			if !rx.MatchString(app+"/Contents/MacOS/Editor") || !rx.MatchString(app+"/Contents/Frameworks/Helper.app/Contents/MacOS/Helper") || rx.MatchString(app+".backup/Contents/MacOS/Editor") {
				t.Fatal("bundle boundary mismatch")
			}
			found = true
		}
		if !found || eng.IsRunning() {
			t.Fatal("missing app route or unexpected start")
		}
	}
}
