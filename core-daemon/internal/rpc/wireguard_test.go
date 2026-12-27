package rpc

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// Go's race detector cannot diagnose a stack that was constructed but never
// registered for teardown. Count only netstack's TCP workers, not all goroutines.
func netstackWorkers(t *testing.T) int {
	t.Helper()
	for size := 64 << 10; size <= 8<<20; size *= 2 {
		buf := make([]byte, size)
		if n := runtime.Stack(buf, true); n < len(buf) {
			return bytes.Count(buf[:n], []byte("/gvisor/pkg/tcpip/transport/tcp.(*processor).start("))
		}
	}
	t.Fatal("incomplete goroutine sample")
	return -1
}

func TestWireGuardPeerBackupAndRefresh(t *testing.T) {
	const raw = `{"endpoints":[{"type":"wireguard","tag":"office","address":["10.0.0.2/32"],"private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","peers":[
		{"address":"192.0.2.1","port":51820,"public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","allowed_ips":["10.10.0.0/16"],"reserved":[1,2,3]},
		{"address":"192.0.2.2","port":51821,"public_key":"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=","allowed_ips":["10.20.0.0/16"],"reserved":[4,5,6],"persistent_keepalive_interval":23}
	]}]}`
	for _, mode := range []string{"FULL_CONFIG", "NODES_ONLY"} {
		t.Run(mode, func(t *testing.T) {
			s := newIsolatedRPCServer(t)
			s.dataDir = t.TempDir()
			s.rules = engine.NewRuleSetManager(s.dataDir, "")
			params, err := json.Marshal(map[string]string{"name": "WG", "content": raw, "importMode": mode})
			if err != nil {
				t.Fatal(err)
			}
			result, err := s.dispatch("subscription/importRaw", params)
			if err != nil {
				t.Fatal(err)
			}
			grp := result.(map[string]any)["group"].(model.ProxyGroup)
			stored := s.groupProfiles(grp.ID)
			if len(stored) != 1 || len(stored[0].Config.WgAdditionalPeers) != 1 {
				t.Fatal("missing stored peers")
			}
			cfg := stored[0].Config
			probe, err := config.BuildUrlTestConfig(cfg, model.AppSettings{})
			if err != nil {
				t.Fatal(err)
			}
			workers := netstackWorkers(t)
			if err := s.engine.CheckConfig(probe); err != nil {
				t.Fatalf("sing-box rejected compiled WireGuard peers: %v", err)
			}
			if after := netstackWorkers(t); after > workers {
				t.Fatalf("validation kept %d TCP workers", after-workers)
			}
			var invalid map[string]any
			if json.Unmarshal([]byte(probe), &invalid) != nil {
				t.Fatal("invalid test fixture")
			}
			endpoints := invalid["endpoints"].([]any)
			invalid["endpoints"] = append(endpoints, endpoints[0]) // fail after creating the first endpoint
			broken, _ := json.Marshal(invalid)
			if s.engine.CheckConfig(string(broken)) == nil {
				t.Fatal("accepted duplicate endpoint")
			}
			if after := netstackWorkers(t); after > workers {
				t.Fatalf("failed construction kept %d TCP workers", after-workers)
			}
			snapshot := s.groupProfiles(grp.ID)[0].Config
			snapshot.WgAllowedIPs[0] = "0.0.0.0/0"
			snapshot.WgAdditionalPeers[0].AllowedIPs[0] = "::/0"
			snapshot.WgAdditionalPeers[0].Reserved[0] = 99
			snapshot.WgAdditionalPeers[0].Port = 111
			backup, err := s.store.ExportBackupJSON()
			if err != nil {
				t.Fatal(err)
			}
			restored := newIsolatedRPCServer(t)
			if err := restored.store.ImportBackupJSON(backup); err != nil {
				t.Fatal(err)
			}
			got := restored.groupProfiles(grp.ID)
			if len(got) != 1 || !reflect.DeepEqual(cfg, got[0].Config) ||
				got[0].Config.WgAllowedIPs[0] != "10.10.0.0/16" ||
				got[0].Config.WgAdditionalPeers[0].AllowedIPs[0] != "10.20.0.0/16" ||
				got[0].Config.WgAdditionalPeers[0].Reserved[0] != 4 ||
				got[0].Config.WgAdditionalPeers[0].Port != 51821 {
				t.Fatal("snapshot or backup lost peer data")
			}
			// The editor updates the primary peer without re-entering secondary peers.
			edit := got[0]
			edit.Config.Server = "192.0.2.11"
			params, err = json.Marshal(edit)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = restored.dispatch("profile/save", params); err != nil {
				t.Fatalf("profile save failed: %v", err)
			}
			saved := restored.groupProfiles(grp.ID)[0].Config
			if saved.Server != edit.Config.Server || !reflect.DeepEqual(saved.WgAdditionalPeers, cfg.WgAdditionalPeers) {
				t.Fatal("primary peer edit lost secondary peer data")
			}
			edit.Config.WgAmnezia = map[string]string{"jc": "4"}
			params, err = json.Marshal(edit)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = restored.dispatch("profile/save", params); err == nil {
				t.Fatal("multi-peer profile accepted incompatible AmneziaWG options")
			}
			if !reflect.DeepEqual(saved, restored.groupProfiles(grp.ID)[0].Config) {
				t.Fatal("rejected edit changed stored peers")
			}
			bad := strings.Replace(raw, `[4,5,6]`, `[4,5,256]`, 1)
			if _, _, _, _, _, err := s.applyFullSubscriptionBody(context.Background(), grp, bad, 0, true, nil); err == nil || !strings.Contains(err.Error(), "peer 2") {
				t.Fatalf("unsafe refresh was not blocked: %v", err)
			}
			if !reflect.DeepEqual(stored, s.groupProfiles(grp.ID)) {
				t.Fatal("failed refresh modified existing WireGuard profiles")
			}
			updated := strings.Replace(raw, "10.20.0.0/16", "10.20.0.0/24", 1)
			if _, _, _, _, _, err := s.applyFullSubscriptionBody(context.Background(), grp, updated, 0, true, nil); err != nil {
				t.Fatalf("valid peer-only refresh failed: %v", err)
			}
			if got := s.groupProfiles(grp.ID)[0].Config.WgAdditionalPeers[0].AllowedIPs[0]; got != "10.20.0.0/24" {
				t.Fatalf("peer-only change skipped: %s", got)
			}
		})
	}
}
