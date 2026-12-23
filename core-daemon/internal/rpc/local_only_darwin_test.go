//go:build !mac_release

package rpc

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacLabLocalOnlyRPC(t *testing.T) {
	s := newIsolatedRPCServer(t)
	before := s.store.Settings()
	for _, tc := range []struct {
		method, body string
		want         error
	}{
		{"settings/update", `{"settings":{"systemProxyEnabled":true,"mixedPort":17891},"fields":["systemProxyEnabled","mixedPort"]}`, model.ErrLabSystemProxy},
		{"settings/update", `{"settings":{"tunEnabled":true,"winBridgeEnabled":true},"reloadIfRunning":true}`, model.ErrLabTUN},
		{"settings/update", `{"settings":{"allowLan":true},"fields":["allowLan"]}`, model.ErrLabLAN},
		{"settings/update", `{"settings":{"externalController":{"enabled":true,"host":"0.0.0.0","port":9090,"secret":"offline-local"}},"fields":["externalController"]}`, model.ErrLabLAN},
		{"privilege/install", `{}`, model.ErrLabTUN},
		{"privilege/uninstall", `{}`, model.ErrLabTUN},
		{"core/checkConfig", `{"configJson":"{\"inbounds\":[{\"type\":\"tun\"}]}"}`, model.ErrLabTUN},
		{"core/checkConfig", `{"configJson":"{\"inbounds\":[{\"type\":\"mixed\",\"listen\":\"::\"}]}"}`, model.ErrLabLAN},
	} {
		if _, err := s.dispatch(tc.method, json.RawMessage(tc.body)); !errors.Is(err, tc.want) {
			t.Fatalf("%s expected %v, got %v", tc.method, tc.want, err)
		}
		if !reflect.DeepEqual(before, s.store.Settings()) || s.activeSysProxy || s.tunActive {
			t.Fatalf("failed %s changed settings or runtime", tc.method)
		}
	}
	status, err := s.dispatch("privilege/status", nil)
	if err != nil || status.(model.PrivilegeStatus).TunReady {
		t.Fatalf("unexpected TUN readiness: %+v (%v)", status, err)
	}
}
