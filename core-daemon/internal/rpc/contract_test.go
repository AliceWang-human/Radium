package rpc

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestReviewErrorContract(t *testing.T) {
	raw, err := os.ReadFile("testdata/public_errors.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Legacy string
		Data   publicIssue
	}
	if err = json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		d := tc.Data
		cause := errors.New("https://private.invalid/credentials?token=never")
		var err error = errors.New(d.Code)
		if d.Controller != "" || d.Port != 0 {
			err = portProblem(d.Code, d.Controller, d.Port, cause)
		}
		if d.Code == "operation_failed" {
			err = cause
		}
		failure := rpcFailure(err)
		encoded, _ := json.Marshal(failure)
		if failure.Message != tc.Legacy || *failure.Data != d || strings.Contains(string(encoded), "private") {
			t.Fatal(tc.Legacy, string(encoded))
		}
	}
	for _, d := range []publicIssue{
		newIssue("controller_host_unavailable", "private", 0),
		newIssue("controller_port_busy", "native", 65536),
		newIssue("local_port_busy", "", 0),
		newIssue("sync_password_not_public", "", 0),
	} {
		if d.Code != "operation_failed" || d.Retryable || d.Certainty != "unknown" {
			t.Fatal(d)
		}
	}
}

func TestReviewImportDiagnosticsPreserveData(t *testing.T) {
	s := newIsolatedRPCServer(t)
	version := s.store.ConfigRevision()
	for _, tc := range []struct{ input, code string }{
		{"  ", "import_empty"},
		{"{\"private\":", "import_json_invalid"},
		{"[Interface]\nPrivateKey=private\n[Peer]\n", "import_wireguard_incomplete"},
		{"private unsupported", "subscription_empty"},
	} {
		params, _ := json.Marshal(map[string]any{"text": tc.input})
		if _, err := s.dispatch("import/text", params); err == nil || rpcFailure(err).Message != tc.code {
			t.Fatalf("expected %s, received %v", tc.code, err)
		}
		if s.store.ConfigRevision() != version {
			t.Fatal("failure wrote data")
		}
	}
	params, _ := json.Marshal(map[string]any{"text": "trojan://preview@127.0.0.1:443#Example\nnot a link"})
	reply, err := s.dispatch("import/text", params)
	if err != nil {
		t.Fatal(err)
	}
	if reply.(map[string]any)["count"] != 1 || len(s.store.Profiles()) != 1 {
		t.Fatal("node import changed semantics")
	}
}

func TestReviewSettingsPlanIsolatedViewPreference(t *testing.T) {
	s := newIsolatedRPCServer(t)
	old := s.store.Settings()
	version := s.store.ConfigRevision()
	fields := []string{"proxyViewMode", "proxyViewModeChosen"}
	candidate := model.AppSettings{ProxyViewMode: "NODES", ProxyViewModeChosen: true}
	p := settingsUpdate{Fields: fields, Settings: candidate}
	raw, _ := json.Marshal(p)
	plan, err := p.plan(old, raw)
	if err != nil || plan == nil || !plan.candidate.ProxyViewModeChosen || plan.runtimeChanged || plan.reload ||
		plan.candidate.MixedPort != old.MixedPort || s.store.ConfigRevision() != version {
		t.Fatal("view preference is not isolated", err)
	}
	if _, err := s.dispatch("settings/update", raw); err != nil {
		t.Fatal(err)
	}
	if !s.store.Settings().ProxyViewModeChosen {
		t.Fatal("explicit choice lost")
	}
	p.Settings.ProxyViewMode = "invalid"
	raw, _ = json.Marshal(p)
	if _, err := s.dispatch("settings/update", raw); err == nil || s.store.Settings().ProxyViewMode != "NODES" {
		t.Fatal("invalid preference replaced choice")
	}
}
