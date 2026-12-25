package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestReviewPartialRuleUpdate(t *testing.T) {
	old := BundledRuleSetTags
	BundledRuleSetTags = nil
	defer func() { BundledRuleSetTags = old }()
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ok.json" {
			w.WriteHeader(404)
			return
		}
		w.Write([]byte(`{"version":2,"rules":[{"domain_suffix":["example.test"]}]}`))
	}))
	defer fixture.Close()
	m := NewRuleSetManager(t.TempDir(), "")
	out, list, err := m.UpdateAll(context.Background(), "", 0,
		model.RuleSetEntry{Tag: "ok", Format: "source", URL: fixture.URL + "/ok.json"},
		model.RuleSetEntry{Tag: "bad", Format: "source", URL: fixture.URL + "/missing.json"})
	if err != nil || out.Updated != 1 || len(out.FailedTags) != 1 || out.FailedTags[0] != "bad" || len(list) != 2 || list[1].LastError != "update_failed" {
		t.Fatal(out, err)
	}
	good := list[0]
	good.URL = fixture.URL + "/missing.json"
	out, list, err = m.UpdateAll(context.Background(), "", 0, good)
	if err != nil || out.Updated != 0 || len(out.FailedTags) != 1 || len(out.RetainedTags) != 1 || out.RetainedTags[0] != "ok" {
		t.Fatal(out, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out, changes, err := m.UpdateAll(ctx, "", 0, list...)
	if err != nil || len(changes) != 0 || len(out.FailedTags) != 0 || len(out.SkippedTags) != 1 || len(out.RetainedTags) != 1 {
		t.Fatal(out, changes, err)
	}
}
