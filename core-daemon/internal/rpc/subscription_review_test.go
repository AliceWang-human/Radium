package rpc

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/store"
)

const reviewNode = "proxies:\n  - {name: A, type: socks5, server: 192.0.2.1, port: 1080}\n"

const unsafeSubscription = reviewNode + `proxy-groups:
  - {name: PRIVATE_TAG, type: load-balance, strategy: round-robin, proxies: [A]}
rules:
  - DOMAIN,example.org,DIRECT
  - RULE-SET,PRIVATE_SOURCE,PRIVATE_TAG
  - MATCH,PRIVATE_TAG
`

const minorSubscription = `{"outbounds":[{"tag":"A","type":"socks","server":"192.0.2.2","server_port":1080}],"route":{"final":"A","rules":[{"action":"sniff"}]}}`

func callSubscription(t *testing.T, s *Server, method string, params map[string]any) map[string]any {
	t.Helper()
	payload, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	result, err := s.dispatch("subscription/"+method, payload)
	if err != nil {
		t.Fatal(err)
	}
	return result.(map[string]any)
}

func confirmSubscription(params, preview map[string]any) {
	params["confirmedWarnings"] = preview["warnings"]
	params["confirmedPreviewId"] = preview["previewId"]
}

func TestSubscriptionPreviewRaw(t *testing.T) {
	s := newTestRPCServer(t)
	before := s.store.Snapshot()
	params := map[string]any{"content": unsafeSubscription, "importMode": "FULL_CONFIG"}
	preview := callSubscription(t, s, "importRaw", params)
	warnings := preview["warnings"].([]string)
	if preview["blocked"] != true || preview["needsConfirmation"] != false || len(warnings) != 2 ||
		!strings.Contains(warnings[0], "proxy-groups 第 1 项") || !strings.Contains(warnings[0], "load-balance") ||
		!strings.Contains(warnings[1], "rules 第 2 项") || !strings.Contains(warnings[1], "RULE-SET") ||
		strings.Contains(fmt.Sprint(preview), "PRIVATE_") {
		t.Fatalf("missing or unsafe diagnostics: %v", preview)
	}
	params["confirmedWarnings"] = warnings
	if retry := callSubscription(t, s, "importRaw", params); retry["blocked"] != true || !reflect.DeepEqual(s.store.Snapshot(), before) {
		t.Fatal("acknowledgment bypassed a blocking conversion or modified storage")
	}
	params["importMode"] = "NODES_ONLY"
	result := callSubscription(t, s, "importRaw", params)
	group := result["group"].(model.ProxyGroup)
	if result["count"] != 1 || result["pgCount"] != 0 || result["ruleCount"] != 0 || s.hasSubscriptionPolicies(group) {
		t.Fatal("explicit nodes-only import retained discarded policies")
	}
}

func TestSubscriptionPreviewWarningConfirmation(t *testing.T) {
	s := newTestRPCServer(t)
	before := s.store.Snapshot()
	params := map[string]any{"content": minorSubscription, "importMode": "FULL_CONFIG"}
	preview := callSubscription(t, s, "importRaw", params)
	if preview["needsConfirmation"] != true || preview["blocked"] != false || !reflect.DeepEqual(s.store.Snapshot(), before) {
		t.Fatal("minor difference was committed before approval")
	}
	confirmSubscription(params, preview)
	params["content"] = strings.Replace(minorSubscription, "sniff", "resolve", 1)
	different := callSubscription(t, s, "importRaw", params)
	if different["needsConfirmation"] != true || !reflect.DeepEqual(s.store.Snapshot(), before) {
		t.Fatal("stale approval accepted a changed warning")
	}
	confirmSubscription(params, different)
	result := callSubscription(t, s, "importRaw", params)
	if result["count"] != 1 || result["state"] == nil || !s.hasSubscriptionPolicies(result["group"].(model.ProxyGroup)) {
		t.Fatal("acknowledged import failed")
	}
}

func TestSubscriptionPreviewURLAndRefresh(t *testing.T) {
	var body atomic.Value
	body.Store(unsafeSubscription)
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, body.Load().(string))
	}))
	defer feed.Close()
	s := newTestRPCServer(t)
	initial := s.store.Snapshot()
	params := map[string]any{"name": "source", "url": feed.URL + "/PRIVATE_TOKEN", "importMode": "FULL_CONFIG", "autoUpdate": true}
	preview := callSubscription(t, s, "add", params)
	if preview["blocked"] != true || strings.Contains(fmt.Sprint(preview), "PRIVATE_") || !reflect.DeepEqual(s.store.Snapshot(), initial) {
		t.Fatal("blocked add leaked data or modified storage")
	}
	body.Store(minorSubscription)
	confirmSubscription(params, callSubscription(t, s, "add", params))
	group := callSubscription(t, s, "add", params)["group"].(model.ProxyGroup)
	group.LastUpdatedMs = 0
	if _, err := s.store.UpdateGroup(group); err != nil {
		t.Fatal(err)
	}
	digest := s.store.AcceptedSubscription(group.ID)
	backup, err := s.store.ExportBackupJSON()
	if err != nil || digest == "" || strings.Contains(backup, digest) || strings.Contains(backup, "acceptedSubscriptions") {
		t.Fatalf("approval missing or copied to backup: %v", err)
	}
	reopened, err := store.Open(s.dataDir)
	if err != nil || reopened.AcceptedSubscription(group.ID) != digest {
		t.Fatalf("missing stored approval: %v", err)
	}
	s.store = reopened
	oldID := s.groupProfiles(group.ID)[0].ID
	if _, err := s.refreshSubscription(group, true); err != nil {
		t.Fatalf("unchanged auto refresh failed: %v", err)
	}
	group, _ = s.store.GetGroup(group.ID)
	if group.LastUpdatedMs <= 0 || s.groupProfiles(group.ID)[0].ID != oldID {
		t.Fatal("refresh did not update metadata or changed node ID")
	}
	group.LastUpdatedMs = 0
	if _, err := s.store.UpdateGroup(group); err != nil {
		t.Fatal(err)
	}
	before := s.store.Snapshot()
	params = map[string]any{"groupId": group.ID}
	for _, test := range []struct{ raw, flag, code string }{
		{unsafeSubscription, "blocked", "blocked"},
		{strings.Replace(minorSubscription, "sniff", "resolve", 1), "needsConfirmation", "confirmation"},
	} {
		body.Store(test.raw)
		if _, err := s.refreshSubscription(group, true); err == nil {
			t.Fatal("automatic refresh treated a preview as success")
		}
		review := callSubscription(t, s, "refresh", params)
		batch := callSubscription(t, s, "refreshAll", nil)
		items := batch["results"].([]refreshGroupResult)
		if review[test.flag] != true || len(items) != 1 || items[0].ReasonCode != test.code || len(items[0].Warnings) == 0 ||
			batch["updatedGroups"] != 0 || batch["totalNodes"] != 0 || !reflect.DeepEqual(s.store.Snapshot(), before) {
			t.Fatalf("review not propagated or old configuration overwritten: %v", items)
		}
		confirmSubscription(params, review)
	}
	if reply := callSubscription(t, s, "refresh", params); reply["count"] != 1 || reply["state"] == nil {
		t.Fatal("approved refresh failed")
	}
	if s.groupProfiles(group.ID)[0].ID != oldID || s.store.AcceptedSubscription(group.ID) == digest {
		t.Fatal("warning-only update changed node IDs or kept stale approval")
	}
	group.SubscriptionUrl += "/changed"
	if _, err := s.store.UpdateGroup(group); err != nil || s.store.AcceptedSubscription(group.ID) != "" {
		t.Fatal("edited source retained a previous approval")
	}
}

func TestSubscriptionRefreshAllOutcomesAndRetry(t *testing.T) {
	var requests atomic.Int32
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		fmt.Fprint(w, reviewNode)
	}))
	defer feed.Close()
	s := newTestRPCServer(t)
	add := func(url string) int64 {
		g, err := s.store.CreateGroup(model.ProxyGroup{Name: "test", Type: model.GroupSubscription, ImportMode: "NODES_ONLY", SubscriptionUrl: url})
		if err != nil {
			t.Fatal(err)
		}
		return g.ID
	}
	check := func(params map[string]any, successes int, codes ...string) {
		t.Helper()
		response := callSubscription(t, s, "refreshAll", params)
		items := response["results"].([]refreshGroupResult)
		if items == nil || len(items) != len(codes) || response["updatedGroups"] != successes || response["totalNodes"] != successes || response["state"] == nil {
			t.Fatalf("invalid refresh summary: %v", items)
		}
		for i, code := range codes {
			expectedStatus := "failed"
			switch code {
			case "":
				expectedStatus = "success"
			case "missingURL", "unavailable":
				expectedStatus = "skipped"
			}
			if items[i].Status != expectedStatus || items[i].ReasonCode != code || code != "" && items[i].Reason == "" || strings.Contains(fmt.Sprint(items[i]), "PRIVATE_") {
				t.Fatalf("invalid result %d: %v", i, items[i])
			}
		}
	}
	check(nil, 0)
	busy := add(feed.URL + "/busy")
	s.refreshingGroups[busy] = true
	check(nil, 0, "busy")
	add(feed.URL + "/fresh")
	add(" ")
	add("://PRIVATE_TOKEN")
	check(nil, 1, "busy", "", "missingURL", "failed")
	delete(s.refreshingGroups, busy)
	check(map[string]any{"groupIds": []int64{busy, busy}}, 1, "")
	check(map[string]any{"groupIds": []int64{}}, 0)
	check(map[string]any{"groupIds": []int64{99999}}, 0, "unavailable")
	if requests.Load() != 2 {
		t.Fatalf("retry included an unrelated or duplicate group, requests=%d", requests.Load())
	}
}

func TestSubscriptionPreviewChangedDownload(t *testing.T) {
	var body atomic.Value
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, body.Load().(string))
	}))
	defer feed.Close()
	for name, changed := range map[string]string{
		"same warning": strings.Replace(minorSubscription, "192.0.2.2", "192.0.2.3", 1),
		"no warnings":  reviewNode,
		"link list":    "ss://YWVzLTEyOC1nY206c2FtcGxl@192.0.2.8:12345/#Edge",
	} {
		t.Run(name, func(t *testing.T) {
			s := newTestRPCServer(t)
			before := s.store.Snapshot()
			body.Store(minorSubscription)
			params := map[string]any{"name": "source", "url": feed.URL, "importMode": "FULL_CONFIG"}
			preview := callSubscription(t, s, "add", params)
			confirmSubscription(params, preview)
			body.Store(changed)
			// A fresh fetch is required after the original preview expires.
			s.refreshMu.Lock()
			s.subscriptionPreview.expires = time.Time{}
			s.refreshMu.Unlock()
			review := callSubscription(t, s, "add", params)
			if review["needsConfirmation"] != true || review["previewId"] == preview["previewId"] || !reflect.DeepEqual(before, s.store.Snapshot()) {
				t.Fatal("changed response committed with stale confirmation")
			}
			confirmSubscription(params, review)
			if result := callSubscription(t, s, "add", params); result["count"] != 1 {
				t.Fatal("changed content could not be confirmed")
			}
		})
	}
}

func TestSubscriptionRefreshProviderRetry(t *testing.T) {
	var unavailable atomic.Bool
	child := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if unavailable.Load() {
			http.Error(w, "PRIVATE_SOURCE", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprint(w, reviewNode)
	}))
	defer child.Close()
	parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			child.Config.Handler.ServeHTTP(w, r)
			return
		}
		fmt.Fprintf(w, "proxy-providers:\n  PRIVATE_TAG: {type: http, url: %s/PRIVATE_TOKEN}\nproxy-groups:\n  - {name: group, type: select, use: [PRIVATE_TAG]}\n", "http://"+r.Host)
	}))
	defer parent.Close()
	s := newTestRPCServer(t)
	g := callSubscription(t, s, "add", map[string]any{"url": parent.URL, "importMode": "FULL_CONFIG"})["group"].(model.ProxyGroup)
	before := s.store.Snapshot()
	unavailable.Store(true)
	report := callSubscription(t, s, "refreshAll", nil)
	items := report["results"].([]refreshGroupResult)
	if len(items) != 1 || items[0].Status != "failed" || items[0].ReasonCode != "failed" || len(items[0].Warnings) == 0 || strings.Contains(fmt.Sprint(items), "PRIVATE_") || !reflect.DeepEqual(before, s.store.Snapshot()) {
		t.Fatal("provider failure lost data, leaked details, or cannot be retried")
	}
	unavailable.Store(false)
	retry := callSubscription(t, s, "refreshAll", map[string]any{"groupIds": []int64{g.ID}})
	if retry["updatedGroups"] != 1 || retry["totalNodes"] != 1 {
		t.Fatal("targeted retry did not recover")
	}
}

func TestSubscriptionPreviewUsesOneSnapshot(t *testing.T) {
	var hits atomic.Int32
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := hits.Add(1)
		fmt.Fprint(w, strings.Replace(minorSubscription, "192.0.2.2", fmt.Sprintf("192.0.2.%d", n), 1))
	}))
	defer feed.Close()
	s := newTestRPCServer(t)
	params := map[string]any{"url": feed.URL, "importMode": "FULL_CONFIG"}
	confirmSubscription(params, callSubscription(t, s, "add", params))
	group := callSubscription(t, s, "add", params)["group"].(model.ProxyGroup)
	if hits.Load() != 1 || s.groupProfiles(group.ID)[0].Config.Server != "192.0.2.1" {
		t.Fatal("approval refetched the document")
	}
	params = map[string]any{"groupId": group.ID}
	confirmSubscription(params, callSubscription(t, s, "refresh", params))
	if _, err := s.store.UpdateSettings(func(st *model.AppSettings) { st.AllowLan = !st.AllowLan }); err != nil {
		t.Fatal(err)
	}
	newer := callSubscription(t, s, "refresh", params)
	if newer["needsConfirmation"] != true || hits.Load() != 3 {
		t.Fatal("revision changed without new preview")
	}
	confirmSubscription(params, newer)
	callSubscription(t, s, "refresh", params)
	if hits.Load() != 3 || s.groupProfiles(group.ID)[0].Config.Server != "192.0.2.3" {
		t.Fatal("refresh did not commit the confirmed snapshot")
	}
	if reply := callSubscription(t, s, "refresh", params); reply["needsConfirmation"] != true || hits.Load() != 4 {
		t.Fatal("reused approval token")
	}
}
