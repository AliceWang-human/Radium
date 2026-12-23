//go:build with_clash_api && hacbox_clash_names

package engine

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-shared/controller"
	"github.com/sagernet/sing-box/adapter"
)

// Run through scripts/with_clash_names.go, which patches only the private build tree.
func startTestPanel(t *testing.T, config string, names map[string]string) (*Engine, func(string, string, string, int) []byte) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	settings := controller.Settings{Enabled: true, Port: ln.Addr().(*net.TCPAddr).Port, Secret: strings.Repeat("x", 32)}
	ln.Close()
	engine := New(t.TempDir(), t.TempDir())
	t.Cleanup(func() { engine.Stop() })
	if err := engine.StartWithProfiles(config, settings, controller.RuntimeProfiles{Names: names}); err != nil {
		t.Fatal(err)
	}
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 2 * time.Second}
	request := func(method, path, body string, status int) []byte {
		t.Helper()
		req, err := http.NewRequest(method, "http://"+settings.Address()+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+settings.Secret)
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != status {
			t.Fatalf("%s %s: status %d, err %v: %s", method, path, res.StatusCode, err, data)
		}
		return data
	}
	return engine, request
}

func TestPanelAndGroupProbeUseSameTarget(t *testing.T) {
	var wrongTarget atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead || r.URL.Path != "/generate_204" {
			wrongTarget.Store(true)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		time.Sleep(25 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	config := `{"outbounds":[
		{"type":"selector","tag":"Main","outbounds":["Auto"]},
		{"type":"urltest","tag":"Auto","outbounds":["node_4"],"url":"` + server.URL + `/generate_204"},
		{"type":"direct","tag":"node_4"}
	]}`
	engine, request := startTestPanel(t, config, map[string]string{"node_4": "Local"})
	// A startup check may still own the URLTest group. Busy groups return {}.
	var panel map[string]int
	for deadline := time.Now().Add(time.Second); len(panel) == 0 && time.Now().Before(deadline); {
		data := request("GET", "/group/Auto/delay?timeout=1500", "", 200)
		if err := json.Unmarshal(data, &panel); err != nil {
			t.Fatal(err)
		}
		if len(panel) == 0 {
			time.Sleep(10 * time.Millisecond)
		}
	}
	local, err := engine.TestOutboundGroup(context.Background(), "Main", server.URL+"/wrong", 1500)
	if err != nil || panel["Local"] <= 0 || local["node_4"] <= 0 || wrongTarget.Load() {
		t.Fatalf("unexpected probes: panel=%v, local=%v, err=%v", panel, local, err)
	}
	t.Logf("loopback HEAD: panel=%dms, group=%dms", panel["Local"], local["node_4"])
}

func TestClashNameRoundTrip(t *testing.T) {
	const config = `{"outbounds":[
		{"type":"selector","tag":"Main","outbounds":["node_1","node_2","node_3"]},
		{"type":"socks","tag":"node_1","server":"127.0.0.1","server_port":1081,"network":"tcp"},
		{"type":"socks","tag":"node_2","server":"127.0.0.1","server_port":1082},
		{"type":"socks","tag":"node_3","server":"127.0.0.1","server_port":1083}
	],"route":{"rules":[
		{"domain":["node_1.example"],"action":"route","outbound":"node_1"},
		{"domain":["group.example"],"action":"route","outbound":"Main"}
	]}}`
	names := map[string]string{"node_1": "东京 / 01", "node_2": "东京 / 01", "node_3": "Main"}
	engine, request := startTestPanel(t, config, names)
	var response struct {
		Proxies map[string]struct {
			Name string
			Now  string
			All  []string
			UDP  bool
		}
	}
	if err := json.Unmarshal(request("GET", "/proxies", "", 200), &response); err != nil {
		t.Fatal(err)
	}
	group := response.Proxies["Main"]
	if !slices.Equal(group.All, []string{"东京 / 01", "东京 / 01 (2)", "Main (2)"}) || group.Now != group.All[0] {
		t.Fatalf("unexpected group: %+v", group)
	}
	if response.Proxies[group.All[0]].UDP || !response.Proxies[group.All[1]].UDP || response.Proxies["GLOBAL"].UDP {
		t.Fatal("UDP must reflect the outbound network capabilities")
	}
	for _, name := range group.All {
		if response.Proxies[name].Name != name {
			t.Fatalf("missing alias %q", name)
		}
		request("GET", "/proxies/"+url.PathEscape(name), "", 200)
	}
	var rules struct {
		Rules []struct{ Proxy, Payload string }
	}
	if err := json.Unmarshal(request("GET", "/rules", "", 200), &rules); err != nil {
		t.Fatal(err)
	}
	if len(rules.Rules) != 2 || rules.Rules[0].Proxy != "route(东京 / 01)" ||
		!strings.Contains(rules.Rules[0].Payload, "node_1.example") || rules.Rules[1].Proxy != "route(Main)" {
		t.Fatalf("unexpected rule aliases: %+v", rules)
	}
	selector, ok := engine.box.Outbound().Outbound("Main")
	if !ok {
		t.Fatal("missing selector")
	}
	track := func() *trackedConnection {
		return engine.tracker.Load().buildEntry(
			adapter.InboundContext{Network: "tcp"}, nil, selector,
			&atomic.Int64{}, &atomic.Int64{}, nil,
		)
	}
	first := track()
	defer engine.tracker.Load().removeEntry(first)
	request("PUT", "/proxies/Main", `{"name":"东京 / 01 (2)"}`, 204)
	if groups := engine.OutboundGroups(); len(groups) != 1 || groups[0].Resolved != "node_2" {
		t.Fatalf("selection did not reach the original outbound: %+v", groups)
	}
	second := track()
	defer engine.tracker.Load().removeEntry(second)
	request("PUT", "/proxies/Main", `{"name":"node_1"}`, 204)

	// Two connections from one app keep their original exit after a switch.
	first.download.Add(100)
	second.download.Add(250)
	bytes := make(map[int64]int64)
	for _, delta := range engine.DrainAppTrafficDeltas() {
		bytes[delta.ProfileID] += delta.ProxyDown
	}
	if len(bytes) != 2 || bytes[1] != 100 || bytes[2] != 250 {
		t.Fatalf("unexpected per-node totals: %v", bytes)
	}
	if len(engine.DrainAppTrafficDeltas()) != 0 {
		t.Fatal("same bytes reported twice")
	}
}
