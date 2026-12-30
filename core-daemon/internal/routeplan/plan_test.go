package routeplan

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func prediction(t *testing.T, rules string, q Input) (Result, error) {
	t.Helper()
	return Explain(t.Context(), q, Snapshot{Config: `{"outbounds":[{"tag":"a","type":"selector","outbounds":["b","direct"]},{"tag":"b","type":"urltest","outbounds":["leaf"]},{"tag":"leaf","type":"socks"},{"tag":"direct","type":"direct"}],"route":{"final":"a","rules":[` + rules + `]}}`, Selected: map[string]string{"b": "leaf"}, Names: map[string]string{"leaf": "Example"}})
}
func TestRoutePlan(t *testing.T) {
	q := Input{Host: "BASE.invalid.", Port: 1005, Network: "tcp"}
	rule := `{"domain":["base.invalid"],"port_range":["1000:1030"],"network":"tcp","action":"route","outbound":"direct"}`
	for _, port := range []uint16{999, 1000, 1030, 1031} {
		q.Port = port
		got, err := prediction(t, rule, q)
		if err != nil {
			t.Fatal(err)
		}
		if port < 1000 || port > 1030 {
			if got.Rule != 0 || got.Node != "Example" || !slices.Equal(got.Path, []string{"a", "b", "leaf"}) || got.Earlier != 0 {
				t.Fatalf("default %d %+v", port, got)
			}
		} else if got.Rule != 1 || got.Path[0] != "direct" || got.Earlier != 0 {
			t.Fatalf("range %d %+v", port, got)
		}
	}
	q.Port = 1000
	q.Host = "else.invalid"
	got, err := prediction(t, rule, q)
	if err != nil || got.Rule != 0 || got.Earlier != 0 {
		t.Fatal(got, err)
	}
}
func TestRouteUncertainty(t *testing.T) {
	for _, tc := range []struct {
		rules, host, process, action, reason string
		rule                                 int
	}{
		{`{"type":"logical","mode":"and","invert":true,"rules":[{"domain_suffix":"invalid"},{"network":"tcp"}],"action":"reject"}`, "a.org", "", "reject", "", 1},
		{`{"process_path_regex":"^/App/","invert":true,"action":"reject"}`, "test.org", "", "route", "process", 0},
		{`{"process_path_regex":"^/App/","action":"reject"}`, "test.org", "/App/f", "reject", "", 1},
		{`{"domain_regex":"^test[.]org$","action":"reject"}`, "test.org", "", "reject", "", 1},
		{`{"rule_set":"absent","action":"reject"}`, "a.org", "", "route", "ruleset", 0},
		{`{"action":"resolve"},{"ip_cidr":"10.0.0.0/8","action":"reject"}`, "a.org", "", "route", "dns", 0},
		{`{"ip_is_private":true,"action":"reject"}`, "192.168.1.2", "", "reject", "", 1},
		{`{"ip_cidr":"2001:db8::/32","action":"reject"}`, "2001:db8::1", "", "reject", "", 1},
		{`{"process_name":"Example","port":81,"action":"reject"}`, "a.org", "", "route", "", 0},
	} {
		got, err := prediction(t, tc.rules, Input{Host: tc.host, Port: 443, Network: "tcp", Process: tc.process})
		if err != nil || got.Rule != tc.rule || got.Action != tc.action || tc.reason != "" && !slices.Contains(got.Limitations, tc.reason) || tc.reason == "" && len(got.Limitations) != 0 {
			t.Errorf("%s -> %+v %v", tc.rules, got, err)
		}
	}
}
func TestRouteLocalSet(t *testing.T) {
	q := Input{Host: "a.example.org", Port: 80, Network: "tcp"}
	s := Snapshot{Config: `{"route":{"rule_set":[{"tag":"office","type":"local","format":"source"}],"rules":[{"rule_set":["office"],"action":"reject"}]}}`,
		Read: func(_ context.Context, tag, path, format string) ([]option.HeadlessRule, error) {
			var rows []option.HeadlessRule
			err := json.Unmarshal([]byte(`[{"domain_suffix":"example.org"}]`), &rows)
			return rows, err
		}}
	result, err := Explain(t.Context(), q, s)
	if err != nil || result.Action != "reject" {
		t.Fatal(result, err)
	}
}
func TestRoutePlanAddressAlternatives(t *testing.T) {
	q := Input{Host: "test.invalid", Port: 1000, Network: "tcp"}
	rules := `{"action":"resolve"},{"domain":"test.invalid","ip_cidr":"192.0.2.0/24","port_range":"1000:1030","action":"reject"}`
	for _, c := range []struct {
		host          string
		port          uint16
		ip            string
		rule, earlier int
	}{
		{"test.invalid", 1000, "", 2, 0},
		{"other.invalid", 1001, "", 0, 2},
		{"other.invalid", 80, "", 0, 0},
		{"other.invalid", 1030, "192.0.2.5", 2, 0},
		{"other.invalid", 1030, "198.51.100.5", 0, 0},
	} {
		q.Host, q.Port, q.ResolvedIP = c.host, c.port, c.ip
		got, err := prediction(t, rules, q)
		if err != nil || got.Rule != c.rule || got.Earlier != c.earlier {
			t.Fatal(c, got, err)
		}
	}
}

func TestRouteDeferredSets(t *testing.T) {
	q := Input{Host: "a.example", Port: 443, Network: "tcp", Inbound: "tun-in"}
	got, err := prediction(t, `{"ip_cidr":"10.0.0.0/8","action":"reject"}`, q)
	if err != nil || got.Earlier != 1 || !slices.Contains(got.Limitations, "dns") {
		t.Fatal(got, err)
	}
	got, err = prediction(t, `{"port":80,"rule_set":"not-present","action":"reject"},{"preferred_by":"ts","outbound":"ts"}`, q)
	if err != nil || got.Earlier != 2 || !slices.Equal(got.Limitations, []string{"preference"}) {
		t.Fatal(got, err)
	}
	for _, rows := range []string{`[{"ip_cidr":"10.0.0.0/8"},{"domain":"a.example"}]`, `[{"ip_cidr":"10.0.0.0/8","domain":"a.example"}]`} {
		for _, tc := range []struct {
			host, ip      string
			rule, earlier int
		}{
			{"a.example", "", 1, 0}, {"other.example", "", 0, 3}, {"other.example", "10.0.1.2", 1, 0}, {"other.example", "192.0.2.6", 0, 0},
		} {
			calls := 0
			q.Host, q.ResolvedIP, q.Inbound = tc.host, tc.ip, "mixed-in"
			cfg := Snapshot{Config: `{"route":{"rule_set":[{"tag":"office","type":"local","format":"source"}],"rules":[{"rule_set":"office","action":"reject"},{"action":"resolve"},{"rule_set":"office","action":"reject"}]}}`,
				Read: func(context.Context, string, string, string) ([]option.HeadlessRule, error) {
					calls++
					var v []option.HeadlessRule
					err := json.Unmarshal([]byte(rows), &v)
					return v, err
				}}
			result, err := Explain(t.Context(), q, cfg)
			if err != nil || result.Rule != tc.rule || result.Earlier != tc.earlier || calls != 1 {
				t.Fatal(rows, tc, result, err, calls)
			}
		}
	}
}
