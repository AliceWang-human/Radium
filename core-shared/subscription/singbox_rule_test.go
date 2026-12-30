package subscription

import (
	"fmt"
	"strings"
	"testing"
)

func TestSingBoxRouteRejectsLossyPolicyWithSourceIndex(t *testing.T) {
	const document = `{"outbounds":[{"type":"socks","server":"192.0.2.1","server_port":1080,"tag":"A"}],
		"route":{"rules":[{"action":"sniff"},{"domain":"first.example","outbound":"A"},%s]}}`
	for _, condition := range []string{
		`"source_port":443`, `"port":0`, `"port":65536`, `"port":[443,1.25]`, `"port":"443"`,
		`"invert":"false"`, `"process_path_regex":"["`, `"process_path":"/a,b"`,
		`"rule_set":"docs"`, `"network":"bogus"`, `"type":"logical","rules":[]`,
	} {
		t.Run(condition, func(t *testing.T) {
			raw := fmt.Sprintf(document, `{"domain":"guarded.example","outbound":"A",`+condition+`}`)
			if b, err := ParseFullConfig(raw); b != nil || err == nil || !strings.Contains(err.Error(), "rule #3") {
				t.Fatalf("lossy conversion should fail at source rule #3, got %+v %v", b, err)
			}
			b, err := ParseNodesConfig(raw)
			if err != nil || len(b.Proxies) != 1 || len(b.Rules) != 0 || len(b.Warnings) == 0 {
				t.Fatalf("explicit nodes-only import failed: %+v %v", b, err)
			}
		})
	}
}

func TestSingBoxRoutePreservesListableConditions(t *testing.T) {
	raw := `{"outbounds":[{"type":"socks","server":"192.0.2.1","server_port":1080,"tag":"A"}],
		"route":{"rules":[
			{"domain":["site.example"],"network":["tcp","udp"],"port":[443,8443],"invert":false,"outbound":"A"},
			{"process_path":["/bin/Editor 1","/bin/Editor 2"],"action":"reject","method":"drop"},
			{"process_path_regex":"^/bin/Reader$","action":"reject","no_drop":true,"invert":true}
		]}}`
	b, err := ParseFullConfig(raw)
	if err != nil || len(b.Rules) != 3 {
		t.Fatalf("parse result: %+v, %v", b, err)
	}
	a, d, r := b.Rules[0], b.Rules[1], b.Rules[2]
	if a.Invert || a.Domains != "site.example" || a.Network != "tcp,udp" || a.Ports != "443,8443" ||
		d.ProcessPaths != "/bin/Editor 1,/bin/Editor 2" || d.RejectMethod != "drop" || !d.Reject || !d.AllowDrop ||
		r.ProcessPathRegexes != "^/bin/Reader$" || !r.Invert || r.AllowDrop || !r.Reject {
		t.Fatalf("matcher or action changed: %+v", b.Rules)
	}
}

func TestLogicalRoutePreservesDisjunctionOrRejectsIt(t *testing.T) {
	const doc = `{"outbounds":[{"type":"socks","server":"192.0.2.20","server_port":1080,"tag":"A"}],"route":{"rules":[{"action":"sniff"},{"type":"logical","mode":"or","invert":true,"outbound":"A","rules":[{"domain":"a.example"},%s]}]}}`
	b, err := ParseFullConfig(fmt.Sprintf(doc, `{"domain":["b.example","c.example"]}`))
	if err != nil || len(b.Rules) != 1 || !b.Rules[0].Invert || b.Rules[0].Domains != "a.example,b.example,c.example" {
		t.Fatal("OR changed", err)
	}
	for _, last := range []string{`{"domain":[] }`, `{"network":"tcp"}`, `{"domain":"b","invert":true}`, `{"domain":"b","action":"reject"}`, `{"domain":[null]}`} {
		raw := fmt.Sprintf(doc, last)
		if _, err := ParseFullConfig(raw); err == nil || !strings.Contains(err.Error(), "rule #2") {
			t.Fatalf("lossy conversion accepted: %s", last)
		}
		nodes, err := ParseNodesConfig(raw)
		if err != nil || len(nodes.Proxies) != 1 || len(nodes.Rules) != 0 || !strings.Contains(strings.Join(nodes.Warnings, " "), "第 2 项") {
			t.Fatal("missing source index", err)
		}
	}
}
