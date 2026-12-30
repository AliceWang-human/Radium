package config

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestDomainRegexInDNSResolveAndRoute(t *testing.T) {
	r := model.RoutingRule{Enabled: true, DomainRegexes: "^secure[0-9]{1,3}[.]example$", Outbound: "direct"}
	root := policyExample(t, "RULE", []model.RoutingRule{r}, "", nil)
	dns, _ := json.Marshal(root["dns"])
	route, _ := json.Marshal(root["route"])
	if !strings.Contains(string(dns), r.DomainRegexes) || strings.Count(string(route), r.DomainRegexes) != 2 {
		t.Fatal("lost regex condition")
	}
	r.Ports = "443,1000:1030"
	root = policyExample(t, "RULE", []model.RoutingRule{r}, "", nil)
	dns, _ = json.Marshal(root["dns"])
	if strings.Contains(string(dns), r.DomainRegexes) {
		t.Fatal("port-specific constraint leaked into DNS")
	}
	if rulesCanOverlap(r, model.RoutingRule{Ports: "450-999"}) || !rulesCanOverlap(r, model.RoutingRule{Ports: "1030-2030"}) {
		t.Fatal("overlap mismatch")
	}
}
func TestOverrideOnlySet(t *testing.T) {
	for _, mode := range []string{"RULE", "GLOBAL", "DIRECT"} {
		root := policyExample(t, mode, nil, `{"enabled":true,"prependRules":["RULE-SET,Local-News,DIRECT"]}`, map[string]string{"local-news": "/tmp/news.json"})
		route, _ := json.Marshal(root["route"])
		if want := mode == "RULE"; (strings.Count(string(route), "local-news") == 2) != want {
			t.Fatalf("%s lost or leaked override dependency", mode)
		}
	}
}
