package config

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/routeplan"
)

func TestIntranetModeDNSAndRoute(t *testing.T) {
	for _, mode := range []string{"RULE", "GLOBAL", "DIRECT"} {
		settings := model.DefaultAppSettings()
		settings.SystemProxyEnabled = false
		settings.TunEnabled = true
		settings.OutboundMode = mode
		settings.BypassLan = false
		settings.BypassLanInCore = false
		settings.IntranetBypass = "office.example,172.19.64.0/18"
		settings.EnableFakeDns = true
		settings.PerAppEnabled = false
		p := model.ProxyProfile{ID: 1, GroupID: 1, Name: "Example", Protocol: model.ProtocolSOCKS5, Config: model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "192.0.2.9", ServerPort: 1080}}
		id := int64(1)
		if mode == "DIRECT" {
			id = -1
		}
		b, err := BuildRuntimeConfigWithScopedTopology(id, []model.ProxyProfile{p}, nil, nil, settings, nil, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			DNS struct {
				Rules []struct {
					Suffixes []string `json:"domain_suffix"`
					Server   string
				}
			}
			Inbounds []struct {
				Excludes []string `json:"route_exclude_address"`
			}
		}
		if err = json.Unmarshal([]byte(b.ConfigJSON), &doc); err != nil {
			t.Fatal(err)
		}
		if mode != "RULE" {
			if strings.Contains(b.ConfigJSON, "office.example") || strings.Contains(b.ConfigJSON, "172.19.64.0/18") {
				t.Fatal("intranet affected", mode)
			}
			continue
		}
		if !slices.Contains(doc.Inbounds[0].Excludes, "172.19.64.0/18") || !slices.Contains(doc.DNS.Rules[0].Suffixes, "office.example") || doc.DNS.Rules[0].Server != "dns-local" {
			t.Fatal("missing TUN bypass or local DNS")
		}
		for _, host := range []string{"office.example", "git.office.example", "notoffice.example", "office.example.com", "172.19.66.1", "172.19.128.1"} {
			result, err := routeplan.Explain(t.Context(), routeplan.Input{Network: "tcp", Port: 443, Host: host, Inbound: "tun-in"}, routeplan.Snapshot{Config: b.ConfigJSON})
			direct := host == "office.example" || host == "git.office.example" || host == "172.19.66.1"
			if err != nil || slices.Contains(result.Path, "direct") != direct {
				t.Fatalf("%s got %+v %v", host, result, err)
			}
		}
	}
}
