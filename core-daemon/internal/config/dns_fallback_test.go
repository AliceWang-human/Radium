package config_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/config"
	"github.com/hacrubin/hacbox/core-daemon/internal/engine"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestDoHFallbackBatchIsolation(t *testing.T) {
	settings := model.DefaultAppSettings()
	settings.SystemProxyEnabled = false
	makeNode := func(id int64, backup string) model.ProxyProfile {
		return model.ProxyProfile{
			ID: id, GroupID: 1, Protocol: model.ProtocolSOCKS5,
			Config: model.ProxyConfig{
				Protocol: model.ProtocolSOCKS5, Server: "node.example", ServerPort: 1080,
				ServerDns:          "https://primary.example/query?profile=A",
				ServerDnsFallbacks: []string{backup, backup, "192.0.2.1"},
			},
		}
	}
	first := makeNode(1, "https://backup.example:8443/dns-query?tenant=A")
	second := makeNode(2, "https://backup.example:8443/dns-query?tenant=B")
	same := makeNode(3, first.Config.ServerDnsFallbacks[0])
	nodes := []model.ProxyProfile{first, second, same}
	eng := engine.New(t.TempDir(), t.TempDir())

	for _, detour := range []string{"", "node:1"} {
		nodes[2].Config.DetourRef = detour
		raw, failures, err := config.BuildBatchUrlTestConfigWithTopologyDetailed(nodes, nodes, nil, settings)
		if err != nil || len(failures) != 0 {
			t.Fatalf("compile: %v, %v", err, failures)
		}
		if err := eng.CheckConfig(raw); err != nil {
			t.Fatal(err)
		}
		var cfg struct {
			DNS struct {
				Servers []struct {
					Type, Tag, Path string
					Servers         []string
				}
			}
		}
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatal(err)
		}
		groups := 0
		paths := make(map[string]int)
		for _, server := range cfg.DNS.Servers {
			if server.Type == "hacbox-doh-fallback" && len(server.Servers) == 2 && strings.HasPrefix(server.Tag, "dns-node") {
				groups++
			}
			paths[server.Path]++
		}
		if groups != 2 || paths["/dns-query?tenant=A"] != 1 || paths["/dns-query?tenant=B"] != 1 {
			t.Fatal("resolver sets with different backup lists were merged or duplicated")
		}
	}
}

func TestCampusBootstrapIsolation(t *testing.T) {
	settings := model.DefaultAppSettings()
	settings.TunEnabled = false
	settings.OutboundMode = "RULE"
	settings.ServerDomainStrategy = "IPV4_ONLY"
	settings.CampusBootstrapEnabled = true
	node := model.ProxyProfile{ID: 1, GroupID: 1, Protocol: model.ProtocolSOCKS5,
		Config: model.ProxyConfig{Protocol: model.ProtocolSOCKS5, Server: "Node.Example", ServerPort: 1080}}
	custom := node
	custom.ID = 2
	custom.Config.Server = "private.example"
	custom.Config.ServerDns = "https://dns.example/query"
	unused := node
	unused.ID = 3
	unused.Config.Server = "unused.example"
	nodes := []model.ProxyProfile{node, custom, unused}
	eng := engine.New(t.TempDir(), t.TempDir())
	inspect := func(t *testing.T, raw string, expectedNodes int) {
		t.Helper()
		if err := eng.CheckConfig(raw); err != nil {
			t.Fatal(err)
		}
		var cfg struct {
			DNS struct {
				Servers []struct {
					Type, Tag string
					Domains   []string
				}
				Rules []json.RawMessage
				Final string
			}
			Route struct {
				Default json.RawMessage `json:"default_domain_resolver"`
			}
			Outbounds []struct {
				Type, Server string
				Resolver     json.RawMessage `json:"domain_resolver"`
			}
		}
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(cfg.Route.Default), "dns-direct") || cfg.DNS.Final == "dns-node-bootstrap" {
			t.Fatal("bootstrap used as default resolver")
		}
		for _, rule := range cfg.DNS.Rules {
			if strings.Contains(string(rule), "dns-node-bootstrap") {
				t.Fatal("bootstrap exposed in general DNS rules")
			}
		}
		var bootstraps, nodes int
		for _, s := range cfg.DNS.Servers {
			if s.Type == "udp" || s.Type == "tcp" {
				t.Fatalf("generic plaintext transport: %s", s.Tag)
			}
			if s.Type == "hacbox-node-bootstrap" {
				bootstraps++
				if len(s.Domains) != 1 || s.Domains[0] != "node.example" {
					t.Fatalf("unexpected domains %v", s.Domains)
				}
			}
		}
		for _, ob := range cfg.Outbounds {
			assigned := strings.Contains(string(ob.Resolver), "dns-node-bootstrap")
			if strings.EqualFold(ob.Server, "node.example") {
				nodes++
				if !assigned || !strings.Contains(string(ob.Resolver), "ipv4_only") {
					t.Fatal("strategy or node resolver missing")
				}
			} else if assigned {
				t.Fatalf("unexpected resolver assignment on %s", ob.Type)
			}
		}
		if bootstraps != 1 || nodes != expectedNodes {
			t.Fatalf("got %d bootstraps, %d nodes", bootstraps, nodes)
		}
	}
	built, err := config.BuildRuntimeConfigWithTopology(1, nodes, nil, settings, nil, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	inspect(t, built.ConfigJSON, 1)
	for _, detour := range []string{"", "node:1"} {
		nodes[1].Config.DetourRef = detour
		raw, failures, err := config.BuildBatchUrlTestConfigWithTopologyDetailed(nodes[:2], nodes, nil, settings)
		if err != nil || len(failures) != 0 {
			t.Fatalf("batch error: %v, %v", err, failures)
		}
		// The first hop is also compiled under a canonical tag when referenced by a detour.
		expectedNodes := 1
		if detour != "" {
			expectedNodes++
		}
		inspect(t, raw, expectedNodes)
	}

	for _, scenario := range []string{"default", "direct", "custom-direct", "custom-remote", "override", "node-dns", "shared-host", "ip", "single-label"} {
		t.Run(scenario, func(t *testing.T) {
			s, p, c := settings, node, custom
			switch scenario {
			case "default":
				s.CampusBootstrapEnabled = false
			case "direct":
				s.OutboundMode = "DIRECT"
			case "custom-direct":
				s.DirectDns = "https://dns.example/query"
			case "custom-remote":
				s.RemoteDns = "tls://dns.example"
			case "override":
				s.OverrideJson = `{"enabled":true,"directDns":"https://override.example/query"}`
			case "node-dns":
				p.Config.ServerDns = "https://other.example/query"
			case "shared-host":
				c.Config.Server = p.Config.Server
			case "ip":
				p.Config.Server = "192.0.2.10"
			case "single-label":
				p.Config.Server = "intranet"
			}
			output, err := config.BuildRuntimeConfigWithTopology(1, []model.ProxyProfile{p, c}, nil, s, nil, nil, "")
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(output.ConfigJSON, "node-bootstrap") {
				t.Fatal("unexpected bootstrap opt-in")
			}
		})
	}
}
