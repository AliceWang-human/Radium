package parser

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/subscription"
	"github.com/hacrubin/hacbox/core-shared/topology"
)

const wgPeerDocument = `{"endpoints":[{"type":"wireguard","tag":"office","address":"10.0.0.2/32","private_key":"private","peers":[
	{"address":"192.0.2.1","port":51820,"public_key":"first","pre_shared_key":"first-psk","allowed_ips":"10.10.0.0/16","reserved":[1,2,3],"persistent_keepalive_interval":25},
	{"address":"192.0.2.2","port":51821,"public_key":"second","pre_shared_key":"second-psk","allowed_ips":["10.20.0.0/16","2001:db8::/32"],"reserved":"BAUG","persistent_keepalive_interval":30}
]}]}`

func TestWireGuardPeersSurviveImportsAndRecompile(t *testing.T) {
	bundle, err := subscription.ParseFullConfig(wgPeerDocument)
	if err != nil || len(bundle.Proxies) != 1 {
		t.Fatalf("full import: %v", err)
	}
	nodes := ParseSubscriptionContentWithOptions(wgPeerDocument, true)
	if len(nodes) != 1 {
		t.Fatalf("node import returned %d nodes", len(nodes))
	}
	want := []topology.WireGuardPeer{
		{Address: "192.0.2.1", Port: 51820, PublicKey: "first", PreSharedKey: "first-psk",
			AllowedIPs: []string{"10.10.0.0/16"}, Reserved: []int{1, 2, 3}, PersistentKeepalive: 25},
		{Address: "192.0.2.2", Port: 51821, PublicKey: "second", PreSharedKey: "second-psk",
			AllowedIPs: []string{"10.20.0.0/16", "2001:db8::/32"}, Reserved: []int{4, 5, 6}, PersistentKeepalive: 30},
	}
	for mode, cfg := range map[string]model.ProxyConfig{
		"full":  model.FromTopologyConfig(bundle.Proxies[0].Config),
		"nodes": nodes[0].Config,
	} {
		t.Run(mode, func(t *testing.T) {
			// Portable single-peer URIs must never silently lose the other peers.
			if ExportShareLink("office", cfg) != "" {
				t.Fatal("multi-peer tunnel exported as a single-peer URI")
			}
			for range 2 {
				ep := topology.BuildWireGuardEndpoint(cfg.TopologyConfig(), "office", "")
				encoded, err := json.Marshal(ep["peers"])
				if err != nil {
					t.Fatal(err)
				}
				var got []topology.WireGuardPeer
				if err := json.Unmarshal(encoded, &got); err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("unexpected compiled peer list: %s, %v", encoded, err)
				}
				body, err := json.Marshal(map[string]any{"endpoints": []any{ep}})
				if err != nil {
					t.Fatal(err)
				}
				again := ParseSubscriptionContent(string(body))
				if len(again) != 1 {
					t.Fatal("compiled endpoint cannot be imported")
				}
				cfg = again[0].Config
			}
		})
	}
}

func TestWireGuardInvalidPeerRejectsWholeDocument(t *testing.T) {
	for _, bad := range []string{
		`"allowed_ips":[]`, `"allowed_ips":null`, `"allowed_ips":"10.0.0.0/99"`,
		`"allowed_ips":["10.20.0.0/16",42]`, `"allowed_ips":"10.20.0.0/16","unknown_field":true`,
	} {
		raw := strings.Replace(wgPeerDocument, `"allowed_ips":["10.20.0.0/16","2001:db8::/32"]`, bad, 1)
		raw = strings.Replace(raw, `{"endpoints"`, `{"outbounds":[{"type":"socks","tag":"ok","server":"192.0.2.3","server_port":1080}],"endpoints"`, 1)
		if _, err := subscription.ParseFullConfig(raw); err == nil || !strings.Contains(err.Error(), "peer 2") {
			t.Fatalf("expected peer 2 error for %s, got %v", bad, err)
		}
		for _, input := range []string{raw, "[" + wgPeerDocument + "," + raw + "]"} {
			if got, err := parseSubscriptionContent(input, true); len(got) != 0 || err == nil {
				t.Fatalf("partial nodes accepted for %s", bad)
			}
		}
	}
}

func TestWireGuardLegacySinglePeerDefaults(t *testing.T) {
	c := model.DefaultProxyConfig()
	c.Protocol, c.Server, c.ServerPort = model.ProtocolWireGuard, "192.0.2.3", 51820
	c.WgPrivateKey, c.WgPeerPublicKey = "private", "public"
	ep := topology.BuildWireGuardEndpoint(c.TopologyConfig(), "legacy", "")
	got := ep["peers"].([]any)[0].(map[string]any)["allowed_ips"]
	if !reflect.DeepEqual(got, []string{"0.0.0.0/0", "::/0"}) {
		t.Fatalf("legacy defaults changed: %v", got)
	}
}

func TestWireGuardINIPeersAndShareLinks(t *testing.T) {
	const conf = `[Interface]
PrivateKey = key
Address = 10.0.0.2/32
[Peer]
PublicKey = key1
Endpoint = 192.0.2.1:51820
AllowedIPs = 10.10.0.0/16
PersistentKeepalive = 23
[Peer]
PublicKey = key2
PresharedKey = secret
Endpoint = 192.0.2.2:51821
AllowedIPs = 10.20.0.0/16, 2001:db8::/32
`
	nodes := ParseSubscriptionContent(conf)
	if len(nodes) != 1 || len(nodes[0].Config.WgAdditionalPeers) != 1 {
		t.Fatal("INI peer list was lost")
	}
	cfg := nodes[0].Config
	other := cfg.WgAdditionalPeers[0]
	if !reflect.DeepEqual(cfg.WgAllowedIPs, []string{"10.10.0.0/16"}) || cfg.WgPersistentKeepalive != 23 ||
		other.Port != 51821 || other.PreSharedKey != "secret" || !reflect.DeepEqual(other.AllowedIPs, []string{"10.20.0.0/16", "2001:db8::/32"}) {
		t.Fatal("INI peer settings changed")
	}
	if nodes := ParseSubscriptionContent(strings.Replace(conf, "AllowedIPs = 10.10.0.0/16", "", 1)); len(nodes) != 0 {
		t.Fatal("missing AllowedIPs broadened a peer")
	}
	for _, uri := range []string{
		"wireguard://secret@192.0.2.1:51820?publickey=key#legacy",
		"wg://secret@192.0.2.1:51820?publickey=key&allowedips=10.0.0.0/8,2001:db8::/32&keepalive=23&reserved=1,2,3#restricted",
	} {
		node, ok := ParseShareLink(uri)
		if !ok {
			t.Fatal("share URI rejected")
		}
		if node.Name == "restricted" && (len(node.Config.WgAllowedIPs) != 2 || node.Config.WgPersistentKeepalive != 23 || len(node.Config.WgReserved) != 3) {
			t.Fatal("share URI lost peer settings")
		}
		again, ok := ParseShareLink(ExportShareLink(node.Name, node.Config))
		if !ok || !reflect.DeepEqual(node.Config, again.Config) {
			t.Fatal("share URI did not round trip")
		}
	}
}

func TestWireGuardClashPeersAcrossImports(t *testing.T) {
	const yaml = `proxies:
  - {name: Legacy, type: wireguard, private-key: secret, server: 192.0.2.1, port: 51820, public-key: key1, ip: 10.0.0.2}
  - {name: Limited, type: wireguard, private-key: secret, server: 192.0.2.1, port: 51820, public-key: key1, ip: 10.0.0.2, allowed-ips: [10.10.0.0/16], reserved: [1,2,3], persistent-keepalive: 15}
  - name: Multiple
    type: wireguard
    private-key: secret
    ip: 10.0.0.2
    peers:
      - {server: 192.0.2.1, port: 51820, public-key: key1, allowed-ips: [10.10.0.0/16]}
      - {server: 192.0.2.2, port: 51821, public-key: key2, allowed-ips: [10.20.0.0/16]}
`
	full, err := subscription.ParseFullConfig(yaml)
	nodes := ParseSubscriptionContentWithOptions(yaml, true)
	if err != nil || len(full.Proxies) != 3 || len(nodes) != 3 {
		t.Fatalf("Clash import error: %v", err)
	}
	for i := range nodes {
		for _, c := range []topology.ProxyConfig{nodes[i].Config.TopologyConfig(), full.Proxies[i].Config} {
			switch i {
			case 0:
				if len(c.WgAllowedIPs) != 0 || c.Server != "192.0.2.1" {
					t.Fatal("legacy peer changed")
				}
			case 1:
				if !reflect.DeepEqual(c.WgAllowedIPs, []string{"10.10.0.0/16"}) || len(c.WgReserved) != 3 || c.WgPersistentKeepalive != 15 {
					t.Fatal("lost restrictions")
				}
			case 2:
				if len(c.WgAdditionalPeers) != 1 || !reflect.DeepEqual(c.WgAdditionalPeers[0].AllowedIPs, []string{"10.20.0.0/16"}) {
					t.Fatal("lost peer")
				}
			}
		}
	}
	bad := strings.Replace(yaml, "10.20.0.0/16", "10.20.0.0/999", 1)
	if _, err := subscription.ParseFullConfig(bad); err == nil || len(ParseSubscriptionContent(bad)) > 0 {
		t.Fatal("accepted partial YAML after a peer error")
	}
}
