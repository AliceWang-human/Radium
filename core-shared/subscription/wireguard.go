package subscription

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hacrubin/hacbox/core-shared/topology"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
)

// WireGuardPeerError preserves a 1-based position independently of private input.
type WireGuardPeerError struct {
	Number int
	cause  error
}

func (e *WireGuardPeerError) Error() string {
	return fmt.Sprintf("WireGuard peer %d: %v", e.Number, e.cause)
}
func (e *WireGuardPeerError) Unwrap() error { return e.cause }

// ParseSingBoxWireGuardEndpoint is shared by full and nodes-only imports.
// An unrepresentable peer invalidates the whole document. Otherwise a refresh
// could replace a working tunnel with a subset of peers or broader routes.
func ParseSingBoxWireGuardEndpoint(ep map[string]any) (*ParsedProxy, error) {
	awg, ok := AmneziaOptionsStrict(ep["amnezia"])
	if !ok {
		// Preserve existing invalid-node handling for duplicate Amnezia options.
		return nil, nil
	}
	priv := strVal(ep["private_key"])
	raw, _ := ep["peers"].([]any)
	if priv == "" || len(raw) == 0 {
		return nil, fmt.Errorf("WireGuard endpoint requires a private key and peers")
	}
	if strings.EqualFold(strVal(ep["type"]), "amneziawg") && len(awg) == 0 {
		return nil, fmt.Errorf("missing AmneziaWG options")
	}
	if len(awg) > 0 && len(raw) != 1 {
		return nil, fmt.Errorf("AmneziaWG requires exactly one peer")
	}
	peers := make([]topology.WireGuardPeer, len(raw))
	for i, item := range raw {
		peer, err := parseWireGuardPeer(item)
		if err != nil {
			return nil, &WireGuardPeerError{Number: i + 1, cause: err}
		}
		if len(awg) > 0 && len(peer.Reserved) > 0 {
			return nil, fmt.Errorf("AmneziaWG cannot use reserved bytes")
		}
		peers[i] = peer
	}
	addrs := anyToStringSlice(ep["address"])
	if len(addrs) == 0 {
		addrs = []string{"10.0.0.2/32"}
	}
	first := peers[0]
	cfg := topology.NodeDefaults()
	cfg.Protocol = "WIREGUARD"
	cfg.Server, cfg.ServerPort = first.Address, first.Port
	cfg.WgPrivateKey, cfg.WgAmnezia = priv, awg
	cfg.WgLocalAddresses, cfg.WgMtu = addrs, intVal(ep["mtu"], 1280)
	cfg.WgPeerPublicKey, cfg.WgPreSharedKey = first.PublicKey, first.PreSharedKey
	cfg.WgAllowedIPs, cfg.WgReserved = first.AllowedIPs, first.Reserved
	cfg.WgPersistentKeepalive = first.PersistentKeepalive
	if len(peers) > 1 {
		cfg.WgAdditionalPeers = peers[1:]
	}
	return &ParsedProxy{
		Name:            firstNonEmpty(strVal(ep["tag"]), fmt.Sprintf("WG %s:%d", first.Address, first.Port)),
		DialerProxyName: strings.TrimSpace(strVal(ep["detour"])),
		Config:          cfg,
	}, nil
}

func parseWireGuardPeer(item any) (topology.WireGuardPeer, error) {
	// sing-box accepts one CIDR or a list. Reserved bytes may be a JSON
	// byte array or its standard base64 representation.
	var raw option.WireGuardPeer
	data, err := json.Marshal(item)
	if err != nil || singjson.UnmarshalDisallowUnknownFields(data, &raw) != nil {
		return topology.WireGuardPeer{}, fmt.Errorf("invalid or unsupported peer fields")
	}
	peer := topology.WireGuardPeer{
		Address: raw.Address, Port: int(raw.Port), PublicKey: raw.PublicKey,
		PreSharedKey: raw.PreSharedKey, PersistentKeepalive: raw.PersistentKeepaliveInterval,
	}
	if strings.TrimSpace(peer.Address) == "" || peer.Port == 0 || strings.TrimSpace(peer.PublicKey) == "" {
		return peer, fmt.Errorf("invalid address, port or public key")
	}
	if len(raw.AllowedIPs) == 0 {
		return peer, fmt.Errorf("missing allowed_ips")
	}
	for _, cidr := range raw.AllowedIPs {
		if !cidr.IsValid() {
			return peer, fmt.Errorf("invalid allowed_ips prefix")
		}
		peer.AllowedIPs = append(peer.AllowedIPs, cidr.String())
	}
	if len(raw.Reserved) != 0 && len(raw.Reserved) != 3 {
		return peer, fmt.Errorf("reserved must have three bytes")
	}
	for _, b := range raw.Reserved {
		peer.Reserved = append(peer.Reserved, int(b))
	}
	return peer, nil
}

// ParseClashWireGuard uses the same peer validation as native JSON. Only
// the legacy flat proxy form may omit the allowed network list.
func ParseClashWireGuard(m map[string]any, dns ClashDNSConfig) (*ParsedProxy, error) {
	raw, listed := m["peers"]
	entries := []any{m}
	if listed {
		entries, _ = raw.([]any)
		if len(entries) == 0 {
			return nil, fmt.Errorf("empty WireGuard peers")
		}
		if m["allowed-ips"] != nil || m["allowed_ips"] != nil {
			return nil, fmt.Errorf("specify allowed IPs on individual WireGuard peers")
		}
	}
	var peers []any
	for _, item := range entries {
		entry, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("invalid WireGuard peer")
		}
		peer := map[string]any{}
		if listed && m["persistent-keepalive"] != nil {
			peer["persistent_keepalive_interval"] = intVal(m["persistent-keepalive"], -1)
		}
		for key, value := range entry {
			switch key {
			case "server":
				peer["address"] = value
			case "port":
				peer["port"] = intVal(value, 0)
			case "allowed-ips", "allowed_ips", "public-key", "pre-shared-key", "reserved":
				field := strings.ReplaceAll(key, "-", "_")
				if _, exists := peer[field]; exists {
					return nil, fmt.Errorf("duplicate WireGuard peer field")
				}
				peer[field] = value
			case "persistent-keepalive":
				peer["persistent_keepalive_interval"] = intVal(value, -1)
			default:
				if listed {
					return nil, fmt.Errorf("unsupported WireGuard peer field")
				}
			}
		}
		if _, found := peer["allowed_ips"]; !listed && !found {
			peer["allowed_ips"] = []string{"0.0.0.0/0", "::/0"}
		}
		peers = append(peers, peer)
	}
	var addrs []string
	for _, key := range []string{"ip", "ipv6"} {
		ip := strVal(m[key])
		if ip == "" {
			continue
		}
		if !strings.Contains(ip, "/") {
			if key == "ip" {
				ip += "/32"
			} else {
				ip += "/128"
			}
		}
		addrs = append(addrs, ip)
	}
	p, err := ParseSingBoxWireGuardEndpoint(map[string]any{
		"tag": m["name"], "private_key": m["private-key"], "address": addrs, "mtu": m["mtu"],
		"amnezia": m["amnezia-wg-option"], "detour": m["dialer-proxy"], "peers": peers,
	})
	if err != nil || p == nil {
		return nil, err
	}
	if !listed && m["allowed-ips"] == nil && m["allowed_ips"] == nil {
		p.Config.WgAllowedIPs = nil
	}
	p.Config.TCPOnly = ClashTCPOnly(m["udp"])
	p.Config.ServerDns, p.Config.ServerDnsFallbacks = dns.Resolvers(p.Config.Server)
	return p, nil
}
