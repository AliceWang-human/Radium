package model

import "github.com/hacrubin/hacbox/core-shared/topology"

// Aliases keep ProxyConfig fields, struct literals and JSON tags identical
// without two field-by-field adapters that can drift as protocols evolve.
type ProxyProtocol = topology.ProxyProtocol
type ProxyConfig = topology.ProxyConfig
type WireGuardPeer = topology.WireGuardPeer

func DefaultProxyConfig() ProxyConfig {
	cfg := topology.NodeDefaults()
	cfg.Protocol = ProtocolVLESS
	return cfg
}
