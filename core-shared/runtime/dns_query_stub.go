//go:build !with_quic

package coreruntime

import "github.com/sagernet/sing-box/dns"

func registerQueryAwareHTTP3(*dns.TransportRegistry) {}
