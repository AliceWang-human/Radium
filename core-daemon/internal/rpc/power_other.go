//go:build !windows

package rpc

import "net"

func (*Server) restoreBackgroundProxy(_, _ uint64, _ bool) {}
func (*Server) clearDetachedProxyOnShutdown()              {}

func probePlatformNetwork() networkReadiness {
	ifaces, err := net.Interfaces()
	if err != nil {
		return networkReadiness{
			ProbeErr: err.Error(),
		}
	}
	var res networkReadiness
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
				continue
			}
			if ip.To4() != nil {
				res.HasIPv4DefaultRoute = true
				if res.IPv4Interface == "" {
					res.IPv4Interface = iface.Name
				}
			} else if ip.To16() != nil {
				res.HasIPv6DefaultRoute = true
				if res.IPv6Interface == "" {
					res.IPv6Interface = iface.Name
				}
			}
		}
	}
	return res
}
