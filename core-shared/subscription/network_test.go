package subscription

import "testing"

func TestProxyPayloadNetworks(t *testing.T) {
	for _, raw := range []string{
		`proxies:
  - {name: A, type: socks5, server: 127.0.0.1, port: 1081, udp: false}
  - {name: B, type: socks5, server: 127.0.0.1, port: 1082, network: tcp}`,
		`{"outbounds":[
			{"type":"socks","tag":"A","server":"127.0.0.1","server_port":1081,"network":["tcp"]},
			{"type":"socks","tag":"B","server":"127.0.0.1","server_port":1082,"network":["tcp","udp"]}
		]}`,
	} {
		bundle, err := ParseFullConfig(raw)
		if err != nil {
			t.Fatal(err)
		}
		if len(bundle.Proxies) != 2 || !bundle.Proxies[0].Config.TCPOnly || bundle.Proxies[1].Config.TCPOnly {
			t.Fatalf("unexpected network restrictions in %s", bundle.Format)
		}
	}
}
