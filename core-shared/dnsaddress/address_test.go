package dnsaddress

import (
	"strings"
	"testing"
)

func TestMacDNSAddress(t *testing.T) {
	for _, tc := range []struct {
		raw, kind, host string
		port            int
		path            string
		bootstrap       bool
	}{
		{"local", "local", "", 0, "", false},
		{" 192.0.2.1 ", "udp", "192.0.2.1", 0, "", false},
		{"192.0.2.2:65535", "udp", "192.0.2.2", 65535, "", false},
		{"2001:db8::4", "udp", "2001:db8::4", 0, "", false},
		{"[2001:db8::5]:5353", "udp", "2001:db8::5", 5353, "", false},
		{"UDP://resolver.example:1", "udp", "resolver.example", 1, "", true},
		{"tcp://[::1]:54", "tcp", "::1", 54, "", false},
		{"tls://dns.example", "tls", "dns.example", 853, "", true},
		{"quic://dns.example:8853", "quic", "dns.example", 8853, "", true},
		{"HTTPS://dns.example", "https", "dns.example", 443, "/dns-query", true},
		{"https://dns.example:444/a%2Fb?tenant=A", "https", "dns.example", 444, "/a%2Fb?tenant=A", true},
		{"h3://1.1.1.1/?q=a%20b", "h3", "1.1.1.1", 443, "/?q=a%20b", false},
	} {
		got, err := Server(tc.raw, "tag", "route", "bootstrap")
		if err != nil || got["type"] != tc.kind || got["tag"] != "tag" || got["detour"] != "route" {
			t.Fatalf("%s: %v %v", tc.raw, got, err)
		}
		server, _ := got["server"].(string)
		port, _ := got["server_port"].(int)
		path, _ := got["path"].(string)
		if server != tc.host || port != tc.port || path != tc.path || (got["domain_resolver"] == "bootstrap") != tc.bootstrap {
			t.Errorf("%s: %v", tc.raw, got)
		}
	}
	for _, raw := range []string{
		"", "  ", "#dns", "tcp://", "udp://:52", "https:///dns-query",
		"https://dns.example:abc", "h3://dns.example:0", "tls://dns.example:65536",
		"tcp://dns.example:", "127.0.0.1:-1", "udp://a:1:2", "https://[::1]oops",
		"tcp://dns.example/path", "tls://dns.example?x=1", "http://dns.example", "dns name",
		"123.4.5.999", "[1.1.1.1]:53", "dns..example", "-bad.org", "[2001:db8::1",
		"https://secret@resolver.example", "https://a:abc/q?token=secret", "https://a/?key=%qq",
	} {
		if got, err := Server(raw, "", "", ""); err == nil || got != nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("malformed address accepted or disclosed: %q %v %v", raw, got, err)
		}
	}
	if ValidateOptional("", "local") != nil || ValidateOptional("https://a:bad", "") == nil {
		t.Fatal("missing legacy address and explicit invalid address were conflated")
	}
}
