package model

import (
	"slices"
	"testing"
)

func TestIntranetBoundaries(t *testing.T) {
	hosts, err := ParseIntranet("10.1.1.1 10.1.1.1/32 fd12::8")
	if err != nil || !slices.Equal(hosts.Prefixes, []string{"10.1.1.1/32", "fd12::8/128"}) {
		t.Fatal(hosts, err)
	}
	p, err := ParseIntranet("*.Office.example,office.example. 172.19.64.0/18 fd12:3400::/48")
	if err != nil || !slices.Equal(p.Exceptions(), []string{"office.example", "*.office.example", "172.19.64.0/18", "fd12:3400::/48"}) {
		t.Fatal(p, err)
	}
	for _, bad := range []string{"com", "*.co.uk", "10.0.1.2/16", "10.0.0.0/7", "0.0.0.0/0", "8.8.8.8", "172.19.0.1", "fd12::1%en0", "172.19.0.0/24", "172.16.0.0/12", "fc00::/18", "fd7a:115c:a1e0::/48", "fdfe:dcba:9877::/64", "::/0", "http://host.example", "weird.*.test", "foo..corp", "*.com."} {
		if _, err := ParseIntranet(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
