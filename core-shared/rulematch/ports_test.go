package rulematch

import (
	"reflect"
	"testing"
)

func TestPortConstraints(t *testing.T) {
	for _, s := range []string{"0", "0-2", "10-9", "1-65536", "bad", ":123", "22,invalid", "23-35-78", "1.5", "-1", ";", "1-"} {
		if _, e := ParsePorts(s); e == nil {
			t.Error("invalid accepted", s)
		}
	}
	p, e := ParsePorts("80, 1000 - 1030;443\n42:42/65535")
	if e != nil {
		t.Fatal(e)
	}
	for _, n := range []int{999, 1000, 1030, 1031} {
		if p.Contains(n) != (n == 1000 || n == 1030) {
			t.Error(n)
		}
	}
	m := map[string]any{}
	p.Apply(m)
	if !reflect.DeepEqual(m, map[string]any{"port": []int{80, 443, 42, 65535}, "port_range": []string{"1000:1030"}}) {
		t.Fatal(m)
	}
	if !p.Overlaps(Ports{{1030, 1080}}) || p.Overlaps(Ports{{1031, 1080}}) {
		t.Fatal("wrong overlap")
	}
}
