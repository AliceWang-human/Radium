package subscription

import (
	"strings"
	"testing"
)

func TestSingBoxSelectorDefaults(t *testing.T) {
	const raw = `{"outbounds":[
		{"type":"selector","tag":"First","outbounds":["B","local"],"default":"local","interrupt_exist_connections":true},
		{"type":"urltest","tag":"Speed","outbounds":["B"],"idle_timeout":"6m30s","interval":"30s","interrupt_exist_connections":true},
		{"type":"direct","tag":"local"},{"type":"direct","tag":"alias"},
		{"type":"socks","tag":"B","server":"192.0.2.10","server_port":1234}]}`
	b, err := ParseFullConfig(raw)
	if err != nil || len(b.PolicyGroups) != 2 || b.PolicyGroups[0].Default != "direct" || !b.PolicyGroups[0].InterruptExistConnections ||
		b.PolicyGroups[1].IdleTimeoutSec != 390 || !b.PolicyGroups[1].InterruptExistConnections {
		t.Fatalf("defaults not parsed: %+v, %v", b, err)
	}
	implicit, err := ParseFullConfig(strings.Replace(raw, `"interval":"30s",`, "", 1))
	if err != nil || implicit.PolicyGroups[1].IntervalSec != 180 || implicit.PolicyGroups[1].IdleTimeoutSec != 390 {
		t.Fatalf("implicit interval rejected a valid idle_timeout: %v", err)
	}
	for _, tc := range []struct{ key, replacement string }{
		{`"default":"local"`, `"default":"alias"`}, // same action, not a member
		{`"default":"local"`, `"default":"absent"`},
		{`"default":"local"`, `"default":true`},
		{`"idle_timeout":"6m30s"`, `"idle_timeout":"5s"`},
		{`"idle_timeout":"6m30s"`, `"idle_timeout":"invalid"`},
		{`"interrupt_exist_connections":true`, `"interrupt_exist_connections":"yes"`},
	} {
		invalid := strings.Replace(raw, tc.key, tc.replacement, 1)
		if _, err := ParseFullConfig(invalid); err == nil {
			t.Errorf("invalid group accepted: %s", tc.replacement)
		}
		if nodes, err := ParseNodesConfig(invalid); err != nil || len(nodes.Proxies) != 1 {
			t.Errorf("nodes-only import: %s: %v", tc.replacement, err)
		}
	}
}
