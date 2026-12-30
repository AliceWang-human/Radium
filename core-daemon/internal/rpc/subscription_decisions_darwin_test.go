package rpc

import (
	"strings"
	"testing"
)

func TestImportCompatibilityBeforeWriting(t *testing.T) {
	s := newTestRPCServer(t)
	got, err := auditRPC(t, s, "import/text", map[string]any{"text": "naive+quic://demo:demo@node.example:443/?fp=chrome", "review": true})
	if err != nil {
		t.Fatal(err)
	}
	res := got.(map[string]any)
	if res["incompatible"] != 1 || res["field"] != "fingerprint" || res["state"] != nil {
		t.Fatalf("missing compatibility preview: %v", res["field"])
	}
	for _, mode := range []string{"FULL_CONFIG", "NODES_ONLY"} {
		v, e := auditRPC(t, s, "subscription/importRaw", map[string]any{"importMode": mode, "content": "proxies:\n  - {name: R, type: socks5, server: test.invalid, port: 1080}\nrules:\n  - DOMAIN,test.invalid,R\n  - UNKNOWN,hidden.example,R\n"})
		if e != nil {
			t.Fatal(e)
		}
		r := v.(map[string]any)
		if mode == "FULL_CONFIG" {
			msg, _ := r["firstBlock"].(string)
			if r["conversion"] != "nodesOnly" || !strings.Contains(msg, "2") || strings.Contains(msg, "hidden.") || r["state"] != nil {
				t.Error("missing sanitized source position", msg)
			}
		} else if r["conversion"] != "compatible" || r["state"] == nil {
			t.Error("nodes only did not apply")
		}
	}
}
