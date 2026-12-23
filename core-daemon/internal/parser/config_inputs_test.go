package parser

import (
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacCustomImportRejectsDuplicateKeys(t *testing.T) {
	bad := `{"inbounds":[],"inbounds":[{"type":"mixed"}]}`
	if nodes, err := parseJSONPayload(bad, false); err == nil || len(nodes) > 0 {
		t.Fatal("ambiguous JSON was imported as CUSTOM")
	}
	valid := `{"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":1234}]}`
	if nodes, err := parseJSONPayload(valid, false); err != nil || len(nodes) != 1 || nodes[0].Config.Protocol != model.ProtocolCustom || nodes[0].Config.RawSingBoxJson != valid {
		t.Fatal("valid custom import was lost", err)
	}
}
