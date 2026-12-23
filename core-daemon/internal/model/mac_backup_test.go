package model

import (
	"strings"
	"testing"
)

func TestMacBackupJSONValidation(t *testing.T) {
	for _, raw := range []string{
		"", "null", "[]", "false", "}{", "{", "{\"token\":\"\xff\"}",
		`{"k":1}{}`, `{"k":1} true`, `{"k":[],"K":1}`,
		`{"entries":[{"name":"fake","\u006Eame":"fake"}]}`,
		`{"outer":{"inner":{"x":0,"X":"fake"}}}`, `{"key":"fake","Key":1}`,
		`{"array":[{"foo":2},]}`, `{"x":0,}`, `{"x":]`,
		`{"x":[` + strings.Repeat("0,", 100_000) + "0]}",
		`{"x":` + strings.Repeat("[", 64) + strings.Repeat("]", 64) + "}",
	} {
		err := ValidateMacJSON([]byte(raw))
		if err == nil || strings.Contains(err.Error(), "fake") {
			t.Error("broken document accepted or content disclosed")
		}
	}
	if err := ValidateMacJSON([]byte(` {"entries":[{"id":1},{"id":2}], "metadata":{"nested":[null,{},["ok"],true]}}  `)); err != nil {
		t.Fatal(err)
	}
}
