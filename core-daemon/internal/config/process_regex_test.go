package config

import (
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestProcessRegexPreservesQuantifierAndLiteralComma(t *testing.T) {
	input := `^/Applications/App[0-9]{1,3}$`
	out := buildRouteRules(model.RoutingRule{ProcessPathRegexes: input, Outbound: "direct"}, nil)
	if len(out) == 0 {
		t.Fatalf("empty rule")
	}
	fields := out[0].(map[string]any)["process_path_regex"].([]string)
	t.Logf("one process regex: %q -> %d pieces %q", input, len(fields), fields)
	if len(fields) != 1 || fields[0] != input {
		t.Fail()
	}
}

func TestProcessRegexLineSeparator(t *testing.T) {
	parts := matcherRegexes("^/a[;,]b$\r\n\n^/c{1,3}$")
	if len(parts) != 2 || parts[0] != "^/a[;,]b$" || parts[1] != "^/c{1,3}$" {
		t.Fatal(parts)
	}
}
