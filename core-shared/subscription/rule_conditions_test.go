package subscription

import (
	"regexp"
	"strings"
	"testing"
)

func TestClashConditionRoundtrip(t *testing.T) {
	var b ParsedBundle
	got := compactMihomoRules([]any{"DST-PORT,80,443,1000-1030,DIRECT", "DOMAIN-REGEX,^api[0-9]{1,3}[.]invalid$,DIRECT", "PROCESS-PATH,/Applications/Client,DIRECT", "PROCESS-PATH-REGEX,^/Users/me/,DIRECT", "PROCESS-NAME-REGEX,^Browser.*,DIRECT"}, &b)
	if len(b.Warnings) > 0 || len(got) != 4 || got[0].Ports != "80,443,1000-1030" || got[0].Outbound != "DIRECT" || got[1].DomainRegexes != "^api[0-9]{1,3}[.]invalid$" || got[2].ProcessPaths != "/Applications/Client" {
		t.Fatalf("%+v %+v", got, b.Warnings)
	}
	expr := regexp.MustCompile(strings.Split(got[3].ProcessPathRegexes, "\n")[1])
	if !expr.MatchString("/Applications/Browser Example") || expr.MatchString("/Applications/Browser/Other") {
		t.Error("basename mismatch")
	}
	for _, line := range []string{"DST-PORT,1050-1000,DIRECT", "DST-PORT,65536,DIRECT", "DOMAIN-REGEX,[,DIRECT"} {
		var b ParsedBundle
		if rows := compactMihomoRules([]any{line}, &b); len(rows) != 0 || len(b.Warnings) == 0 {
			t.Fatal("accepted invalid input", line)
		}
	}
}
