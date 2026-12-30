package subscription

import (
	"regexp"
	"testing"
)

func TestProcessBasenameAlternatives(t *testing.T) {
	for _, expr := range []string{"^Foo|Bar$", "(?i)^foo|BAR$", "^Foo|^Bar", "^(Foo|Bar)$", "Foo.*|Bar$", "^"} {
		out, err := MatcherExpression("PROCESS-NAME-REGEX", expr)
		if err != nil {
			t.Fatal(expr, err)
		}
		want, got := regexp.MustCompile(expr), regexp.MustCompile(out)
		for _, name := range []string{"Foo", "Bar", "xBar", "xFoo", "fooX", "xBAR", "Other"} {
			if got.MatchString("/Applications/Foo/Bar/"+name) != want.MatchString(name) {
				t.Fatal(expr, name, out)
			}
		}
	}
}
