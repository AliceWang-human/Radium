package subscription

import (
	"errors"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
)

// MatcherExpression translates Clash's name-only expression to a basename
// matcher. A wildcard must not match a parent directory of the executable.
func MatcherExpression(kind, expr string) (string, error) {
	if expr == "" || expr != strings.TrimSpace(expr) || strings.ContainsAny(expr, "\r\n") {
		return "", errors.New("empty or multiline expression")
	}
	if kind != "PROCESS-NAME-REGEX" {
		_, err := regexp.Compile(expr)
		return expr, err
	}
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return "", err
	}
	var basename func(*syntax.Regexp) bool
	basename = func(n *syntax.Regexp) bool {
		switch n.Op {
		case syntax.OpBeginText, syntax.OpBeginLine:
			return false
		case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
			n.Op = syntax.OpCharClass
			n.Rune = []rune{0, '/' - 1, '/' + 1, 0x10ffff}
		case syntax.OpLiteral:
			return !slices.Contains(n.Rune, '/')
		case syntax.OpCharClass:
			for i := 0; i < len(n.Rune); i += 2 {
				if n.Rune[i] <= '/' && n.Rune[i+1] >= '/' {
					return false
				}
			}
		}
		for _, sub := range n.Sub {
			if !basename(sub) {
				return false
			}
		}
		return true
	}
	// A leading anchor belongs to its branch only. Translating after
	// parsing keeps ^foo|bar$ distinct from ^(foo|bar)$.
	branches := []*syntax.Regexp{tree}
	if tree.Op == syntax.OpAlternate {
		branches = tree.Sub
	}
	parts := make([]string, 0, len(branches))
	for _, branch := range branches {
		start := "[^/]*"
		if branch.Op == syntax.OpBeginText || (branch.Op == syntax.OpConcat && branch.Sub[0].Op == syntax.OpBeginText) {
			start = ""
			if branch.Op == syntax.OpConcat {
				branch.Sub = branch.Sub[1:]
			} else {
				branch.Op = syntax.OpEmptyMatch
			}
		}
		if !basename(branch) {
			return "", errors.New("cannot express process name as a basename")
		}
		parts = append(parts, start+"(?:"+branch.String()+")")
	}
	return "(?:^|/)(?:" + strings.Join(parts, "|") + ")[^/]*$", nil
}
