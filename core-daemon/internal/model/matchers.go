package model

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/hacrubin/hacbox/core-shared/rulematch"
)

func (r RoutingRule) ValidateMatchers() error {
	if _, err := rulematch.ParsePorts(r.Ports); err != nil {
		return fmt.Errorf("rule %q: %w", r.Name, err)
	}
	for _, field := range []struct{ key, raw string }{{"domain_regex", r.DomainRegexes}, {"process_path_regex", r.ProcessPathRegexes}} {
		for i, line := range strings.Split(field.raw, "\n") {
			if expr := strings.TrimSpace(line); expr != "" {
				if _, err := regexp.Compile(expr); err != nil {
					return fmt.Errorf("rule %q: invalid %s at line %d", r.Name, field.key, i+1)
				}
			}
		}
	}
	return nil
}
