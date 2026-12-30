package main

import (
	"strings"
	"testing"
)

func TestAdapterRegistry(t *testing.T) {
	all, err := plan(true)
	if err != nil || len(all) != 14 {
		t.Fatal(err, len(all))
	}
	for _, a := range all {
		if _, err := a.apply(nil, "v0.1.0"); err == nil || !strings.Contains(err.Error(), a.ID) {
			t.Fatalf("version mismatch accepted for %s", a.ID)
		}
		if _, err := a.apply([]byte("package stale\n"), a.Version); err == nil || !strings.Contains(err.Error(), a.Regression) {
			t.Fatalf("missing anchor accepted for %s", a.ID)
		}
	}
	regular, err := plan(false)
	if err != nil || len(regular) != 5 {
		t.Fatal(err, len(regular))
	}
	for _, a := range regular {
		if a.DarwinOnly {
			t.Fatal(a.ID)
		}
	}
}
