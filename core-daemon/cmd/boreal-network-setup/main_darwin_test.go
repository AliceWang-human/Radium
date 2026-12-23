//go:build darwin && mac_release

package main

import (
	"errors"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/macnet"
)

func TestMacPhase11SetupArguments(t *testing.T) {
	for _, args := range [][]string{nil, {""}, {"serve"}, {"install "}, {"install", "501"}, {"install", "/tmp/core", "/tmp/helper"}, {"install; id"}} {
		code, err := run(args, func() error {
			t.Fatal("unexpected install request")
			return nil
		})
		if code != 64 || err == nil {
			t.Fatalf("invalid arguments accepted %q", args)
		}
	}
	for _, tc := range []struct {
		result error
		code   int
	}{{nil, 0}, {macnet.ErrBusy, 75}, {errors.New("cancelled"), 1}} {
		calls := 0
		code, err := run([]string{"install"}, func() error {
			calls++
			return tc.result
		})
		if calls != 1 || code != tc.code || err != tc.result {
			t.Fatalf("install result %v returned %d, %v after %d calls", tc.result, code, err, calls)
		}
	}
}
