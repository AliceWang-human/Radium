//go:build darwin && mac_release

package main

import (
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/macnet"
)

func TestMacRevokeJob(t *testing.T) {
	for _, tc := range []struct {
		fail, calls string
		want        error
	}{
		{"busy", "", macnet.ErrBusy},
		{"pending", "", macnet.ErrPending},
		{"inspect", "", macnet.ErrPending},
		{"identity", "", macnet.ErrUnavailable},
		{"binary", "", macnet.ErrUnavailable},
		{"legacy", "", macnet.ErrUnavailable},
		{"remove-grant", "remove-grant", brokenGrant},
		{"remove-tool", "remove-grant remove-tool write-grant", brokenGrant},
		{"", "remove-grant remove-tool", nil},
	} {
		t.Run("revoke_"+tc.fail, func(t *testing.T) {
			files := map[string][]byte{stagedFixture: []byte("helper"), macnet.Tool: []byte("helper")}
			hash := fixtureHash
			if tc.fail == "identity" {
				hash = olderHash
			}
			if tc.fail == "binary" {
				files[stagedFixture] = []byte("different helper")
			}
			if tc.fail == "legacy" {
				files[plist] = job(501, hash)
			} else {
				files[macnet.GrantPath] = macnet.EncodeGrant(501, hash, files[macnet.Tool])
			}
			exerciseGrant(t, files, true, tc.fail, tc.calls, tc.want)
		})
	}
}
