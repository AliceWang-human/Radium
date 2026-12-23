//go:build darwin && mac_release

package main

import (
	"errors"

	"github.com/hacrubin/hacbox/core-daemon/internal/macnet"
)

// Only the verified root-staged copy may revoke its own authenticated grant.
func revoke(owner uint32, hash string) error {
	if err := checkSecureDir(stateDir, true); err != nil {
		return err
	}
	exe, err := stagedHelper()
	if err != nil {
		return err
	}
	return updateGrant(owner, hash, exe, true, systemOps())
}

// Invalidate the grant before unlinking the executable. Keep the private
// lock and recovery directory intact. Neither operation involves launchd.
func removeGrant(grant []byte, ops grantOps) error {
	if err := ops.remove(macnet.GrantPath); err != nil {
		return err
	}
	if err := ops.remove(macnet.Tool); err != nil {
		return errors.Join(err, ops.write(macnet.GrantPath, grant, 0644))
	}
	return nil
}
