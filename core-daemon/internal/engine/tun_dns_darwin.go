package engine

import (
	"errors"
	"github.com/hacrubin/hacbox/core-daemon/internal/elevate"
)

func checkTunAuthorization() error {
	status := elevate.Status("")
	if !status.TunReady {
		return errors.New(status.Message)
	}
	return nil
}
