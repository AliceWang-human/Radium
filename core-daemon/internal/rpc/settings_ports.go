package rpc

import (
	"strings"

	"github.com/hacrubin/hacbox/core-shared/controller"
)

func isAddrNotAvailableError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "cannot assign requested address") ||
		strings.Contains(msg, "can't assign requested address") ||
		strings.Contains(msg, "requested address is not valid") ||
		strings.Contains(msg, "addrnotavail")
}

// A different process may claim the port after we probe it. Keep the old
// listener settings and proxy available if the new controller cannot start.
func tagControllerBindError(err error, next controller.Settings) error {
	if err == nil {
		return nil
	}
	msg := strings.ToLower(err.Error())
	addrUnavailable := isAddrNotAvailableError(err)
	isBind := addrUnavailable ||
		strings.Contains(msg, "bind:") ||
		strings.Contains(msg, "address already in use") ||
		strings.Contains(msg, "only one usage of each socket address")
	if !isBind {
		return err
	}
	if next.Enabled && (strings.Contains(msg, strings.ToLower(next.Address())) ||
		strings.Contains(msg, "external controller") ||
		strings.Contains(msg, "clash")) {
		if addrUnavailable {
			return portProblem("controller_host_unavailable", "clash", 0, err)
		}
		return portProblem("controller_port_busy", "clash", next.Port, err)
	}
	if next.Native.Enabled && (strings.Contains(msg, strings.ToLower(next.Native.Address())) ||
		strings.Contains(msg, "service/api")) {
		if addrUnavailable {
			return portProblem("controller_host_unavailable", "native", 0, err)
		}
		return portProblem("controller_port_busy", "native", next.Native.Port, err)
	}
	return err
}
