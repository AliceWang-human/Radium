//go:build darwin && !mac_release

package elevate

import "github.com/hacrubin/hacbox/core-daemon/internal/model"

func serviceStatus(st model.PrivilegeStatus) model.PrivilegeStatus { return st }
func RequestInstallService(string, string, string) error           { return serviceUnavailable() }
func RequestUninstallService(string) error                         { return serviceUnavailable() }
