//go:build !windows && !darwin

package elevate

import (
	"fmt"
	"os"
	"runtime"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func CurrentUserSID() string   { return "" }
func IsElevated() bool         { return os.Geteuid() == 0 }
func IsRunningAsService() bool { return false }

func Status(coreExecPath string) model.PrivilegeStatus {
	return model.PrivilegeStatus{
		Platform:           runtime.GOOS,
		IsElevated:         IsElevated(),
		TunReady:           IsElevated(),
		CoreExecutablePath: coreExecPath,
	}
}

func RequestInstallService(_, _, _ string) error           { return fmt.Errorf("unsupported platform") }
func RequestUninstallService(_ string) error               { return fmt.Errorf("unsupported platform") }
func InstallAndStartServiceDirect(_, _, _, _ string) error { return fmt.Errorf("unsupported platform") }
func UninstallServiceDirect() error                        { return fmt.Errorf("unsupported platform") }
func RunWindowsService(_ func(stopCh <-chan struct{}) error, _ func(), _ func(event string)) error {
	return fmt.Errorf("unsupported platform")
}
func RunWindowsServiceWithPower(_ func(stopCh <-chan struct{}) error, _ func(), _ func(event, source string), _ func(level int, msg string)) error {
	return fmt.Errorf("unsupported platform")
}
