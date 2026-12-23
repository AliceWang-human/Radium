//go:build darwin

package elevate

import (
	"errors"
	"fmt"
	"os"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func CurrentUserSID() string { return "" }

func IsElevated() bool {
	return os.Geteuid() == 0
}

func IsRunningAsService() bool {
	return false
}

var errMacAuthorization = errors.New("mac_network_service_required")

// An elevated process or a privileged file on disk is never sufficient.
// Verify the grant for this signed build independently of a live lease.
func Status(coreExecPath string) model.PrivilegeStatus {
	exe, err := os.Executable()
	if err != nil {
		exe = coreExecPath
	}
	st := model.PrivilegeStatus{Platform: "darwin", CoreExecutablePath: exe, IsElevated: IsElevated(), Message: model.ErrLabTUN.Error()}
	policy := model.DesktopNetwork()
	if policy.Edition != model.MacRelease || !policy.TUN {
		return st
	}
	st.Message = errMacAuthorization.Error()
	if err != nil || os.Getuid() == 0 || os.Getuid() != os.Geteuid() {
		return st
	}
	return serviceStatus(st)
}

func serviceUnavailable() error {
	if model.DesktopNetwork().Edition == model.MacRelease {
		return errMacAuthorization
	}
	return model.ErrLabTUN
}

// Direct install and setuid actions remain unavailable to the desktop core.
func InstallAndStartServiceDirect(string, string, string, string) error { return serviceUnavailable() }
func UninstallServiceDirect() error                                     { return serviceUnavailable() }

func RunWindowsService(_ func(stopCh <-chan struct{}) error, _ func(), _ func(event string)) error {
	return fmt.Errorf("windows service unsupported on darwin")
}
func RunWindowsServiceWithPower(_ func(stopCh <-chan struct{}) error, _ func(), _ func(event, source string), _ func(level int, msg string)) error {
	return fmt.Errorf("windows service unsupported on darwin")
}
