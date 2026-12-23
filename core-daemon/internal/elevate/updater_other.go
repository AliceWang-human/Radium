//go:build !windows

package elevate

import "fmt"

func ApplyWindowsUpdate(_ string, _ bool) error {
	return fmt.Errorf("windows update applier is only supported on Windows")
}
