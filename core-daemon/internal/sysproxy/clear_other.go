//go:build !darwin && !windows

package sysproxy

func Clear(userSID string) error { return Disable(userSID) }
