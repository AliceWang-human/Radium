//go:build !darwin

package userfile

func RestoreOwnership(string) error        { return nil }
func RestoreRuntimeOwnership(string) error { return nil }
