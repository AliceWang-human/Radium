//go:build !darwin

package engine

func checkTunAuthorization() error { return nil }
