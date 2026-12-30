//go:build !darwin || !mac_release || mac_network_helper

package sysproxy

func AppliedState(int) string { return "" }
