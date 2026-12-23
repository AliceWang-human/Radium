//go:build !darwin || !mac_release || !mac_rust_network

package main

func validateNetworkHome(string) error { return nil }
