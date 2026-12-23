//go:build !darwin

package main

func lockMacState(string) (func(), error) { return func() {}, nil }
