//go:build darwin && mac_release && !mac_rust_network

// Package macidentity has no dependencies. In particular the helper must
// never import the full profile model or the proxy protocol implementations.
package macidentity

const (
	ProductName   = "Barium"
	ApplicationID = "io.github.beargrandfather.boreal"
	NetworkLabel  = ApplicationID + ".network"
)
