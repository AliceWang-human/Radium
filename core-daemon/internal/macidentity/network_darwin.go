//go:build darwin && mac_release && mac_rust_network

package macidentity

// Compile the isolated identity into both sides of the privileged boundary.
// Changing a profile, the desktop environment or an RPC cannot select it.
const (
	ProductName   = "Radium"
	ApplicationID = "io.github.beargrandfather.boreallab.rust.network"
	NetworkLabel  = ApplicationID + ".helper"
)
