//go:build darwin && mac_release && mac_rust_network

package macnet

import "testing"

func TestMacRustNetworkIdentity(t *testing.T) {
	const id = "io.github.beargrandfather.boreallab.rust.network"
	if Core != "/Applications/Radium.app/Contents/Resources/bin/boreal-core" ||
		Tool != "/Library/PrivilegedHelperTools/"+id+".helper" || GrantPath != Tool+".grant" ||
		Socket != "/private/var/run/"+id+".helper.sock" || DNSKey != "State:/Network/Service/"+id+"/DNS" {
		t.Fatal("Radium must use its own bundle and the existing Rust network identities")
	}
}
