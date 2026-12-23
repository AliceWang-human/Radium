//go:build darwin && mac_release && !mac_rust_network

package macnet

import "testing"

func TestMacReleaseIdentity(t *testing.T) {
	const id = "io.github.beargrandfather.boreal"
	if Core != "/Applications/Barium.app/Contents/Resources/bin/boreal-core" ||
		Tool != "/Library/PrivilegedHelperTools/"+id+".network" || GrantPath != Tool+".grant" ||
		Socket != "/private/var/run/"+id+".network.sock" || DNSKey != "State:/Network/Service/"+id+"/DNS" {
		t.Fatal("existing Release installations depend on these paths")
	}
}
