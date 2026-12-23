package elevate

import (
	"os"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacTunAuthorizationMatrix(t *testing.T) {
	for _, path := range []string{"", "/tmp/fake", "/Applications/Barium.app/Contents/Resources/bin/boreal-core", "/Library/PrivilegedHelperTools/io.github.beargrandfather.boreal.network"} {
		st := Status(path)
		if st.TunReady || st.MacSetuidGranted || st.ServiceInstalled || st.ServiceRunning || st.IsElevated != (os.Geteuid() == 0) || st.Platform != "darwin" || st.Message == "" {
			t.Fatal("unverified service", st)
		}
		if model.IsMacRelease() != (st.Message == errMacAuthorization.Error()) {
			t.Fatal("wrong release capability")
		}
	}
}

func TestMacTunStatusCannotGrantPermission(t *testing.T) {
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		t.Skip("requires a regular user")
	}
	before := Status("/nonexistent")
	if before.TunReady || before.MacSetuidGranted || before.CoreExecutablePath == "/nonexistent" {
		t.Fatalf("untrusted path affected privilege status: %+v", before)
	}
	for _, err := range []error{RequestInstallService("", "", ""), RequestUninstallService(""),
		InstallAndStartServiceDirect("", "", "", ""), UninstallServiceDirect()} {
		if err == nil || err.Error() != before.Message {
			t.Fatalf("expected consistent refusal, got %v", err)
		}
	}
	if Status("") != before {
		t.Fatal("service action changed authorization")
	}
}
