package appscan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestMacAppBundleResources(t *testing.T) {
	root := t.TempDir()
	app, icons := filepath.Join(root, "Probe.app"), filepath.Join(root, "icons")
	dir := filepath.Join(app, "Contents", "Resources")
	for _, d := range []string{icons, dir} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	source := os.Getenv("RADIUM_ICON_FIXTURE")
	var input = []byte("icns")
	if source != "" {
		var err error
		input, err = os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "R.icns"), input, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("R.icns", filepath.Join(dir, "alias.icns")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"R", "../R", "alias", "/private/tmp/R", "."} {
		xml := fmt.Sprintf(`<plist version="1.0"><dict><key>CFBundleName</key><string>Example</string><key>CFBundleExecutable</key><string>../../name</string><key>CFBundleIconFile</key><string>%s</string></dict></plist>`, name)
		if err := os.WriteFile(filepath.Join(app, "Contents", "Info.plist"), []byte(xml), 0600); err != nil {
			t.Fatal(err)
		}
		info := readMacBundleInfo(app, icons)
		if info == nil || info.Name != "Example" || info.ExecPath != app {
			t.Fatalf("invalid bundle details, %s", name)
		}
		if (info.IconData != "") != (name == "R" && source != "") {
			t.Fatalf("unexpected icon for %q (bytes %d)", name, len(info.IconData))
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	bundle, err := os.OpenRoot(app)
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.Close()
	if s := macBundleIcon(ctx, bundle, "R", filepath.Join(icons, "cancelled.png")); s != "" {
		t.Fatal("cancelled icon")
	}
}
