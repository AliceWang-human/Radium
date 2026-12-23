//go:build !mac_release

package cloudsync

import (
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestMacLabRemoteFileIsolation(t *testing.T) {
	const dir = "https://example.invalid/dav"
	for _, cfg := range []WebDAVConfig{
		{BaseURL: dir + "/hacbox-sync-v1.json"},
		{BaseURL: dir + "/custom.JSON/"},
		{BaseURL: dir + "/old%2Ejson"},
		{BaseURL: dir + "/?file=hacbox-sync-v1.json"},
		{BaseURL: dir, FileName: "hacbox-sync-v1.json"},
		{BaseURL: dir, FileName: "boreal-lab-a/../old.json"},
		{BaseURL: dir, FileName: "boreal-lab-a%2fold.json"},
	} {
		if _, _, err := webdavFileURL(cfg); err == nil {
			t.Fatalf("accepted shared backup destination %+v", cfg)
		}
	}
	base, file, err := webdavFileURL(WebDAVConfig{BaseURL: dir + "/"})
	if err != nil || base != dir || file != dir+"/boreal-lab-sync-v1.json" {
		t.Fatal(base, file, err)
	}
}

func TestMacLabCloudMergeKeepsLocalListener(t *testing.T) {
	local := model.DefaultAppSettings()
	var snapshot SyncPayload
	snapshot.SharedSettings.AllowLan = true
	merged := MergePayloadIntoSettings(local, &snapshot)
	if merged.AllowLan || merged.SystemProxyEnabled || merged.MixedPort != 17890 {
		t.Fatal("remote backup changed local network settings")
	}
}
