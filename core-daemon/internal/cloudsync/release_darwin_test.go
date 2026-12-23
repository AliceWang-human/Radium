//go:build mac_release

package cloudsync

import "testing"

func TestMacReleaseSyncIsolation(t *testing.T) {
	const base = "https://offline.invalid/Boreal"
	_, file, err := webdavFileURL(WebDAVConfig{BaseURL: base})
	if err != nil || file != base+"/boreal-sync-v1.json" {
		t.Fatal(file, err)
	}
	for _, f := range []string{"boreal-lab-sync-v1.json", "hacbox-sync-v1.json", "boreal-sync-../../file.json"} {
		if _, _, e := webdavFileURL(WebDAVConfig{BaseURL: base, FileName: f}); e == nil {
			t.Fatal(f)
		}
	}
}
