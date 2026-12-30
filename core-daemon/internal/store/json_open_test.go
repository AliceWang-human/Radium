package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInvalidLegacyStateIsNotReplaced(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hacbox-state.json")
	for _, raw := range []string{"", "{", `{"version":0}`, "null"} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := openJSONStore(dir); err == nil {
			t.Fatal("accepted invalid state")
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != raw {
			t.Fatal("original was changed")
		}
	}
}
