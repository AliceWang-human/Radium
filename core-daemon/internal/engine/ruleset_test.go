package engine

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

func buildTestSrsBytes(t *testing.T, domains ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	plain := option.PlainRuleSet{
		Rules: []option.HeadlessRule{
			{
				Type: C.RuleTypeDefault,
				DefaultOptions: option.DefaultHeadlessRule{
					DomainSuffix: domains,
				},
			},
		},
	}
	if err := srs.Write(&buf, plain, C.RuleSetVersionCurrent); err != nil {
		t.Fatalf("build valid test srs: %v", err)
	}
	return buf.Bytes()
}

func TestRuleSetManagerCustomSrsAndJson(t *testing.T) {
	tmpDir := t.TempDir()
	mgr := NewRuleSetManager(tmpDir, "")

	// Path-traversal and malformed tags must be rejected.
	for _, bad := range []string{"", "../etc/passwd", "a/b", "a\\b", "foo..bar", "-bad"} {
		if _, err := ValidateRuleSetTag(bad); err == nil {
			t.Fatalf("expected error for bad tag %q", bad)
		}
	}
	for _, good := range []string{"geosite-geolocation-!cn", "my_custom.1", "custom-ai"} {
		if _, err := ValidateRuleSetTag(good); err != nil {
			t.Fatalf("expected valid tag %q, got %v", good, err)
		}
	}
	// Case-insensitive canonicalization prevents Windows collisions with bundled tags.
	if norm, err := ValidateRuleSetTag("GEOSITE-CN"); err != nil || norm != "geosite-cn" {
		t.Fatalf("expected canonical lowercase geosite-cn, got %q err=%v", norm, err)
	}
	if !IsBundledRuleSetTag("GEOSITE-CN") {
		t.Fatalf("expected GEOSITE-CN to be recognized as bundled")
	}

	srsPayload := buildTestSrsBytes(t, "example.com")
	corruptHeaderSrs := append([]byte{'S', 'R', 'S', 0x01, 0x00, 0x00, 0x00, 0x01}, []byte("not-zlib")...)
	jsonPayload := []byte(`{"version":2,"rules":[{"domain_suffix":["example.com"]}]}`)
	badVersionJson := []byte(`{"version":999,"rules":[{"domain_suffix":["example.com"]}]}`)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok.srs":
			_, _ = w.Write(srsPayload)
		case "/ok.json":
			_, _ = w.Write(jsonPayload)
		case "/bad.srs":
			_, _ = w.Write([]byte("not-a-valid-srs-file"))
		case "/corrupt-zlib.srs":
			_, _ = w.Write(corruptHeaderSrs)
		case "/bad.json":
			_, _ = w.Write([]byte(`{"hello":"world"}`))
		case "/bad-version.json":
			_, _ = w.Write(badVersionJson)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// Valid binary .srs download.
	savedSrs, err := mgr.DownloadEntry(context.Background(), model.RuleSetEntry{
		Tag:        "custom-srs",
		Name:       "Custom SRS",
		SourceType: "REMOTE_URL",
		Format:     "binary",
		URL:        srv.URL + "/ok.srs",
	}, "JSDELIVR_FIRST", 0)
	if err != nil {
		t.Fatalf("download valid srs: %v", err)
	}
	if !savedSrs.Ready || savedSrs.FileSizeBytes != int64(len(srsPayload)) {
		t.Fatalf("unexpected srs entry: %+v", savedSrs)
	}

	// Valid source .json download (auto-inferred format).
	savedJson, err := mgr.DownloadEntry(context.Background(), model.RuleSetEntry{
		Tag:        "custom-json",
		Name:       "Custom JSON",
		SourceType: "REMOTE_URL",
		URL:        srv.URL + "/ok.json",
	}, "JSDELIVR_FIRST", 0)
	if err != nil {
		t.Fatalf("download valid json: %v", err)
	}
	if savedJson.Format != "source" || !savedJson.Ready {
		t.Fatalf("unexpected json entry: %+v", savedJson)
	}

	// ResolvePaths returns both .srs and .json files and ignores invalid tags.
	resolved := mgr.ResolvePaths([]string{"custom-srs", "custom-json", "../escape", "missing-tag"})
	if !strings.HasSuffix(resolved["custom-srs"], ".srs") {
		t.Fatalf("expected .srs path, got %q", resolved["custom-srs"])
	}
	if !strings.HasSuffix(resolved["custom-json"], ".json") {
		t.Fatalf("expected .json path, got %q", resolved["custom-json"])
	}
	if len(resolved) != 2 {
		t.Fatalf("expected 2 resolved paths, got %v", resolved)
	}

	// Corrupt payloads (including magic-spoofed SRS & version=999 JSON) must fail WITHOUT clobbering good cache.
	for _, tc := range []struct {
		tag    string
		format string
		path   string
	}{
		{"custom-srs", "binary", "/bad.srs"},
		{"custom-srs", "binary", "/corrupt-zlib.srs"},
		{"custom-json", "source", "/bad.json"},
		{"custom-json", "source", "/bad-version.json"},
	} {
		if _, err := mgr.DownloadEntry(context.Background(), model.RuleSetEntry{
			Tag:        tc.tag,
			SourceType: "REMOTE_URL",
			Format:     tc.format,
			URL:        srv.URL + tc.path,
		}, "JSDELIVR_FIRST", 0); err == nil {
			t.Fatalf("expected error for corrupt payload %s", tc.path)
		}
	}
	if _, ready := mgr.LocalFileInfo("custom-srs", "binary"); !ready {
		t.Fatalf("expected good custom-srs cache to remain intact after rejected update")
	}
	if _, ready := mgr.LocalFileInfo("custom-json", "source"); !ready {
		t.Fatalf("expected good custom-json cache to remain intact after rejected update")
	}

	// Switching an existing tag from .srs to .json cleans up the stale .srs file.
	if _, err := mgr.DownloadEntry(context.Background(), model.RuleSetEntry{
		Tag:        "custom-srs",
		SourceType: "REMOTE_URL",
		Format:     "source",
		URL:        srv.URL + "/ok.json",
	}, "JSDELIVR_FIRST", 0); err != nil {
		t.Fatalf("switch format to json: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tmpDir, "rulesets", "custom-srs.srs")); !os.IsNotExist(err) {
		t.Fatalf("expected old .srs file to be removed on format switch")
	}

	// Bundled tags (any case) cannot be deleted; custom tags are cleanly removed.
	if err := mgr.DeleteLocalFile("GEOSITE-CN"); err == nil {
		t.Fatalf("expected error deleting bundled tag")
	}
	if err := mgr.DeleteLocalFile("custom-srs"); err != nil {
		t.Fatalf("delete custom tag: %v", err)
	}
	if _, ready := mgr.LocalFileInfo("custom-srs", "source"); ready {
		t.Fatalf("expected custom-srs to be deleted")
	}
}

func TestMacRuleSetPayloadLimits(t *testing.T) {
	valid := buildTestSrsBytes(t, "office.example")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := validateRuleSetPayload(ctx, "binary", valid); err != context.Canceled {
		t.Fatal(err)
	}
	many := []byte(`{"version":2,"rules":[` + strings.Repeat("{},", 32768) + `{}]}`)
	if err := ValidateRuleSetPayload("source", many); err == nil || !strings.Contains(err.Error(), "too many objects") {
		t.Fatalf("object count %v", err)
	}
	if err := ValidateRuleSetPayload("source", []byte("//"+strings.Repeat("{", 32770)+"\n"+`{"version":2,"rules":[{"domain":"unit.example"}]}`)); err != nil {
		t.Fatal(err)
	}
	if root := os.Getenv("BARIUM_TEST_RULESETS"); root != "" {
		paths, _ := filepath.Glob(filepath.Join(root, "*.srs"))
		if len(paths) == 0 {
			t.Fatal("no bundled fixtures")
		}
		for _, path := range paths {
			if !isValidSrsFile(path) {
				t.Errorf("invalid bundled rule set %s", filepath.Base(path))
			}
		}
	}
}
