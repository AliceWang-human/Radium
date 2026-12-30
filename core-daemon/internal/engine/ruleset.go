package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/userfile"
	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-box/option"
	sbrule "github.com/sagernet/sing-box/route/rule"
	sjson "github.com/sagernet/sing/common/json"
)

const maxRuleSetBytes = 32 * 1024 * 1024

var validRuleSetTagRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._!-]{0,63}$`)

var BundledRuleSetTags = []string{
	"geosite-private",
	"geosite-cn",
	"geosite-geolocation-!cn",
	"geosite-telegram",
	"geosite-category-ai-!cn",
	"geosite-category-ads-all",
	"geoip-cn",
}

type CatalogRuleSet struct {
	Tag      string `json:"tag"`
	Name     string `json:"name"`
	Category string `json:"category"`
}

// RecommendedCatalog contains verified official SagerNet binary (.srs) rule-sets
// that users can install on demand in one click.
var RecommendedCatalog = []CatalogRuleSet{
	{Tag: "geosite-openai", Name: "OpenAI", Category: "Services"},
	{Tag: "geosite-anthropic", Name: "Anthropic / Claude", Category: "Services"},
	{Tag: "geosite-google", Name: "Google", Category: "Global"},
	{Tag: "geosite-youtube", Name: "YouTube", Category: "Media"},
	{Tag: "geosite-netflix", Name: "Netflix", Category: "Media"},
	{Tag: "geosite-disney", Name: "Disney+", Category: "Media"},
	{Tag: "geosite-spotify", Name: "Spotify", Category: "Media"},
	{Tag: "geosite-github", Name: "GitHub", Category: "Dev"},
	{Tag: "geosite-apple", Name: "Apple", Category: "Global"},
	{Tag: "geosite-microsoft", Name: "Microsoft", Category: "Global"},
	{Tag: "geosite-bilibili", Name: "Bilibili", Category: "CN"},
	{Tag: "geosite-steam", Name: "Steam", Category: "Gaming"},
}

func IsBundledRuleSetTag(tag string) bool {
	norm := strings.ToLower(strings.TrimSpace(tag))
	for _, b := range BundledRuleSetTags {
		if b == norm {
			return true
		}
	}
	return false
}

func ValidateRuleSetTag(raw string) (string, error) {
	tag := strings.ToLower(strings.TrimSpace(raw))
	if tag == "" {
		return "", fmt.Errorf("rule-set tag is required")
	}
	if strings.Contains(tag, "..") || !validRuleSetTagRe.MatchString(tag) {
		return "", fmt.Errorf("invalid rule-set tag: %q", tag)
	}
	return tag, nil
}

func NormalizeRuleSetFormat(format, rawURL string) string {
	f := strings.ToLower(strings.TrimSpace(format))
	if f == "source" || f == "json" {
		return "source"
	}
	if f == "binary" || f == "srs" {
		return "binary"
	}
	u := strings.ToLower(strings.TrimSpace(rawURL))
	if idx := strings.IndexAny(u, "?#"); idx >= 0 {
		u = u[:idx]
	}
	if strings.HasSuffix(u, ".json") {
		return "source"
	}
	return "binary"
}

func sagerNetUrls(tag, source string) []string {
	repo := "sing-geosite"
	if strings.HasPrefix(tag, "geoip-") {
		repo = "sing-geoip"
	}
	jsDelivr := fmt.Sprintf("https://cdn.jsdelivr.net/gh/SagerNet/%s@rule-set/%s.srs", repo, tag)
	githubRaw := fmt.Sprintf("https://raw.githubusercontent.com/SagerNet/%s/rule-set/%s.srs", repo, tag)
	if strings.EqualFold(source, "GITHUB_FIRST") {
		return []string{githubRaw, jsDelivr}
	}
	return []string{jsDelivr, githubRaw}
}

type RuleSetManager struct {
	dataDir    string
	bundledDir string
}

func NewRuleSetManager(dataDir, bundledDir string) *RuleSetManager {
	return &RuleSetManager{
		dataDir:    filepath.Join(dataDir, "rulesets"),
		bundledDir: bundledDir,
	}
}

// NewStage isolates downloads from live lookups, backups and the running core.
// The owner closes the stage after publication (also on failure or cancellation).
func (m *RuleSetManager) NewStage() (*RuleSetManager, func() error, error) {
	if err := os.MkdirAll(m.dataDir, 0755); err != nil {
		return nil, nil, err
	}
	tmp, err := os.MkdirTemp(m.dataDir, ".download-")
	if err != nil {
		return nil, nil, err
	}
	return &RuleSetManager{dataDir: tmp}, func() error { return os.RemoveAll(tmp) }, nil
}

func (m *RuleSetManager) EnsureBundled() error {
	if err := os.MkdirAll(m.dataDir, 0o755); err != nil {
		return err
	}
	if m.bundledDir == "" {
		return nil
	}
	for _, tag := range BundledRuleSetTags {
		dest := filepath.Join(m.dataDir, tag+".srs")
		if isValidSrsFile(dest) {
			continue
		}
		src := filepath.Join(m.bundledDir, tag+".srs")
		raw, err := os.ReadFile(src)
		if err != nil || ValidateRuleSetPayload("binary", raw) != nil {
			continue
		}
		if err := userfile.Replace(dest, raw); err != nil {
			return err
		}
	}
	return nil
}

// ResolvePaths maps every requested tag that has a valid local .srs or .json rule-set
// on disk to its absolute path. All custom rule-sets are served as type:"local" for
// 100% offline-safe sing-box startup.
func (m *RuleSetManager) ResolvePaths(tags []string) map[string]string {
	_ = m.EnsureBundled()
	out := make(map[string]string)
	for _, raw := range tags {
		tag, err := ValidateRuleSetTag(raw)
		if err != nil {
			continue
		}
		if _, ok := out[tag]; ok {
			continue
		}
		srsPath := filepath.Join(m.dataDir, tag+".srs")
		if isValidSrsFile(srsPath) {
			out[tag] = srsPath
			continue
		}
		jsonPath := filepath.Join(m.dataDir, tag+".json")
		if isValidJsonRuleSetFile(jsonPath) {
			out[tag] = jsonPath
		}
	}
	return out
}

func (m *RuleSetManager) LocalFileInfo(tag, format string) (int64, bool) {
	safeTag, err := ValidateRuleSetTag(tag)
	if err != nil {
		return 0, false
	}
	ext := ".srs"
	if NormalizeRuleSetFormat(format, "") == "source" {
		ext = ".json"
	}
	fp := filepath.Join(m.dataDir, safeTag+ext)
	info, err := os.Stat(fp)
	if err != nil || info.IsDir() {
		return 0, false
	}
	if ext == ".json" {
		return info.Size(), isValidJsonRuleSetFile(fp)
	}
	return info.Size(), isValidSrsFile(fp)
}

func (m *RuleSetManager) ListEntries(custom []model.RuleSetEntry) []model.RuleSetEntry {
	_ = m.EnsureBundled()
	out := make([]model.RuleSetEntry, 0, len(BundledRuleSetTags)+len(custom))
	for _, tag := range BundledRuleSetTags {
		sz, ready := m.LocalFileInfo(tag, "binary")
		var modMs int64
		if st, err := os.Stat(filepath.Join(m.dataDir, tag+".srs")); err == nil {
			modMs = st.ModTime().UnixMilli()
		}
		out = append(out, model.RuleSetEntry{
			Tag:                  tag,
			Name:                 tag,
			SourceType:           "BUNDLED",
			Format:               "binary",
			MirrorAware:          true,
			AutoUpdateIntervalHr: 24,
			FileSizeBytes:        sz,
			LastUpdatedMs:        modMs,
			Ready:                ready,
		})
	}
	for _, entry := range custom {
		if IsBundledRuleSetTag(entry.Tag) {
			continue
		}
		cp := entry
		cp.Format = NormalizeRuleSetFormat(cp.Format, cp.URL)
		sz, ready := m.LocalFileInfo(cp.Tag, cp.Format)
		cp.FileSizeBytes = sz
		cp.Ready = ready
		out = append(out, cp)
	}
	return out
}

func (m *RuleSetManager) DownloadEntry(
	ctx context.Context,
	entry model.RuleSetEntry,
	source string,
	proxyPort int,
) (model.RuleSetEntry, error) {
	tag, err := ValidateRuleSetTag(entry.Tag)
	if err != nil {
		return entry, err
	}
	if err := os.MkdirAll(m.dataDir, 0o755); err != nil {
		return entry, err
	}

	sourceType := strings.ToUpper(strings.TrimSpace(entry.SourceType))
	if sourceType == "" {
		if strings.TrimSpace(entry.URL) == "" {
			sourceType = "CATALOG"
		} else {
			sourceType = "REMOTE_URL"
		}
	}

	format := NormalizeRuleSetFormat(entry.Format, entry.URL)
	var urls []string
	if sourceType == "CATALOG" || sourceType == "BUNDLED" {
		format = "binary"
		urls = sagerNetUrls(tag, source)
	} else {
		rawURL := strings.TrimSpace(entry.URL)
		parsed, parseErr := url.Parse(rawURL)
		if parseErr != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
			return entry, fmt.Errorf("invalid rule-set URL: must be http(s)")
		}
		urls = []string{rawURL}
	}

	client := m.newHTTPClient(proxyPort)
	defer client.CloseIdleConnections()
	body, err := fetchValidatedRuleSet(ctx, client, urls, format)
	if err != nil {
		return entry, err
	}

	ext := ".srs"
	altExt := ".json"
	if format == "source" {
		ext = ".json"
		altExt = ".srs"
	}
	dest := filepath.Join(m.dataDir, tag+ext)
	if err := userfile.Replace(dest, body); err != nil {
		return entry, err
	}
	// Remove stale alternate format copy so ResolvePaths stays unambiguous.
	_ = os.Remove(filepath.Join(m.dataDir, tag+altExt))

	out := entry
	out.Tag = tag
	if strings.TrimSpace(out.Name) == "" {
		out.Name = tag
	}
	out.SourceType = sourceType
	out.Format = format
	out.FileSizeBytes = int64(len(body))
	out.LastUpdatedMs = time.Now().UnixMilli()
	out.LastError = ""
	out.Ready = true
	return out, nil
}

// RuleSetFileBackup snapshots on-disk .srs/.json files for a single tag with an explicit
// three-state distinction (present / confirmed absent / read error) so a transient read
// failure during backup can never cause RestoreLocalFiles to delete an untouched cache file.
type RuleSetFileBackup struct {
	Tag         string
	HasSrs      bool
	SrsAbsent   bool
	SrsReadErr  error
	SrsData     []byte
	HasJson     bool
	JsonAbsent  bool
	JsonReadErr error
	JsonData    []byte
}

func (b RuleSetFileBackup) Err() error {
	var errs []string
	if b.SrsReadErr != nil {
		errs = append(errs, fmt.Sprintf("%s.srs: %v", b.Tag, b.SrsReadErr))
	}
	if b.JsonReadErr != nil {
		errs = append(errs, fmt.Sprintf("%s.json: %v", b.Tag, b.JsonReadErr))
	}
	if len(errs) > 0 {
		return fmt.Errorf("backup read failed: %s", strings.Join(errs, "; "))
	}
	return nil
}

func (m *RuleSetManager) BackupLocalFiles(tag string) RuleSetFileBackup {
	safeTag, err := ValidateRuleSetTag(tag)
	if err != nil {
		return RuleSetFileBackup{Tag: tag, SrsReadErr: err, JsonReadErr: err}
	}
	bk := RuleSetFileBackup{Tag: safeTag}
	if raw, err := os.ReadFile(filepath.Join(m.dataDir, safeTag+".srs")); err == nil {
		bk.HasSrs = true
		bk.SrsData = raw
	} else if os.IsNotExist(err) {
		bk.SrsAbsent = true
	} else {
		bk.SrsReadErr = err
	}
	if raw, err := os.ReadFile(filepath.Join(m.dataDir, safeTag+".json")); err == nil {
		bk.HasJson = true
		bk.JsonData = raw
	} else if os.IsNotExist(err) {
		bk.JsonAbsent = true
	} else {
		bk.JsonReadErr = err
	}
	return bk
}

func (m *RuleSetManager) RestoreLocalFiles(bk RuleSetFileBackup) error {
	safeTag, err := ValidateRuleSetTag(bk.Tag)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(m.dataDir, 0o755); err != nil {
		return fmt.Errorf("restore rule-set dir: %w", err)
	}
	var errs []string
	srsPath := filepath.Join(m.dataDir, safeTag+".srs")
	jsonPath := filepath.Join(m.dataDir, safeTag+".json")
	restoreOne := func(path string, has, absent bool, readErr error, data []byte) {
		if readErr != nil {
			// Backup could not read this file — never delete or overwrite an untouched original.
			errs = append(errs, fmt.Sprintf("refused to alter %s (backup unreadable: %v)", filepath.Base(path), readErr))
			return
		}
		if has {
			if err := userfile.Replace(path, data); err != nil {
				errs = append(errs, fmt.Sprintf("write %s: %v", filepath.Base(path), err))
			}
		} else if absent {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				errs = append(errs, fmt.Sprintf("remove %s: %v", filepath.Base(path), err))
			}
		}
	}
	restoreOne(srsPath, bk.HasSrs, bk.SrsAbsent, bk.SrsReadErr, bk.SrsData)
	restoreOne(jsonPath, bk.HasJson, bk.JsonAbsent, bk.JsonReadErr, bk.JsonData)
	if len(errs) > 0 {
		return fmt.Errorf("restore rule-set %q failed: %s", safeTag, strings.Join(errs, "; "))
	}
	return nil
}

func (m *RuleSetManager) DeleteLocalFile(tag string) error {
	safeTag, err := ValidateRuleSetTag(tag)
	if err != nil {
		return err
	}
	if IsBundledRuleSetTag(safeTag) {
		return fmt.Errorf("cannot delete bundled rule-set %q", safeTag)
	}
	var errs []string
	for _, ext := range []string{".srs", ".json"} {
		path := filepath.Join(m.dataDir, safeTag+ext)
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			errs = append(errs, fmt.Sprintf("remove %s: %v", filepath.Base(path), err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("delete rule-set %q failed: %s", safeTag, strings.Join(errs, "; "))
	}
	return nil
}

// Only expose the outcome of this run. Do not include source URLs, provider
// responses or errors from an earlier attempt in the RPC result.
type RuleSetUpdate struct {
	Updated      int      `json:"updated"`
	UpdatedTags  []string `json:"updatedTags"`
	FailedTags   []string `json:"failedTags"`
	SkippedTags  []string `json:"skippedTags"`
	RetainedTags []string `json:"retainedTags"`
}

func (m *RuleSetManager) UpdateAll(
	ctx context.Context,
	source string,
	proxyPort int,
	customEntries ...model.RuleSetEntry,
) (RuleSetUpdate, []model.RuleSetEntry, error) {
	out := RuleSetUpdate{UpdatedTags: []string{}, FailedTags: []string{}, SkippedTags: []string{}, RetainedTags: []string{}}
	if err := os.MkdirAll(m.dataDir, 0o755); err != nil {
		return out, nil, err
	}
	update := func(entry model.RuleSetEntry) (model.RuleSetEntry, bool) {
		attempted := ctx.Err() == nil
		if !attempted {
			out.SkippedTags = append(out.SkippedTags, entry.Tag)
		} else {
			res, err := m.DownloadEntry(ctx, entry, source, proxyPort)
			if err == nil {
				out.Updated++
				out.UpdatedTags = append(out.UpdatedTags, entry.Tag)
				return res, true
			}
			out.FailedTags = append(out.FailedTags, entry.Tag)
			entry.LastError = "update_failed"
		}
		if _, ready := m.LocalFileInfo(entry.Tag, entry.Format); ready {
			out.RetainedTags = append(out.RetainedTags, entry.Tag)
		}
		return entry, attempted
	}
	for _, tag := range BundledRuleSetTags {
		update(model.RuleSetEntry{Tag: tag, SourceType: "BUNDLED", Format: "binary"})
	}
	custom := make([]model.RuleSetEntry, 0, len(customEntries))
	for _, entry := range customEntries {
		if !IsBundledRuleSetTag(entry.Tag) {
			if res, attempted := update(entry); attempted {
				custom = append(custom, res)
			}
		}
	}
	return out, custom, nil
}

func (m *RuleSetManager) newHTTPClient(proxyPort int) *http.Client {
	tr := &http.Transport{}
	if proxyPort > 0 {
		if pu, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", proxyPort)); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	return &http.Client{Transport: tr, Timeout: 25 * time.Second}
}

func fetchValidatedRuleSet(ctx context.Context, client *http.Client, urls []string, format string) ([]byte, error) {
	var lastErr error
	for _, u := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "HacBox/0.2.8 sing-box/1.14")
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxRuleSetBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		if len(body) > maxRuleSetBytes {
			lastErr = fmt.Errorf("rule-set exceeds 32 MB limit")
			continue
		}
		if err := validateRuleSetPayload(ctx, format, body); err != nil {
			lastErr = err
			continue
		}
		return body, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("failed to download rule-set")
	}
	return nil, lastErr
}

// ValidateRuleSetPayload decodes and compiles the payload with the exact locked sing-box
// rule-set decoder (common/srs.Read for binary .srs, option.PlainRuleSetCompat for JSON)
// plus headless rule compilation so corrupted or unsupported versions can never poison cache.
func ValidateRuleSetPayload(format string, data []byte) error {
	return validateRuleSetPayload(context.Background(), format, data)
}

func validateRuleSetPayload(ctx context.Context, format string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	rules, err := decodeRuleSet(ctx, format, data)
	if err != nil {
		return err
	}
	for i, r := range rules {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := sbrule.NewHeadlessRule(ctx, r); err != nil {
			return fmt.Errorf("invalid rule-set rule[%d]: %w", i, err)
		}
	}
	return nil
}

// Only large object counts need a token pass. Ignore braces inside
// comments, patterns and strings. Limit nested objects before allocating rules.
func checkRuleSetJSON(ctx context.Context, data []byte) error {
	const maxObjects = 32768 + 1 // document plus rules
	if bytes.Count(data, []byte("{")) <= maxObjects && bytes.Count(data, []byte(",")) < 524288 {
		return nil
	}
	dec := json.NewDecoder(sjson.NewCommentFilter(bytes.NewReader(data)))
	objects := 0
	for tokens := 0; tokens < 1048576; tokens++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("invalid rule-set JSON")
		}
		if tok == json.Delim('{') {
			objects++
			if objects > maxObjects {
				return fmt.Errorf("rule-set JSON contains too many objects")
			}
		}
	}
	return fmt.Errorf("rule-set JSON contains too many values")
}

func isValidSrsFile(path string) bool         { return validRuleFile(path, "binary") }
func isValidJsonRuleSetFile(path string) bool { return validRuleFile(path, "source") }

func validRuleFile(path, format string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 2 || info.Size() > maxRuleSetBytes {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	if after, err := f.Stat(); err != nil || !os.SameFile(info, after) {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxRuleSetBytes+1))
	return err == nil && ValidateRuleSetPayload(format, raw) == nil
}

func decodeRuleSet(ctx context.Context, format string, data []byte) ([]option.HeadlessRule, error) {
	if len(data) == 0 || len(data) > maxRuleSetBytes {
		return nil, fmt.Errorf("invalid rule-set size (%d bytes)", len(data))
	}
	var (
		compat option.PlainRuleSetCompat
		err    error
	)
	if NormalizeRuleSetFormat(format, "") == "source" {
		if err := checkRuleSetJSON(ctx, data); err != nil {
			return nil, err
		}
		compat, err = sjson.UnmarshalExtendedContext[option.PlainRuleSetCompat](ctx, data)
		if err != nil {
			return nil, fmt.Errorf("invalid sing-box JSON rule-set: %w", err)
		}
	} else {
		compat, err = srs.Read(bytes.NewReader(data), false)
		if err != nil {
			return nil, fmt.Errorf("invalid sing-box binary (.srs) rule-set: %w", err)
		}
	}
	plain, err := compat.Upgrade()
	if err != nil {
		return nil, fmt.Errorf("unsupported sing-box rule-set version: %w", err)
	}
	if len(plain.Rules) == 0 {
		return nil, fmt.Errorf("empty sing-box rule-set")
	}

	return plain.Rules, nil
}

// LocalRules reads the managed file already referenced by a compiled rule.
// It never follows a remote URL or an arbitrary path from a custom config.
func (m *RuleSetManager) LocalRules(ctx context.Context, tag, path, format string) ([]option.HeadlessRule, error) {
	name, err := ValidateRuleSetTag(tag)
	if err != nil {
		return nil, err
	}
	ext := ".srs"
	if format == "source" {
		ext = ".json"
	}
	file := filepath.Join(m.dataDir, name+ext)
	if file != path {
		return nil, fmt.Errorf("not a managed rule set")
	}
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxRuleSetBytes {
		return nil, fmt.Errorf("local rule set unavailable")
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return decodeRuleSet(ctx, format, raw)
}
