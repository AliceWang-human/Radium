package cloudsync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

type WebDAVConfig struct {
	BaseURL  string
	Username string
	Password string
	FileName string
}

func normalizeWebDAVBase(raw string) (string, error) {
	u := strings.TrimSpace(raw)
	if u == "" {
		return "", fmt.Errorf("WebDAV URL is required")
	}
	if !strings.HasPrefix(strings.ToLower(u), "http://") && !strings.HasPrefix(strings.ToLower(u), "https://") {
		u = "https://" + u
	}
	parsed, err := url.Parse(u)
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("invalid WebDAV URL")
	}
	return strings.TrimRight(u, "/"), nil
}

// Never put embedded credentials, query parameters or fragments in a Mac
// settings snapshot. WebDAV must authenticate only to the configured HTTPS origin.
func PublicMacWebDAVURL(raw string) string {
	if strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "?#\\\r\n\t ") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		strings.HasSuffix(strings.ToLower(strings.TrimRight(u.Path, "/")), ".json") {
		return ""
	}
	return raw
}

func webdavFileURL(cfg WebDAVConfig) (baseURL string, fileURL string, err error) {
	base, err := normalizeWebDAVBase(cfg.BaseURL)
	if err != nil {
		return "", "", err
	}
	name := strings.TrimSpace(cfg.FileName)
	if name == "" {
		name = DefaultFileName
	}
	if runtime.GOOS == "darwin" {
		// A pasted full URL normally overrides FileName. Require a directory
		// and a separate lab namespace before any WebDAV request, even MKCOL.
		if PublicMacWebDAVURL(cfg.BaseURL) == "" {
			return "", "", fmt.Errorf("%s requires a WebDAV directory URL without a file, query or fragment", model.MacProductName)
		}
		if !strings.HasPrefix(name, model.MacSyncPrefix) || !strings.HasSuffix(name, ".json") || strings.ContainsAny(name, "/\\%") {
			return "", "", fmt.Errorf("use a separate %s*.json file for %s", model.MacSyncPrefix, model.MacProductName)
		}
	}
	name = strings.TrimLeft(name, "/")
	// If user already pasted full .json file URL, treat parent as dir
	if strings.HasSuffix(strings.ToLower(base), ".json") {
		idx := strings.LastIndex(base, "/")
		if idx > 8 {
			return base[:idx], base, nil
		}
	}
	return base, base + "/" + url.PathEscape(name), nil
}

func applyWebDAVAuth(req *http.Request, cfg WebDAVConfig) {
	req.Header.Set("User-Agent", "HacBox-CloudSync/1.0")
	if strings.TrimSpace(cfg.Username) != "" || cfg.Password != "" {
		req.SetBasicAuth(strings.TrimSpace(cfg.Username), cfg.Password)
	}
}

func ensureWebDAVDir(ctx context.Context, client *http.Client, cfg WebDAVConfig, baseURL string) error {
	req, err := http.NewRequestWithContext(ctx, "MKCOL", baseURL+"/", nil)
	if err != nil {
		return err
	}
	applyWebDAVAuth(req, cfg)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	// 201 Created, 200 OK, 204 No Content, 405 Method Not Allowed (already exists), 301/302/409 (some servers)
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("WebDAV authentication failed (HTTP %d)", resp.StatusCode)
	}
	return nil
}

func WebDAVTest(ctx context.Context, client *http.Client, cfg WebDAVConfig) error {
	baseURL, _, err := webdavFileURL(cfg)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "PROPFIND", baseURL+"/", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Depth", "0")
	applyWebDAVAuth(req, cfg)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8192))

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("WebDAV authentication failed (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode == http.StatusNotFound {
		// Directory does not exist yet — try creating it via MKCOL
		mkReq, err := http.NewRequestWithContext(ctx, "MKCOL", baseURL+"/", nil)
		if err != nil {
			return err
		}
		applyWebDAVAuth(mkReq, cfg)
		mkResp, err := client.Do(mkReq)
		if err != nil {
			return err
		}
		defer mkResp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(mkResp.Body, 4096))
		if mkResp.StatusCode >= 200 && mkResp.StatusCode < 300 || mkResp.StatusCode == http.StatusMethodNotAllowed {
			return nil
		}
		return fmt.Errorf("WebDAV directory not found and MKCOL failed (HTTP %d)", mkResp.StatusCode)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 || resp.StatusCode == 207 {
		return nil
	}
	return fmt.Errorf("WebDAV server returned HTTP %d", resp.StatusCode)
}

var ErrRemoteConflict = errors.New("sync_remote_conflict")
var ErrNoValidator = errors.New("sync_no_etag")

func StrongETag(tag string) bool {
	if len(tag) < 2 || tag[0] != '"' || tag[len(tag)-1] != '"' {
		return false
	}
	for i := 1; i < len(tag)-1; i++ {
		if tag[i] < 0x21 || tag[i] == '"' || tag[i] == 0x7f {
			return false
		}
	}
	return true
}

func WebDAVDownload(ctx context.Context, client *http.Client, cfg WebDAVConfig, validator ...*string) ([]byte, error) {
	_, fileURL, err := webdavFileURL(cfg)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fileURL, nil)
	if err != nil {
		return nil, err
	}
	applyWebDAVAuth(req, cfg)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrRemoteNotFound
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("WebDAV authentication failed (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("WebDAV download failed (HTTP %d)", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (32<<20)+1))
	if len(raw) > 32<<20 {
		return nil, fmt.Errorf("WebDAV document too large")
	}
	if err == nil && len(validator) > 0 && len(resp.Header.Values("ETag")) == 1 {
		*validator[0] = strings.TrimSpace(resp.Header.Get("ETag"))
	}
	return raw, err
}

func WebDAVUpload(ctx context.Context, client *http.Client, cfg WebDAVConfig, data []byte, match ...string) error {
	baseURL, fileURL, err := webdavFileURL(cfg)
	if err != nil {
		return err
	}
	if err := ensureWebDAVDir(ctx, client, cfg, baseURL); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, fileURL, bytes.NewReader(data))
	if err != nil {
		return err
	}
	if len(match) == 0 || match[0] == "" {
		req.Header.Set("If-None-Match", "*")
	} else {
		if !StrongETag(match[0]) {
			return ErrNoValidator
		}
		req.Header.Set("If-Match", match[0])
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	applyWebDAVAuth(req, cfg)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("WebDAV authentication failed (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if resp.StatusCode == http.StatusPreconditionFailed || resp.StatusCode == http.StatusConflict {
			return ErrRemoteConflict
		}
		return fmt.Errorf("WebDAV upload failed (HTTP %d)", resp.StatusCode)
	}
	return nil
}
