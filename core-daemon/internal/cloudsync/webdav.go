package cloudsync

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"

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

// Directory requests use the same authentication, body limit and status
// handling for both the connection test and the first conditional upload.
func directoryStatus(ctx context.Context, client *http.Client, cfg WebDAVConfig, baseURL, method string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, method, baseURL+"/", nil)
	if err != nil {
		return 0, err
	}
	if method == "PROPFIND" {
		req.Header.Set("Depth", "0")
	}
	applyWebDAVAuth(req, cfg)
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8192))
	return resp.StatusCode, nil
}

func checkWebDAVDir(ctx context.Context, client *http.Client, cfg WebDAVConfig, baseURL string) error {
	status, err := directoryStatus(ctx, client, cfg, baseURL, "PROPFIND")
	if err != nil {
		return err
	}
	switch status {
	case http.StatusOK, http.StatusMultiStatus, http.StatusNoContent:
		return nil
	case http.StatusNotFound:
		return ErrRemoteNotFound
	}
	return davError("directory check", status)
}

func ensureWebDAVDir(ctx context.Context, client *http.Client, cfg WebDAVConfig, baseURL string, missing bool) error {
	status, err := directoryStatus(ctx, client, cfg, baseURL, "MKCOL")
	if err != nil {
		return err
	}
	switch status {
	case http.StatusCreated, http.StatusOK, http.StatusNoContent:
		return nil
	case http.StatusMethodNotAllowed:
		// An existing collection normally returns 405. A conditional PUT
		// can verify that on servers without PROPFIND. A connection test
		// which already saw 404 has no PUT, so it must confirm creation.
		if !missing {
			return nil
		}
		fallthrough
	case http.StatusForbidden, http.StatusNotImplemented:
		// MKCOL may be disabled even though an existing collection is writable.
		// Verify it without requesting a directory listing. Never treat an
		// indeterminate or rejected probe as permission to upload.
		return checkWebDAVDir(ctx, client, cfg, baseURL)
	}
	return davError("directory creation", status)
}

func WebDAVTest(ctx context.Context, client *http.Client, cfg WebDAVConfig) error {
	baseURL, _, err := webdavFileURL(cfg)
	if err != nil {
		return err
	}
	if err = checkWebDAVDir(ctx, client, cfg, baseURL); errors.Is(err, ErrRemoteNotFound) {
		return ensureWebDAVDir(ctx, client, cfg, baseURL, true)
	}
	return err
}

var ErrDAVAuth = errors.New("sync_auth_failed")
var ErrDocumentTooLarge = errors.New("backup_too_large")

func davError(operation string, status int) error {
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return fmt.Errorf("%w (HTTP %d)", ErrDAVAuth, status)
	}
	return fmt.Errorf("WebDAV %s failed (HTTP %d)", operation, status)
}

// This sentinel deliberately does not wrap a transport error. If PUT reached
// an established connection, a fallback must not send it a second time.
var ErrUploadUnconfirmed = errors.New("sync_upload_unconfirmed")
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
	var tag *string
	if len(validator) > 0 {
		tag = validator[0]
		if tag != nil {
			*tag = ""
		}
	}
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
	if resp.StatusCode != http.StatusOK {
		return nil, davError("download", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (32<<20)+1))
	if len(raw) > 32<<20 {
		return nil, ErrDocumentTooLarge
	}
	if err == nil && tag != nil && len(resp.Header.Values("ETag")) == 1 {
		*tag = strings.TrimSpace(resp.Header.Get("ETag"))
	}
	return raw, err
}

func WebDAVUpload(ctx context.Context, client *http.Client, cfg WebDAVConfig, data []byte, match ...string) error {
	baseURL, fileURL, err := webdavFileURL(cfg)
	if err != nil {
		return err
	}
	// A strong validator belongs to a file we just read. Recreating its
	// directory on every update fails on servers which forbid MKCOL there.
	create := len(match) == 0 || match[0] == ""
	if create {
		if err := ensureWebDAVDir(ctx, client, cfg, baseURL, false); err != nil {
			return err
		}
	} else if !StrongETag(match[0]) {
		return ErrNoValidator
	}
	var connected atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected.Store(true) }})
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, fileURL, bytes.NewReader(data))
	if err != nil {
		return err
	}
	if create {
		req.Header.Set("If-None-Match", "*")
	} else {
		req.Header.Set("If-Match", match[0])
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	applyWebDAVAuth(req, cfg)
	resp, err := client.Do(req)
	if err != nil {
		if connected.Load() {
			return ErrUploadUnconfirmed
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		return nil
	case http.StatusPreconditionFailed, http.StatusConflict:
		return ErrRemoteConflict
	default:
		return davError("upload", resp.StatusCode)
	}
}
