package cloudsync

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
)

// Some DAV servers disallow creating an existing folder. A positive
// Depth: 0 probe can distinguish that case from a permissions failure.
func TestReviewWebDAVDirectory(t *testing.T) {
	for _, tc := range []struct {
		name      string
		mk, probe int
		tag       string
		want      []string
		success   bool
	}{
		{"existing without PROPFIND", 405, 405, "", []string{"MKCOL", "PUT"}, true},
		{"existing directory", 403, 207, "", []string{"MKCOL", "PROPFIND", "PUT"}, true},
		{"unsupported create", 501, 200, "", []string{"MKCOL", "PROPFIND", "PUT"}, true},
		{"existing file needs no MKCOL", 403, 403, `"old"`, []string{"PUT"}, true},
		{"folder denied", 403, 403, "", []string{"MKCOL", "PROPFIND"}, false},
		{"unauthorized", 401, 207, "", []string{"MKCOL"}, false},
		{"server down", 503, 207, "", []string{"MKCOL"}, false},
		{"redirect", 302, 207, "", []string{"MKCOL"}, false},
		{"invalid version before any request", 201, 207, `W/"old"`, nil, false},
		{"new folder", 201, 404, "", []string{"MKCOL", "PUT"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var calls []string
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				calls = append(calls, r.Method)
				switch r.Method {
				case "MKCOL":
					w.WriteHeader(tc.mk)
				case "PROPFIND":
					if r.Header.Get("Depth") != "0" || r.URL.Path != "/dav/" {
						t.Error("invalid directory probe")
					}
					w.WriteHeader(tc.probe)
				case http.MethodPut:
					create := ""
					if tc.tag == "" {
						create = "*"
					}
					if r.Header.Get("If-Match") != tc.tag || r.Header.Get("If-None-Match") != create {
						t.Error("wrong precondition")
					}
					w.WriteHeader(204)
				default:
					w.WriteHeader(405)
				}
			}))
			defer server.Close()
			cfg := WebDAVConfig{BaseURL: server.URL + "/dav/", FileName: DefaultFileName}
			err := WebDAVUpload(t.Context(), server.Client(), cfg, []byte("{}"), tc.tag)
			mu.Lock()
			defer mu.Unlock()
			if (tc.mk == 401 || tc.probe == 403 && tc.name == "folder denied") && !errors.Is(err, ErrDAVAuth) {
				t.Error("missing WebDAV access error")
			}
			if !reflect.DeepEqual(calls, tc.want) || (err == nil) != tc.success {
				t.Errorf("requests %v, want %v, success %t, err %v", calls, tc.want, tc.success, err)
			}
		})
	}
}

func TestReviewWebDAVDoesNotReuseValidator(t *testing.T) {
	for _, headers := range [][]string{nil, {`"a"`, `"b"`}} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			for _, h := range headers {
				w.Header().Add("ETag", h)
			}
			w.Write([]byte("{}"))
		}))
		cfg := WebDAVConfig{BaseURL: srv.URL + "/dav", FileName: DefaultFileName}
		tag := `"stale"`
		_, err := WebDAVDownload(context.Background(), srv.Client(), cfg, &tag)
		srv.Close()
		if err != nil || tag != "" {
			t.Errorf("stale validator %q, err %v", tag, err)
		}
	}
}

func TestReviewWebDAVFailedProbeCannotCreateBackup(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, r.Method)
		if r.Method == "PROPFIND" {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(405)
	}))
	defer srv.Close()
	cfg := WebDAVConfig{BaseURL: srv.URL + "/dav", FileName: DefaultFileName}
	if err := WebDAVTest(t.Context(), srv.Client(), cfg); err == nil || errors.Is(err, ErrRemoteConflict) {
		t.Errorf("missing directory reported as ready: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(calls, []string{"PROPFIND", "MKCOL", "PROPFIND"}) {
		t.Error(calls)
	}
}
