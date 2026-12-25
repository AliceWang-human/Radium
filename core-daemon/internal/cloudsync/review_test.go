package cloudsync

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestReviewRemotePreconditions(t *testing.T) {
	seen := make(chan string, 4)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "MKCOL":
			w.WriteHeader(405)
		case "GET":
			w.Header().Set("ETag", `"v1"`)
			w.Write([]byte("{}"))
		case "PUT":
			seen <- r.Header.Get("If-Match") + "/" + r.Header.Get("If-None-Match")
			w.WriteHeader(412)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	cfg := WebDAVConfig{BaseURL: srv.URL + "/dav", FileName: DefaultFileName}
	var tag string
	if _, err := WebDAVDownload(ctx, srv.Client(), cfg, &tag); err != nil || tag != `"v1"` {
		t.Fatal(tag, err)
	}
	for _, match := range []string{tag, ""} {
		if err := WebDAVUpload(ctx, srv.Client(), cfg, []byte("{}"), match); !errors.Is(err, ErrRemoteConflict) {
			t.Fatal(err)
		}
	}
	if <-seen != tag+"/" || <-seen != "/*" {
		t.Fatal("missing condition")
	}
	for _, weak := range []string{`W/"v1"`, "*", `"a","b"`} {
		if err := WebDAVUpload(ctx, srv.Client(), cfg, nil, weak); !errors.Is(err, ErrNoValidator) {
			t.Fatal(weak, err)
		}
	}
	if len(seen) != 0 {
		t.Fatal("unconditional write")
	}
}
