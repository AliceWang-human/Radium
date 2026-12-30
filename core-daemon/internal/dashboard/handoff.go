// Package dashboard serves a single page's login on the local machine.
// A page refresh must request a new handoff from Radium.
package dashboard

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"
)

type Ticket struct {
	Port     int    `json:"port"`
	Handoff  int    `json:"handoff"`
	Nonce    string `json:"nonce"`
	listener net.Listener
	closed   atomic.Bool
}

func Open(port int, secret string) (*Ticket, error) {
	return open(port, secret, 30*time.Second)
}

func open(port int, secret string, ttl time.Duration) (*Ticket, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	var random [24]byte
	rand.Read(random[:])
	t := &Ticket{Port: port, Handoff: listener.Addr().(*net.TCPAddr).Port, Nonce: hex.EncodeToString(random[:]), listener: listener}
	origin := "http://127.0.0.1:" + strconv.Itoa(port)
	deadline := time.Now().Add(ttl)
	srv := http.Server{ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, MaxHeaderBytes: 4096}
	srv.SetKeepAlivesEnabled(false)
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost || r.Host != listener.Addr().String() || r.URL.RequestURI() != "/bootstrap" || r.Header.Get("Origin") != origin {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, int64(len(t.Nonce)+1)))
		if err != nil || string(body) != t.Nonce || !time.Now().Before(deadline) || !t.revoke() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(struct {
			Secret string `json:"secret"`
		}{secret})
	})
	time.AfterFunc(ttl, t.Close)
	go func() { _ = srv.Serve(listener) }()
	return t, nil
}

// Close only the listener so a successful exchange can finish its response.
func (t *Ticket) revoke() bool {
	if t == nil || t.closed.Swap(true) {
		return false
	}
	_ = t.listener.Close()
	return true
}
func (t *Ticket) Close() { t.revoke() }
