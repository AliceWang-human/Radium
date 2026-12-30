package dashboard

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBrowserHandoff(t *testing.T) {
	const secret = "sample-dashboard-token"
	const origin = "http://127.0.0.1:19105"
	newTicket := func(ttl time.Duration) *Ticket {
		v, err := open(19105, secret, ttl)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(v.Close)
		return v
	}
	ticket := newTicket(5 * time.Second)
	wire, _ := json.Marshal(ticket)
	if strings.Contains(string(wire), secret) {
		t.Fatal("API token returned by RPC")
	}
	send := func(ticket *Ticket, source, nonce string, success bool) {
		endpoint := "http://127.0.0.1:" + strconv.Itoa(ticket.Handoff) + "/bootstrap"
		req, _ := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(nonce))
		req.Header.Set("Origin", source)
		req.Header.Set("Content-Type", "text/plain;charset=UTF-8")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			if success {
				t.Fatal(err)
			}
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if (resp.StatusCode == 200) != success || strings.Contains(string(b), secret) != success || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("incorrect grant", resp.StatusCode)
		}
		if success && resp.Header.Get("Access-Control-Allow-Origin") != origin {
			t.Fatal("origin mismatch")
		}
	}
	send(ticket, "http://localhost:19105", ticket.Nonce, false)
	send(ticket, origin, "wrong", false)
	send(ticket, origin, ticket.Nonce, true)
	send(ticket, origin, ticket.Nonce, false)
	expired := newTicket(time.Nanosecond)
	send(expired, origin, expired.Nonce, false)
	closed := newTicket(time.Minute)
	closed.Close()
	send(closed, origin, closed.Nonce, false)
}
