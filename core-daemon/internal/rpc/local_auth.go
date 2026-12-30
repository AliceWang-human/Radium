package rpc

import (
	"bufio"
	"crypto/subtle"
	"encoding/json"
	"net"
	"os"
	"time"
)

const authFrameSize = 4096

func (s *Server) validToken(req Request) bool {
	var params struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(req.Params, &params)
	expected := []byte(s.authToken)
	return len(expected) != 0 && (subtle.ConstantTimeCompare(expected, []byte(params.Token))|subtle.ConstantTimeCompare(expected, []byte(req.Token))) == 1
}

// Only the loopback listener calls this. Stdio is an inherited, already
// authenticated channel. Keep buffered data for the first real request.
func (s *Server) authenticateLocal(cc *clientConn, conn net.Conn, r *bufio.Reader) bool {
	if conn.SetReadDeadline(time.Now().Add(5*time.Second)) != nil {
		return false
	}
	line, err := r.ReadSlice('\n')
	if err != nil {
		return false
	}
	var req Request
	decodeErr := json.Unmarshal(line, &req)
	allowed := req.Method == "auth" || req.Method == "core/probeStatus"
	if decodeErr != nil || !allowed || !s.validToken(req) {
		_ = cc.send(Response{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: -32001, Message: "unauthorized"}})
		return false
	}
	if req.Method == "core/probeStatus" {
		// A read-only probe never takes over a detached session.
		_ = cc.send(Response{JSONRPC: "2.0", ID: req.ID, Result: s.probeStatusSnapshot()})
		return false
	}
	if conn.SetReadDeadline(time.Time{}) != nil {
		return false
	}
	if err := cc.send(Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"ok": true, "background": cc.exitBackground != nil, "pid": os.Getpid()}}); err != nil {
		return false
	}
	cc.authed = true
	s.cancelBackgroundProxy()
	return true
}
