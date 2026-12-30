package rpc

import (
	"bufio"
	"bytes"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestAuthFrameKeepsPipelinedImport(t *testing.T) {
	s := &Server{authToken: "fixture"}
	for _, tt := range []struct {
		line string
		ok   bool
	}{
		{`{"method":"auth","params":{"token":"fixture"}}`, true},
		{`{"method":"auth","token":"fixture"}`, true},
		{`{"method":"auth","token":"other"}`, false},
		{`{"method":"state/get","token":"fixture"}`, false},
		{strings.Repeat(" ", authFrameSize), false},
	} {
		a, b := net.Pipe()
		var response bytes.Buffer
		cc := &clientConn{writer: &response}
		input := bufio.NewReaderSize(strings.NewReader(tt.line+"\n"+strings.Repeat("x", authFrameSize*2)+"\n"), authFrameSize)
		ok := s.authenticateLocal(cc, a, input)
		_ = a.Close()
		_ = b.Close()
		if ok != tt.ok || cc.authed != tt.ok {
			t.Errorf("auth: %v", ok)
		}
		if ok {
			line, err := input.ReadString('\n')
			if err != nil || len(line) != authFrameSize*2+1 {
				t.Fatal("lost pipelined request")
			}
		}
	}
}

func TestAuthDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		start := time.Now()
		if (&Server{}).authenticateLocal(&clientConn{}, a, bufio.NewReaderSize(a, authFrameSize)) || time.Since(start) != 5*time.Second {
			t.Error("idle auth did not expire")
		}
	})
}
