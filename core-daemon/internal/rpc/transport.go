package rpc

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
	Token   string          `json:"token,omitempty"`
}

type Response struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id,omitempty"`
	Result  any       `json:"result,omitempty"`
	Error   *RPCError `json:"error,omitempty"`
}

type Notification struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type RPCError struct {
	Code    int          `json:"code"`
	Message string       `json:"message"`
	Data    *publicIssue `json:"data,omitempty"`
}

const (
	clientNotifyQueueCap   = 64
	clientWriteTimeout     = 2 * time.Second
	statusFlushGraceWindow = 5 * time.Millisecond
)

type outboundFrame struct {
	raw      []byte
	critical bool
	flushed  chan struct{}
}

type clientConn struct {
	// Only the original stdio owner may hand off the core. An installed
	// system service never exposes these lifecycle operations.
	prepareBackground func() error
	cancelBackground  func()
	exitBackground    func()

	mu        sync.Mutex
	writer    io.Writer
	closer    io.Closer
	broken    bool
	authed    bool
	logStream atomic.Bool
	muted     atomic.Bool

	stalled   atomic.Bool
	queueMu   sync.Mutex
	queue     []outboundFrame
	notifySig chan struct{}
	closedCh  chan struct{}
	closed    bool
	drainerOn sync.Once
	closeOnce sync.Once
}

func (c *clientConn) writeRaw(raw []byte, notification bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.broken {
		return io.ErrClosedPipe
	}
	if c.writer == nil || (notification && c.muted.Load()) {
		return nil
	}
	if conn, ok := c.closer.(net.Conn); ok {
		_ = conn.SetWriteDeadline(time.Now().Add(clientWriteTimeout))
		defer func() { _ = conn.SetWriteDeadline(time.Time{}) }()
	}
	n, err := c.writer.Write(raw)
	if err == nil && n != len(raw) {
		err = io.ErrShortWrite
	}
	if err != nil {
		// Any failed or partial write permanently desynchronizes a line-delimited JSON stream;
		// fail closed, sever the transport, and terminate async draining before releasing c.mu.
		c.broken = true
		c.stalled.Store(true)
		if c.closer != nil {
			_ = c.closer.Close()
		}
		c.closeAsync()
		return err
	}
	return nil
}

func (c *clientConn) send(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return c.writeRaw(raw, false)
}

func (c *clientConn) closeAsync() {
	c.closeOnce.Do(func() {
		c.queueMu.Lock()
		c.closed = true
		for i := range c.queue {
			if c.queue[i].flushed != nil {
				close(c.queue[i].flushed)
			}
		}
		c.queue = nil
		ch := c.closedCh
		c.queueMu.Unlock()
		if ch != nil {
			close(ch)
		}
	})
}

func (c *clientConn) enqueueNotification(raw []byte, critical bool, serverStop <-chan struct{}, wantFlush bool) <-chan struct{} {
	if c.writer == nil || c.muted.Load() {
		return nil
	}
	c.queueMu.Lock()
	if c.closed {
		c.queueMu.Unlock()
		return nil
	}
	if c.notifySig == nil {
		c.notifySig = make(chan struct{}, 1)
	}
	if c.closedCh == nil {
		c.closedCh = make(chan struct{})
	}
	if len(c.queue) >= clientNotifyQueueCap {
		if !critical {
			c.queueMu.Unlock()
			return nil
		}
		// Evict the oldest non-critical frame first; fall back to oldest critical frame so latest status wins.
		evictIdx := 0
		for i := range c.queue {
			if !c.queue[i].critical {
				evictIdx = i
				break
			}
		}
		if c.queue[evictIdx].flushed != nil {
			close(c.queue[evictIdx].flushed)
		}
		copy(c.queue[evictIdx:], c.queue[evictIdx+1:])
		c.queue[len(c.queue)-1] = outboundFrame{}
		c.queue = c.queue[:len(c.queue)-1]
	}
	var flushed chan struct{}
	if wantFlush && !c.stalled.Load() {
		flushed = make(chan struct{})
	}
	c.queue = append(c.queue, outboundFrame{
		raw:      raw,
		critical: critical,
		flushed:  flushed,
	})
	sig := c.notifySig
	c.queueMu.Unlock()

	c.drainerOn.Do(func() {
		go c.drainLoop(serverStop)
	})
	select {
	case sig <- struct{}{}:
	default:
	}
	return flushed
}

func (c *clientConn) drainLoop(serverStop <-chan struct{}) {
	for {
		c.queueMu.Lock()
		if c.closed {
			for i := range c.queue {
				if c.queue[i].flushed != nil {
					close(c.queue[i].flushed)
				}
			}
			c.queue = nil
			c.queueMu.Unlock()
			return
		}
		if len(c.queue) == 0 {
			sig := c.notifySig
			closedCh := c.closedCh
			c.queueMu.Unlock()
			select {
			case <-sig:
				continue
			case <-closedCh:
				return
			case <-serverStop:
				c.closeAsync()
				return
			}
		}
		frame := c.queue[0]
		c.queue[0] = outboundFrame{}
		c.queue = c.queue[1:]
		if len(c.queue) == 0 {
			c.queue = nil
		}
		c.queueMu.Unlock()

		err := c.writeRaw(frame.raw, true)
		if frame.flushed != nil {
			close(frame.flushed)
		}
		if err != nil {
			c.stalled.Store(true)
			if c.closer != nil {
				_ = c.closer.Close()
			}
			c.closeAsync()
			return
		}
		c.stalled.Store(false)
	}
}

func (s *Server) ServeStdio(r io.Reader, w io.Writer) error {
	// Reserve the authenticated loopback endpoint before acknowledging the
	// handoff. Only start accepting clients once all stdio RPCs have drained.
	var listener net.Listener
	path := filepath.Join(s.dataDir, "background-endpoint.json")
	cc := &clientConn{writer: w, authed: true}
	cc.prepareBackground = func() error {
		if listener != nil {
			return nil
		}
		s.opMu.Lock()
		running := s.state == model.StateRunning
		s.opMu.Unlock()
		if !running {
			return errors.New("background mode requires a running core")
		}
		var err error
		listener, err = s.openEndpoint(path)
		if err == nil {
			s.muteNotifications(cc, true)
		}
		return err
	}
	cc.cancelBackground = func() {
		if listener != nil {
			s.closeEndpoint()
			listener = nil
			s.muteNotifications(cc, false)
		}
	}
	defer cc.cancelBackground()
	s.addClient(cc)
	err := s.serveStream(cc, r)
	s.removeClient(cc)
	if listener == nil {
		return err
	}
	return s.serveListener(listener, nil, true)
}

func (s *Server) ServeTCPService(stopCh <-chan struct{}) error {
	path := filepath.Join(s.dataDir, "service-endpoint.json")
	listener, err := s.openEndpoint(path)
	if err != nil {
		return err
	}
	defer s.closeEndpoint()
	return s.serveListener(listener, stopCh, false)
}

func (s *Server) serveListener(ln net.Listener, stopCh <-chan struct{}, background bool) error {
	s.clientsMu.Lock()
	s.requireAuth = true
	s.clientsMu.Unlock()

	if stopCh != nil {
		go func() {
			select {
			case <-stopCh:
				s.Shutdown()
			case <-s.stopCh:
			}
		}()
	}

	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			select {
			case <-stopCh:
				return nil
			case <-s.stopCh:
				return nil
			default:
				return err
			}
		}
		go func(c net.Conn) {
			defer c.Close()
			cc := &clientConn{writer: c, closer: c, authed: false}
			if background {
				cc.exitBackground = s.Shutdown
			}
			s.addClient(cc)
			defer s.removeClient(cc)
			_ = s.serveStream(cc, c)
		}(conn)
	}
}

func (s *Server) cancelBackgroundProxy() {
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()
	if s.proxyCancel != nil {
		s.proxyCancel()
		s.proxyCancel = nil
	}
}

func (s *Server) addClient(c *clientConn) {
	s.clientsMu.Lock()
	s.clients[c] = struct{}{}
	s.clientsMu.Unlock()
}

func (s *Server) removeClient(c *clientConn) {
	s.clientsMu.Lock()
	delete(s.clients, c)
	s.syncLogStreamGateLocked()
	s.clientsMu.Unlock()
	c.closeAsync()
}

func (s *Server) setClientLogStream(c *clientConn, enabled bool) {
	s.clientsMu.Lock()
	c.logStream.Store(enabled)
	s.syncLogStreamGateLocked()
	s.clientsMu.Unlock()
}

func (s *Server) muteNotifications(c *clientConn, muted bool) {
	s.clientsMu.Lock()
	c.muted.Store(muted)
	s.syncLogStreamGateLocked()
	s.clientsMu.Unlock()
}

func (s *Server) syncLogStreamGateLocked() {
	anySubscribed := false
	for c := range s.clients {
		if (!s.requireAuth || c.authed) && c.logStream.Load() && !c.muted.Load() {
			anySubscribed = true
			break
		}
	}
	s.engine.LogHub().SetStreamEnabled(anySubscribed)
}

func marshalNotificationFrame(method string, params any) ([]byte, error) {
	raw, err := json.Marshal(Notification{JSONRPC: "2.0", Method: method, Params: params})
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func (s *Server) broadcastLog(entry model.CoreLogEntry) {
	raw, err := marshalNotificationFrame("event/log", entry)
	if err != nil {
		return
	}
	s.clientsMu.RLock()
	var targets []*clientConn
	for c := range s.clients {
		if (!s.requireAuth || c.authed) && c.logStream.Load() && !c.muted.Load() {
			targets = append(targets, c)
		}
	}
	s.clientsMu.RUnlock()
	for _, c := range targets {
		c.enqueueNotification(raw, false, s.stopCh, false)
	}
}

func (s *Server) broadcast(method string, params any) {
	raw, err := marshalNotificationFrame(method, params)
	if err != nil {
		return
	}
	critical := method == "event/coreState" || method == "event/stateSync" || method == "event/networkResumed"
	s.clientsMu.RLock()
	targets := make([]*clientConn, 0, len(s.clients))
	for c := range s.clients {
		if !s.requireAuth || c.authed {
			targets = append(targets, c)
		}
	}
	s.clientsMu.RUnlock()

	for _, c := range targets {
		c.enqueueNotification(raw, critical, s.stopCh, false)
	}
}

func (s *Server) serveStream(cc *clientConn, r io.Reader) error {
	scanner := bufio.NewScanner(r)
	limit := 16 << 20
	if runtime.GOOS == "darwin" {
		// Up to 32 MiB of JSON in a JSON string, including escaping and the RPC header.
		limit = 65 << 20
	}
	scanner.Buffer(make([]byte, 64*1024), limit)
	var wg sync.WaitGroup
	defer s.operations.Release(cc)
	defer wg.Wait()
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req Request
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			_ = cc.send(Response{JSONRPC: "2.0", Error: &RPCError{Code: -32700, Message: "parse error"}})
			continue
		}
		if req.Method == "core/probeStatus" {
			var p struct {
				Token string `json:"token"`
			}
			_ = json.Unmarshal(req.Params, &p)
			if !s.requireAuth || p.Token == s.authToken || req.Token == s.authToken {
				// Read-only status probe for login/startup stale-proxy recovery:
				// never authenticates the client or cancels detached wake workers.
				_ = cc.send(Response{JSONRPC: "2.0", ID: req.ID, Result: s.probeStatusSnapshot()})
				continue
			}
			_ = cc.send(Response{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: -32001, Message: "unauthorized"}})
			if cc.closer != nil {
				_ = cc.closer.Close()
			}
			return fmt.Errorf("unauthorized client")
		}
		if s.requireAuth && !cc.authed {
			if req.Method == "auth" {
				var p struct {
					Token string `json:"token"`
				}
				_ = json.Unmarshal(req.Params, &p)
				if p.Token == s.authToken || req.Token == s.authToken {
					s.clientsMu.Lock()
					cc.authed = true
					s.clientsMu.Unlock()
					s.cancelBackgroundProxy()
					_ = cc.send(Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
						"ok":         true,
						"background": cc.exitBackground != nil,
						"pid":        os.Getpid(),
					}})
					continue
				}
			}
			_ = cc.send(Response{JSONRPC: "2.0", ID: req.ID, Error: &RPCError{Code: -32001, Message: "unauthorized"}})
			if cc.closer != nil {
				_ = cc.closer.Close()
			}
			return fmt.Errorf("unauthorized client")
		}

		if req.Method == "core/prepareBackground" && cc.prepareBackground != nil {
			wg.Wait()
			resp := Response{JSONRPC: "2.0", ID: req.ID, Result: true}
			if err := cc.prepareBackground(); err != nil {
				resp.Result = nil
				resp.Error = &RPCError{Code: -32000, Message: "cannot prepare background endpoint"}
			}
			if err := cc.send(resp); err != nil {
				cc.cancelBackground()
				return err
			}
			continue
		}
		if req.Method == "core/cancelBackground" && cc.cancelBackground != nil {
			cc.cancelBackground()
			_ = cc.send(Response{JSONRPC: "2.0", ID: req.ID, Result: true})
			continue
		}
		if req.Method == "core/exitBackground" && cc.exitBackground != nil {
			if model.IsMacRelease() {
				s.beginMacStop()
			}
			wg.Wait()
			// Acknowledge a user-initiated quit only once the listener is safe to close.
			if model.IsMacRelease() {
				if err := s.finishMacStop(); err != nil {
					if sendErr := cc.send(Response{JSONRPC: "2.0", ID: req.ID, Error: rpcFailure(err)}); sendErr != nil {
						return sendErr
					}
					continue
				}
			}
			_ = cc.send(Response{JSONRPC: "2.0", ID: req.ID, Result: true})
			cc.exitBackground()
			return nil
		}
		if req.Method == "logs/setStream" {
			// Handle synchronously inside the stream reader loop to preserve strict FIFO ordering
			// across rapid toggle sequences (e.g. React StrictMode mount/unmount/remount).
			var p struct {
				Enabled bool `json:"enabled"`
			}
			_ = json.Unmarshal(req.Params, &p)
			s.setClientLogStream(cc, p.Enabled)
			_ = cc.send(Response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"enabled": p.Enabled}})
			continue
		}

		// Commit stop intent in authenticated wire order, not goroutine order.
		dispatch := s.scheduleRequest(cc, req)
		wg.Add(1)
		go func(rq Request) {
			defer wg.Done()
			res, err := dispatch()
			resp := Response{JSONRPC: "2.0", ID: rq.ID}
			if err != nil {
				resp.Error = rpcFailure(err)
			} else {
				resp.Result = res
			}
			_ = cc.send(resp)
		}(req)
	}
	return scanner.Err()
}
