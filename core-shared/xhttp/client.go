package xhttp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/baderror"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/net/http2"
)

var _ adapter.V2RayMultiplexClientTransport = (*Client)(nil)

type connTracker struct {
	mu     sync.Mutex
	closed bool
	conns  map[*trackedConn]struct{}
}

func newConnTracker() *connTracker {
	return &connTracker{conns: make(map[*trackedConn]struct{})}
}

func (t *connTracker) track(raw net.Conn) (net.Conn, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		_ = raw.Close()
		return nil, net.ErrClosed
	}
	tc := &trackedConn{Conn: raw, tracker: t}
	t.conns[tc] = struct{}{}
	t.mu.Unlock()
	return tc, nil
}

func (t *connTracker) closeAll(permanent bool) {
	t.mu.Lock()
	if permanent {
		t.closed = true
	}
	conns := make([]*trackedConn, 0, len(t.conns))
	for c := range t.conns {
		conns = append(conns, c)
	}
	clear(t.conns)
	t.mu.Unlock()
	for _, c := range conns {
		_ = c.Conn.Close()
	}
}

type trackedConn struct {
	net.Conn
	tracker   *connTracker
	closeOnce sync.Once
}

func (c *trackedConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.tracker.mu.Lock()
		delete(c.tracker.conns, c)
		c.tracker.mu.Unlock()
		err = c.Conn.Close()
	})
	return err
}

func (c *trackedConn) Upstream() any {
	return c.Conn
}

type trackingDialer struct {
	N.Dialer
	tracker *connTracker
}

func (d *trackingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	return d.tracker.track(conn)
}

type clientTransport struct {
	closeOnce             sync.Once
	maxStreams            int
	reuse, requests       int
	maxReuse, maxRequests int
	expires               time.Time
	rt                    http.RoundTripper
	closeIdle             func()
	closeAll              func() error
	mu                    sync.Mutex
	activeStreams         int
	retired               bool
}

func (t *clientTransport) release(closeIdle bool) {
	t.mu.Lock()
	if t.activeStreams > 0 {
		t.activeStreams--
	}
	if !t.retired && t.activeStreams == 0 && t.exhausted() {
		t.retired = true
	}
	shouldRetireClose := t.retired && t.activeStreams == 0
	shouldIdleClose := !t.retired && t.activeStreams == 0 && closeIdle
	if shouldIdleClose && t.closeIdle != nil {
		t.closeIdle()
	}
	t.mu.Unlock()
	if shouldRetireClose {
		_ = t.shutdown()
	}
}

func (t *clientTransport) closeIdleIfUnused() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.retired && t.activeStreams == 0 && t.closeIdle != nil {
		t.closeIdle()
	}
}

func (t *clientTransport) retire() error {
	t.mu.Lock()
	t.retired = true
	t.mu.Unlock()
	return t.shutdown()
}

func (t *clientTransport) shutdown() (err error) {
	if t.closeAll != nil {
		t.closeOnce.Do(func() { err = t.closeAll() })
	}
	return err
}

type Client struct {
	ctx            context.Context
	dialer         N.Dialer
	serverAddr     M.Socksaddr
	options        Options
	tlsConfig      tls.Config
	hasReality     bool
	httpVer        string
	baseURL        url.URL
	newTransport   func() (*clientTransport, error)
	download       *Client
	pool           []*clientTransport
	maxConnections int
	trMu           sync.Mutex
	closed         bool
	closeIdle      atomic.Bool
}

func decideHTTPVersion(tlsConfig tls.Config, hasReality bool) string {
	if tlsConfig == nil {
		return "1.1"
	}
	alpn := tlsConfig.NextProtos()
	if len(alpn) == 0 {
		return "2"
	}
	var hasH2, hasH3, hasH1 bool
	for _, proto := range alpn {
		switch strings.ToLower(strings.TrimSpace(proto)) {
		case "h2":
			hasH2 = true
		case "h3":
			hasH3 = true
		case "http/1.1":
			hasH1 = true
		}
	}
	if !hasReality && hasH3 && !hasH2 && !hasH1 {
		return "3"
	}
	if !hasH2 && (hasH1 || len(alpn) > 0) {
		return "1.1"
	}
	return "2"
}

func NewClient(ctx context.Context, dialer N.Dialer, server M.Socksaddr, options Options, config tls.Config, reality bool) (*Client, error) {
	return newTransportClient(ctx, log.NewNOPFactory().Logger(), dialer, server, options, config, reality)
}

func newClient(
	ctx context.Context,
	dialer N.Dialer,
	serverAddr M.Socksaddr,
	options Options,
	tlsConfig tls.Config,
	hasReality bool,
) (*Client, error) {
	if options.Download != nil && options.NormalizedMode(hasReality) == ModeStreamOne {
		return nil, E.New("downloadSettings requires packet-up or stream-up")
	}
	if err := options.Xmux.validate(); err != nil {
		return nil, err
	}
	httpVer := decideHTTPVersion(tlsConfig, hasReality)

	var newTransport func() (*clientTransport, error)
	switch httpVer {
	case "3":
		if tlsConfig != nil {
			tlsConfig.SetNextProtos([]string{"h3"})
		}
		newTransport = func() (*clientTransport, error) {
			rt, idleFn, closeFn := buildHTTP3Transport(dialer, serverAddr, tlsConfig, options.Xmux.keepAlive(0))
			if rt == nil {
				return nil, E.New("xhttp HTTP/3 requires with_quic build tag")
			}
			return &clientTransport{rt: rt, closeIdle: idleFn, closeAll: closeFn}, nil
		}
	case "2":
		if tlsConfig != nil {
			tlsConfig.SetNextProtos([]string{http2.NextProtoTLS})
		}
		newTransport = func() (*clientTransport, error) {
			tracker := newConnTracker()
			tlsDialer := tls.NewDialer(&trackingDialer{Dialer: dialer, tracker: tracker}, tlsConfig)
			h2 := &http2.Transport{
				ReadIdleTimeout:    options.Xmux.keepAlive(15 * time.Second),
				PingTimeout:        5 * time.Second,
				DisableCompression: true,
				DialTLSContext: func(dialCtx context.Context, _, _ string, _ *tls.STDConfig) (net.Conn, error) {
					conn, err := tlsDialer.DialTLSContext(adapter.ContextForMultiplexSession(dialCtx), serverAddr)
					if err != nil {
						return nil, err
					}
					if negotiated := conn.ConnectionState().NegotiatedProtocol; negotiated != "" && negotiated != http2.NextProtoTLS {
						_ = conn.Close()
						return nil, E.New("xhttp h2: server negotiated ALPN ", negotiated, " instead of h2")
					}
					return conn, nil
				},
			}
			return &clientTransport{
				rt: h2,
				closeIdle: func() {
					h2.CloseIdleConnections()
					tracker.closeAll(false)
				},
				closeAll: func() error {
					h2.CloseIdleConnections()
					tracker.closeAll(true)
					return nil
				},
			}, nil
		}
	default:
		if tlsConfig != nil {
			tlsConfig.SetNextProtos([]string{"http/1.1"})
		}
		newTransport = func() (*clientTransport, error) {
			tracker := newConnTracker()
			td := &trackingDialer{Dialer: dialer, tracker: tracker}
			var tlsDialer tls.Dialer
			if tlsConfig != nil {
				tlsDialer = tls.NewDialer(td, tlsConfig)
			}
			h1 := &http.Transport{
				DisableKeepAlives:  true,
				DisableCompression: true,
				DialContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
					return td.DialContext(dialCtx, N.NetworkTCP, serverAddr)
				},
				DialTLSContext: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
					if tlsDialer == nil {
						return td.DialContext(dialCtx, N.NetworkTCP, serverAddr)
					}
					return tlsDialer.DialTLSContext(dialCtx, serverAddr)
				},
			}
			return &clientTransport{
				rt: h1,
				closeIdle: func() {
					h1.CloseIdleConnections()
					tracker.closeAll(false)
				},
				closeAll: func() error {
					h1.CloseIdleConnections()
					tracker.closeAll(true)
					return nil
				},
			}, nil
		}
	}
	initTr, err := newTransport()
	if err != nil {
		return nil, err
	}

	scheme := "http"
	if tlsConfig != nil {
		scheme = "https"
	}
	host := strings.TrimSpace(options.Host)
	if host == "" && tlsConfig != nil {
		host = strings.TrimSpace(tlsConfig.ServerName())
	}
	if host == "" {
		host = serverAddr.AddrString()
		if (scheme == "http" && serverAddr.Port != 80) || (scheme == "https" && serverAddr.Port != 443) {
			host = serverAddr.String()
		}
	}

	baseURL := url.URL{
		Scheme:   scheme,
		Host:     host,
		Path:     options.NormalizedPath(),
		RawQuery: options.NormalizedQuery(),
	}

	client := &Client{
		ctx:          ctx,
		dialer:       dialer,
		serverAddr:   serverAddr,
		options:      options,
		tlsConfig:    tlsConfig,
		hasReality:   hasReality,
		httpVer:      httpVer,
		baseURL:      baseURL,
		newTransport: newTransport,
	}
	if options.Xmux != nil {
		client.maxConnections = options.Xmux.MaxConnections.Rand()
	}
	client.addTransport(initTr)
	return client, nil
}

func (c *Client) MultiplexEnabled() bool {
	return c.httpVer == "2" || c.httpVer == "3"
}

func (c *Client) SetKeepIdleConnections(keep bool) {
	if c.download != nil {
		c.download.SetKeepIdleConnections(keep)
	}
	c.closeIdle.Store(!keep)
	if !keep {
		c.CloseIdleConnections()
	}
}

func (c *Client) CloseIdleConnections() {
	if c.download != nil {
		c.download.CloseIdleConnections()
	}
	c.trMu.Lock()
	defer c.trMu.Unlock()
	for _, tr := range c.pool {
		tr.closeIdleIfUnused()
	}
}

// Reset closes all transports bound to the previous network interface.
func (c *Client) Reset() {
	if c.download != nil {
		c.download.Reset()
	}
	c.closePool(false)
}

func (c *Client) Close() error {
	if c.download != nil {
		_ = c.download.Close()
	}
	return c.closePool(true)
}

func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	tr, err := c.acquireTransport()
	if err != nil {
		return nil, err
	}
	mode := c.options.NormalizedMode(c.hasReality)
	streamCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	keepSession := adapter.KeepSessionFromContext(ctx)

	handshakeTimeout := C.TCPTimeout
	if deadline, hasDeadline := ctx.Deadline(); hasDeadline {
		if d := time.Until(deadline); d > 0 && d < handshakeTimeout {
			handshakeTimeout = d
		}
	}

	switch mode {
	case ModeStreamOne:
		return c.dialStreamOne(tr, streamCtx, cancel, handshakeTimeout, keepSession)
	case ModeStreamUp:
		return c.dialStreamUp(tr, streamCtx, cancel, handshakeTimeout, keepSession)
	default:
		return c.dialPacketUp(tr, streamCtx, cancel, handshakeTimeout, keepSession)
	}
}

func (c *Client) newRequest(ctx context.Context, method, path string, body io.Reader, setGRPC bool) *http.Request {
	u := c.baseURL
	u.Path = path
	req := (&http.Request{
		Method: method,
		URL:    &u,
		Host:   c.baseURL.Host,
		Header: c.options.BuildHeaders(),
	}).WithContext(ctx)
	if body != nil {
		if rc, ok := body.(io.ReadCloser); ok {
			req.Body = rc
		} else {
			req.Body = io.NopCloser(body)
		}
		if setGRPC && !c.options.NoGRPCHeader {
			req.Header.Set("Content-Type", "application/grpc")
		}
	}
	c.options.ApplyPadding(req)
	return req
}

func (c *Client) dialStreamOne(
	tr *clientTransport,
	streamCtx context.Context,
	cancel context.CancelFunc,
	handshakeTimeout time.Duration,
	keepSession bool,
) (net.Conn, error) {
	pipeReader, pipeWriter := io.Pipe()
	conn := newSplitConn(c, tr, pipeWriter, cancel, keepSession)
	req := c.newRequest(streamCtx, c.options.NormalizedUplinkMethod(), c.baseURL.Path, pipeReader, true)
	c.launchDownlink(conn, req, handshakeTimeout)
	return conn, nil
}

func (c *Client) dialStreamUp(
	tr *clientTransport,
	streamCtx context.Context,
	cancel context.CancelFunc,
	handshakeTimeout time.Duration,
	keepSession bool,
) (net.Conn, error) {
	sessionID := GenerateSessionID()

	pipeReader, pipeWriter := io.Pipe()
	conn := newSplitConn(c, tr, pipeWriter, cancel, keepSession)

	if err := c.startDownload(streamCtx, conn, sessionID, handshakeTimeout); err != nil {
		return nil, err
	}

	postReq := c.newRequest(streamCtx, c.options.NormalizedUplinkMethod(), JoinSessionPath(c.baseURL.Path, sessionID, ""), pipeReader, true)
	go func() {
		resp, err := tr.roundTrip(postReq)
		if err != nil {
			conn.failUplink(err)
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode >= 400 {
			conn.failUplink(E.New("xhttp stream-up unexpected status: ", resp.Status))
		}
	}()

	return conn, nil
}

func (c *Client) dialPacketUp(
	tr *clientTransport,
	streamCtx context.Context,
	cancel context.CancelFunc,
	handshakeTimeout time.Duration,
	keepSession bool,
) (net.Conn, error) {
	sessionID := GenerateSessionID()

	maxChunk := c.options.NormalizedMaxEachPostBytes()
	intervalRange := c.options.NormalizedMinPostsIntervalMs()
	uploader := newPacketUploader(streamCtx, maxChunk)
	conn := newSplitConn(c, tr, uploader, cancel, keepSession)

	if err := c.startDownload(streamCtx, conn, sessionID, handshakeTimeout); err != nil {
		return nil, err
	}

	go func() {
		// Only packet uploads can rotate mid-session. Keep the original lease for the GET.
		upload := tr
		defer func() {
			if upload != tr {
				upload.release(c.closeIdle.Load() && !keepSession)
			}
		}()
		var (
			seq       int64
			lastWrite time.Time
		)
		for {
			chunk, ok := uploader.nextChunk()
			if !ok {
				return
			}
			if seq > 0 && intervalRange.To > 0 {
				gap := time.Duration(intervalRange.Rand())*time.Millisecond - time.Since(lastWrite)
				if gap > 0 {
					timer := time.NewTimer(gap)
					select {
					case <-streamCtx.Done():
						timer.Stop()
						return
					case <-timer.C:
					}
				}
			}
			lastWrite = time.Now()

			seqPath := JoinSessionPath(c.baseURL.Path, sessionID, strconv.FormatInt(seq, 10))
			seq++

			postReq := c.newRequest(streamCtx, c.options.NormalizedUplinkMethod(), seqPath, bytes.NewReader(chunk), false)
			postReq.ContentLength = int64(len(chunk))
			postReq.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(chunk)), nil
			}
			if upload.requestLimitReached() {
				next, err := c.acquireTransport()
				if err != nil {
					conn.failUplink(err)
					return
				}
				if upload != tr {
					upload.release(c.closeIdle.Load() && !keepSession)
				}
				upload = next
			}
			resp, err := upload.roundTrip(postReq)
			if err != nil {
				conn.failUplink(err)
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode >= 400 {
				conn.failUplink(E.New("xhttp packet-up unexpected status: ", resp.Status))
				return
			}
		}
	}()

	return conn, nil
}

func (c *Client) launchDownlink(conn *splitConn, req *http.Request, handshakeTimeout time.Duration) {
	var timedOut atomic.Bool
	timer := time.AfterFunc(handshakeTimeout, func() {
		timedOut.Store(true)
		conn.cancel()
	})
	go func() {
		tr := conn.tr
		if conn.download != nil {
			tr = conn.download
		}
		resp, err := tr.roundTrip(req)
		timer.Stop()
		if err != nil {
			if timedOut.Load() {
				err = os.ErrDeadlineExceeded
			}
			conn.setupDownlink(nil, err)
			return
		}
		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			conn.setupDownlink(nil, E.New("xhttp unexpected status: ", resp.Status))
			return
		}
		conn.setupDownlink(resp.Body, nil)
	}()
}

// packetUploader coalesces rapid Write calls into bounded chunks for packet-up POSTs.
type packetUploader struct {
	ctx      context.Context
	maxChunk int
	mu       sync.Mutex
	cond     *sync.Cond
	buf      bytes.Buffer
	closed   bool
	err      error
}

func newPacketUploader(ctx context.Context, maxChunk int) *packetUploader {
	u := &packetUploader{
		ctx:      ctx,
		maxChunk: maxChunk,
	}
	u.cond = sync.NewCond(&u.mu)
	go func() {
		<-ctx.Done()
		u.mu.Lock()
		if !u.closed {
			u.closed = true
			if u.err == nil {
				u.err = ctx.Err()
			}
		}
		u.cond.Broadcast()
		u.mu.Unlock()
	}()
	return u
}

func (u *packetUploader) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()

	written := 0
	for len(p) > 0 {
		for !u.closed && u.buf.Len() >= u.maxChunk {
			u.cond.Wait()
		}
		if u.closed {
			if u.err != nil {
				return written, u.err
			}
			return written, io.ErrClosedPipe
		}
		space := u.maxChunk - u.buf.Len()
		take := len(p)
		if take > space {
			take = space
		}
		_, _ = u.buf.Write(p[:take])
		p = p[take:]
		written += take
		u.cond.Signal()
	}
	return written, nil
}

func (u *packetUploader) nextChunk() ([]byte, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for u.buf.Len() == 0 && !u.closed {
		u.cond.Wait()
	}
	if u.buf.Len() == 0 {
		return nil, false
	}
	take := u.buf.Len()
	if take > u.maxChunk {
		take = u.maxChunk
	}
	chunk := make([]byte, take)
	_, _ = u.buf.Read(chunk)
	u.cond.Broadcast()
	return chunk, true
}

func (u *packetUploader) fail(err error) {
	u.mu.Lock()
	if u.err == nil {
		u.err = err
	}
	u.closed = true
	u.cond.Broadcast()
	u.mu.Unlock()
}

func (u *packetUploader) Close() error {
	u.mu.Lock()
	u.closed = true
	u.cond.Broadcast()
	u.mu.Unlock()
	return nil
}

type splitConn struct {
	download    *clientTransport
	client      *Client
	tr          *clientTransport
	writer      io.WriteCloser
	cancel      context.CancelFunc
	keepSession bool

	readyOnce      sync.Once
	readyCh        chan struct{}
	mu             sync.Mutex
	reader         io.ReadCloser
	readErr        error
	closed         atomic.Bool
	closeWriteOnce sync.Once
	closeOnce      sync.Once
}

func newSplitConn(client *Client, tr *clientTransport, writer io.WriteCloser, cancel context.CancelFunc, keepSession bool) *splitConn {
	return &splitConn{
		client:      client,
		tr:          tr,
		writer:      writer,
		cancel:      cancel,
		keepSession: keepSession,
		readyCh:     make(chan struct{}),
	}
}

func (c *splitConn) setupDownlink(reader io.ReadCloser, err error) {
	c.readyOnce.Do(func() {
		c.mu.Lock()
		if c.closed.Load() {
			c.mu.Unlock()
			if reader != nil {
				_ = reader.Close()
			}
			close(c.readyCh)
			return
		}
		c.reader = reader
		c.readErr = err
		c.mu.Unlock()
		close(c.readyCh)
		if err != nil {
			_ = c.CloseWrite()
		}
	})
}

func (c *splitConn) failUplink(err error) {
	if pu, ok := c.writer.(*packetUploader); ok {
		pu.fail(err)
	} else {
		_ = c.CloseWrite()
	}
	c.setupDownlink(nil, err)
	c.cancel()
}

func (c *splitConn) Read(p []byte) (int, error) {
	<-c.readyCh
	c.mu.Lock()
	reader := c.reader
	err := c.readErr
	c.mu.Unlock()
	if err != nil {
		return 0, baderror.WrapH2(err)
	}
	if reader == nil {
		return 0, net.ErrClosed
	}
	n, err := reader.Read(p)
	return n, baderror.WrapH2(err)
}

func (c *splitConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	n, err := c.writer.Write(p)
	if err != nil && errors.Is(err, io.ErrClosedPipe) {
		c.mu.Lock()
		readErr := c.readErr
		c.mu.Unlock()
		if readErr != nil {
			return n, baderror.WrapH2(readErr)
		}
	}
	return n, baderror.WrapH2(err)
}

func (c *splitConn) CloseWrite() error {
	var err error
	c.closeWriteOnce.Do(func() {
		if c.writer != nil {
			err = c.writer.Close()
		}
	})
	return err
}

func (c *splitConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		_ = c.CloseWrite()
		c.cancel()
		c.mu.Lock()
		reader := c.reader
		c.reader = nil
		c.mu.Unlock()
		if reader != nil {
			_ = reader.Close()
		}
		if c.download != nil {
			c.download.release(c.client.closeIdle.Load() && !c.keepSession)
		}
		if c.tr != nil {
			c.tr.release(c.client.closeIdle.Load() && !c.keepSession)
		}
	})
	return nil
}

func (c *splitConn) LocalAddr() net.Addr              { return M.Socksaddr{} }
func (c *splitConn) RemoteAddr() net.Addr             { return c.client.serverAddr }
func (c *splitConn) SetDeadline(time.Time) error      { return os.ErrInvalid }
func (c *splitConn) SetReadDeadline(time.Time) error  { return os.ErrInvalid }
func (c *splitConn) SetWriteDeadline(time.Time) error { return os.ErrInvalid }
func (c *splitConn) NeedAdditionalReadDeadline() bool { return true }
