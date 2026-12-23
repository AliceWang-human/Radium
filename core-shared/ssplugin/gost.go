package ssplugin

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/sip003"
	"github.com/sagernet/sing-box/transport/v2raywebsocket"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/smux"
	"github.com/sagernet/ws"
	"golang.org/x/net/http/httpguts"
)

type gostOptions struct {
	tlsSettings
	tls      bool
	mux      bool
	endpoint *url.URL
	headers  http.Header
}

func parseGost(args sip003.Args) (gostOptions, error) {
	var opts gostOptions
	switch strings.ToLower(value(args, "mode", "websocket")) {
	case "websocket", "ws":
	default:
		return opts, errors.New("unsupported GOST plugin mode")
	}
	var err error
	if opts.mux, err = flag(args, "mux", true); err != nil {
		return opts, err
	}
	if opts.tls, err = flag(args, "tls", false); err != nil {
		return opts, err
	}
	// Keep the query separate from the path: escaping '?' as a path byte
	// changes signed WebSocket request targets.
	path := value(args, "path", "/")
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	opts.endpoint, err = url.ParseRequestURI(path)
	if err != nil {
		return opts, errors.New("invalid GOST WebSocket path")
	}
	headers := http.Header{}
	if raw, ok := args.Get("headers"); ok {
		var extra map[string]string
		if err := json.Unmarshal([]byte(raw), &extra); err != nil {
			return opts, errors.New("invalid GOST WebSocket headers")
		}
		for key, val := range extra {
			if !httpguts.ValidHeaderFieldName(key) || !httpguts.ValidHeaderFieldValue(val) {
				return opts, errors.New("invalid GOST WebSocket header")
			}
			key = http.CanonicalHeaderKey(key)
			if _, exists := headers[key]; exists {
				return opts, errors.New("duplicate GOST WebSocket header")
			}
			headers[key] = []string{val}
		}
	}
	host := headers.Get("Host")
	if host == "" {
		host = value(args, "host", "bing.com")
	}
	if !httpguts.ValidHostHeader(host) {
		return opts, errors.New("invalid GOST WebSocket host")
	}
	headers.Del("Host")
	opts.headers = headers
	opts.endpoint.Host = host
	opts.endpoint.Scheme = "ws"
	if opts.tls {
		opts.endpoint.Scheme = "wss"
	}
	opts.tlsSettings, err = parseTLS(args, host)
	if err == nil && opts.customVerify() && !opts.tls {
		return opts, errors.New("GOST certificate verification requires TLS")
	}
	return opts, err
}

func newGost(ctx context.Context, args sip003.Args, _ adapter.Router, dialer N.Dialer, server M.Socksaddr) (sip003.Plugin, error) {
	opts, err := parseGost(args)
	if err != nil {
		return nil, err
	}
	var cfg tls.Config
	if opts.tls {
		cfg, err = tls.NewClient(ctx, logger.NOP(), server.AddrString(), option.OutboundTLSOptions{
			Enabled: true, ServerName: opts.host, ALPN: []string{"http/1.1"},
			Insecure: opts.insecure || opts.customVerify(),
		})
		if err != nil {
			return nil, err
		}
		if opts.customVerify() {
			std, err := cfg.STDConfig()
			if err != nil {
				return nil, err
			}
			std.VerifyPeerCertificate = opts.verifyRaw(ctx)
		}
	}
	upgrade := ws.Dialer{}
	if subprotocol := opts.headers.Get("Sec-WebSocket-Protocol"); subprotocol != "" {
		upgrade.Protocols = []string{subprotocol}
		opts.headers.Del("Sec-WebSocket-Protocol")
	}
	upgrade.Header = ws.HandshakeHeaderHTTP(opts.headers)
	return wrapTCP(dialer, server, func(ctx context.Context, raw net.Conn) (net.Conn, error) {
		conn := raw
		if cfg != nil {
			secured, err := tls.ClientHandshake(ctx, raw, cfg)
			if err != nil {
				return nil, err
			}
			conn = secured
		}
		stop := context.AfterFunc(ctx, func() { raw.Close() })
		defer stop()
		reader, _, err := upgrade.Upgrade(conn, opts.endpoint)
		if err != nil {
			return nil, err
		}
		if reader != nil && reader.Buffered() > 0 {
			data := buf.NewSize(reader.Buffered())
			if _, err := data.ReadFullFrom(reader, reader.Buffered()); err != nil {
				data.Release()
				return nil, err
			}
			conn = bufio.NewCachedConn(conn, data)
		}
		conn = v2raywebsocket.NewConn(conn, nil, ws.StateClientSide)
		if opts.mux {
			conf := smux.DefaultConfig()
			conf.KeepAliveDisabled = true
			session, err := smux.Client(conn, conf)
			if err != nil {
				conn.Close()
				return nil, err
			}
			stream, err := session.OpenStream()
			if err != nil {
				session.Close()
				return nil, err
			}
			conn = &gostStream{Conn: stream, session: session}
		}
		// Disarm the timeout before transferring ownership. If it already
		// fired, the raw socket can be closing even after a successful upgrade.
		if !stop() || ctx.Err() != nil {
			conn.Close()
			return nil, ctx.Err()
		}
		return conn, nil
	}), nil
}

// Each WebSocket owns its SMux session. Closing only the stream would
// leave the transport and session goroutines alive after URL tests.
type gostStream struct {
	net.Conn
	session *smux.Session
}

func (c *gostStream) Close() error {
	return c.session.Close()
}
