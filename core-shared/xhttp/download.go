package xhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type DownloadSettings struct {
	Address   string          `json:"address"`
	Port      uint16          `json:"port"`
	Network   string          `json:"network"`
	Security  string          `json:"security"`
	TLS       downloadTLS     `json:"tlsSettings"`
	Reality   downloadTLS     `json:"realitySettings"`
	XHTTP     json.RawMessage `json:"xhttpSettings"`
	SplitHTTP json.RawMessage `json:"splithttpSettings"`
}

type downloadTLS struct {
	ServerName    string   `json:"serverName"`
	ALPN          []string `json:"alpn"`
	AllowInsecure bool     `json:"allowInsecure"`
	Fingerprint   string   `json:"fingerprint"`
	PublicKey     string   `json:"publicKey"`
	Password      string   `json:"password"`
	ShortID       string   `json:"shortId"`
}

func (t *ExtendedTransportOptions) downloadIsDomain() bool {
	return t != nil && t.XHTTP != nil && t.XHTTP.Download != nil && M.ParseSocksaddr(t.XHTTP.Download.Address).IsDomain()
}

func newTransportClient(ctx context.Context, logger log.ContextLogger, dialer N.Dialer, server M.Socksaddr, opts Options, config tls.Config, reality bool) (*Client, error) {
	if err := opts.ApplyExtra(); err != nil {
		return nil, E.Cause(err, "invalid XHTTP extra")
	}
	up, err := newClient(ctx, dialer, server, opts, config, reality)
	if err != nil || opts.Download == nil {
		return up, err
	}
	down, err := opts.Download.client(ctx, logger, dialer, server)
	if err != nil {
		_ = up.Close()
		return nil, E.Cause(err, "XHTTP downloadSettings")
	}
	up.download = down
	return up, nil
}

func (d *DownloadSettings) client(ctx context.Context, logger log.ContextLogger, dialer N.Dialer, server M.Socksaddr) (*Client, error) {
	if d.Network != "" && d.Network != "xhttp" && d.Network != "splithttp" {
		return nil, E.New("download transport must be XHTTP")
	}
	if d.Address != "" {
		server = M.ParseSocksaddrHostPort(d.Address, server.Port)
	}
	if d.Port != 0 {
		server.Port = d.Port
	}
	raw := d.XHTTP
	if len(raw) == 0 {
		raw = d.SplitHTTP
	}
	var opts Options
	if len(raw) > 0 {
		if err := singjson.Unmarshal(raw, &opts); err != nil {
			return nil, err
		}
		if len(opts.Extra) == 0 {
			opts.Extra = raw
		}
		if err := opts.ApplyExtra(); err != nil {
			return nil, err
		}
		if opts.Download != nil {
			return nil, E.New("nested downloadSettings")
		}
	}
	var config tls.Config
	reality := strings.EqualFold(d.Security, "reality")
	switch strings.ToLower(d.Security) {
	case "", "none":
	case "tls", "reality":
		params := d.TLS
		if reality {
			params = d.Reality
		}
		o := option.OutboundTLSOptions{
			Enabled: true, ServerName: params.ServerName, ALPN: params.ALPN, Insecure: params.AllowInsecure,
		}
		if params.Fingerprint != "" || reality {
			o.UTLS = &option.OutboundUTLSOptions{Enabled: true, Fingerprint: params.Fingerprint}
		}
		if reality {
			key := params.PublicKey
			if key == "" {
				key = params.Password
			}
			o.Reality = &option.OutboundRealityOptions{Enabled: true, PublicKey: key, ShortID: params.ShortID}
		}
		var err error
		config, err = tls.NewClientWithOptions(tls.ClientOptions{
			Context: ctx, Logger: logger, ServerAddress: server.AddrString(), Options: o,
		})
		if err != nil {
			return nil, err
		}
	default:
		return nil, E.New("unsupported download security")
	}
	return newClient(ctx, dialer, server, opts, config, reality)
}

// The session ID joins both directions, even when the host, TLS and path differ.
func (c *Client) startDownload(ctx context.Context, conn *splitConn, sessionID string, timeout time.Duration) error {
	down := c
	if c.download != nil {
		down = c.download
		tr, err := down.acquireTransport()
		if err != nil {
			_ = conn.Close()
			return err
		}
		conn.download = tr
	}
	path := JoinSessionPath(down.baseURL.Path, sessionID, "")
	req := down.newRequest(ctx, http.MethodGet, path, nil, false)
	down.launchDownlink(conn, req, timeout)
	return nil
}
