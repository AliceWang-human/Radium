package ssplugin

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/sip003"
	shadowtls "github.com/sagernet/sing-shadowtls"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type shadowOptions struct {
	tlsSettings
	version  int
	password string
	alpn     []string
	client   string
}

func parseShadowTLS(args sip003.Args) (shadowOptions, error) {
	var opts shadowOptions
	// The Clash plugin defaults to v2, independent of standalone ShadowTLS.
	version, err := strconv.Atoi(value(args, "version", "2"))
	if err != nil || version < 1 || version > 3 {
		return opts, errors.New("invalid ShadowTLS plugin version")
	}
	opts.version = version
	opts.password = value(args, "password", "")
	if version >= 2 && opts.password == "" {
		return opts, errors.New("missing ShadowTLS plugin password")
	}
	opts.client = strings.ToLower(value(args, "client-fingerprint", ""))
	alpn := value(args, "alpn", "h2,http/1.1")
	if alpn != "" {
		opts.alpn = strings.Split(alpn, ",")
	}
	opts.tlsSettings, err = parseTLS(args, value(args, "host", ""))
	return opts, err
}

func (opts shadowOptions) clientConfig(ctx context.Context) (tls.Config, error) {
	tlsOpts := option.OutboundTLSOptions{
		Enabled: true, ServerName: opts.host, ALPN: opts.alpn,
		Insecure: opts.insecure || opts.customVerify(),
	}
	if opts.version == 1 {
		tlsOpts.MinVersion, tlsOpts.MaxVersion = "1.2", "1.2"
	}
	if opts.client != "" && opts.client != "none" {
		tlsOpts.UTLS = &option.OutboundUTLSOptions{Enabled: true, Fingerprint: opts.client}
	}
	cfg, err := tls.NewClient(ctx, logger.NOP(), opts.host, tlsOpts)
	if err != nil {
		return nil, errors.New("invalid ShadowTLS plugin TLS settings")
	}

	return cfg, nil
}

func newShadowTLS(ctx context.Context, args sip003.Args, _ adapter.Router, dialer N.Dialer, server M.Socksaddr) (sip003.Plugin, error) {
	opts, err := parseShadowTLS(args)
	if err != nil {
		return nil, err
	}
	cfg, err := opts.clientConfig(ctx)
	if err != nil {
		return nil, err
	}
	verify := opts.verifier(ctx)
	handshake := func(ctx context.Context, conn net.Conn, generate shadowtls.TLSSessionIDGeneratorFunc) error {
		client := cfg
		if generate != nil {
			// The v3 generator is bound to this handshake, never share it
			// between concurrent proxy connections or latency tests.
			client = cfg.Clone()
			generator, ok := client.(tls.WithSessionIDGenerator)
			if !ok {
				return errors.New("ShadowTLS v3 requires session ID support")
			}
			generator.SetSessionIDGenerator(generate)
		}
		secured, err := tls.ClientHandshake(ctx, conn, client)
		if err == nil && opts.customVerify() {
			err = verify(secured.ConnectionState().PeerCertificates)
		}
		return err
	}
	if _, ok := cfg.(tls.WithSessionIDGenerator); opts.version == 3 && !ok {
		std, err := cfg.STDConfig()
		if err != nil {
			return nil, err
		}
		if opts.customVerify() {
			std.VerifyPeerCertificate = opts.verifyRaw(ctx)
		}
		fallback := shadowtls.DefaultTLSHandshakeFunc(opts.password, std)
		handshake = func(ctx context.Context, conn net.Conn, generate shadowtls.TLSSessionIDGeneratorFunc) error {
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			return fallback(ctx, conn, generate)
		}
	}
	return shadowtls.NewClient(shadowtls.ClientConfig{
		Version: opts.version, Password: opts.password, Server: server,
		Dialer: dialer, TLSHandshake: handshake, Logger: logger.NOP(),
	})
}
