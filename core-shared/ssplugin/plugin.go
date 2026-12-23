// Package ssplugin adds in-process stream transports to sing-box Shadowsocks.
// The enclosing outbound continues to own SS encryption, UDP and UoT.
package ssplugin

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/transport/sip003"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
)

// SIP003's registry is process-wide. Register once, before the first runtime
// or URL test can read it, never from per-instance registry constructors.
func init() {
	sip003.RegisterPlugin("shadow-tls", newShadowTLS)
	sip003.RegisterPlugin("gost-plugin", newGost)
	sip003.RegisterPlugin("restls", newRestls)
}

type dialFunc func(context.Context) (net.Conn, error)

func (f dialFunc) DialContext(ctx context.Context) (net.Conn, error) {
	return f(ctx)
}

// Validate uses the same option decoders as the constructors. Keep the
// original options out of errors: they can contain passwords and headers.
func Validate(name string, args sip003.Args) error {
	switch name {
	case "shadow-tls":
		opts, err := parseShadowTLS(args)
		if err == nil && opts.client != "" {
			// Let the linked uTLS version decide which fingerprints it supports.
			_, err = opts.clientConfig(context.Background())
		}
		return err
	case "gost-plugin":
		_, err := parseGost(args)
		return err
	case "restls":
		_, err := restlsConfig(context.Background(), args)
		return err
	default:
		return errors.New("unsupported Shadowsocks plugin")
	}
}

func value(args sip003.Args, key, fallback string) string {
	if s, ok := args.Get(key); ok {
		return s
	}
	return fallback
}

func flag(args sip003.Args, key string, fallback bool) (bool, error) {
	raw, ok := args.Get(key)
	if !ok {
		return fallback, nil
	}
	switch strings.ToLower(raw) {
	case "yes", "on":
		return true, nil
	case "no", "off":
		return false, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return false, errors.New("invalid Shadowsocks plugin flag")
	}
	return v, nil
}

// A plugin must use the provided dialer for detours, node DNS and Android
// socket protection. A failed handshake never transfers socket ownership.
func wrapTCP(dialer N.Dialer, server M.Socksaddr, handshake func(context.Context, net.Conn) (net.Conn, error)) sip003.Plugin {
	return dialFunc(func(ctx context.Context) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, N.NetworkTCP, server)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		wrapped, err := handshake(ctx, conn)
		if err != nil {
			conn.Close()
			return nil, err
		}
		return wrapped, nil
	})
}

type tlsSettings struct {
	host       string
	insecure   bool
	verifyName string
	pin        []byte
}

func parseTLS(args sip003.Args, host string) (tlsSettings, error) {
	var opt tlsSettings
	if host == "" || strings.ContainsAny(host, " \t\r\n/") {
		return opt, errors.New("missing or invalid Shadowsocks plugin host")
	}
	for _, key := range []string{"certificate", "private-key", "ech-opts", "unsupported-options"} {
		if _, ok := args.Get(key); ok {
			return opt, errors.New("unsupported Shadowsocks plugin TLS options")
		}
	}
	opt.host = host
	if h, _, err := net.SplitHostPort(host); err == nil {
		opt.host = h
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		if ip := net.ParseIP(host[1 : len(host)-1]); ip != nil && strings.Contains(host, ":") {
			opt.host = host[1 : len(host)-1]
		}
	}
	opt.verifyName = value(args, "name-cert-verify", "")
	skip, err := flag(args, "skip-cert-verify", false)
	if err != nil {
		return opt, err
	}
	opt.insecure = skip
	if raw, ok := args.Get("fingerprint"); ok {
		pin, err := hex.DecodeString(strings.ReplaceAll(raw, ":", ""))
		if err != nil || len(pin) != sha256.Size {
			return opt, errors.New("invalid TLS certificate fingerprint")
		}
		opt.pin = pin
	}
	return opt, nil
}

func (opt tlsSettings) customVerify() bool {
	return len(opt.pin) != 0 || opt.verifyName != ""
}

// Clash fingerprints refer to the leaf certificate, not its public key.
// Skipping PKI never bypasses an explicit pin or name. Without either a
// pin or skip-cert-verify, the requested name must also pass chain validation.
func (opt tlsSettings) verifier(ctx context.Context) func([]*x509.Certificate) error {
	roots := adapter.RootPoolFromContext(ctx)
	now := ntp.TimeFuncFromContext(ctx)
	return func(certs []*x509.Certificate) error {
		if len(certs) == 0 {
			return errors.New("missing TLS certificate")
		}
		if len(opt.pin) != 0 && sha256.Sum256(certs[0].Raw) != [sha256.Size]byte(opt.pin) {
			return errors.New("TLS certificate fingerprint mismatch")
		}
		if len(opt.pin) != 0 || opt.insecure {
			if opt.verifyName != "" {
				return certs[0].VerifyHostname(opt.verifyName)
			}
			return nil
		}
		options := x509.VerifyOptions{DNSName: opt.verifyName, Roots: roots, Intermediates: x509.NewCertPool()}
		if now != nil {
			options.CurrentTime = now()
		}
		for _, cert := range certs[1:] {
			options.Intermediates.AddCert(cert)
		}
		_, err := certs[0].Verify(options)
		return err
	}
}

func (opt tlsSettings) verifyRaw(ctx context.Context) func([][]byte, [][]*x509.Certificate) error {
	verify := opt.verifier(ctx)
	return func(raw [][]byte, _ [][]*x509.Certificate) error {
		certs := make([]*x509.Certificate, 0, len(raw))
		for _, der := range raw {
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				return err
			}
			certs = append(certs, cert)
		}
		return verify(certs)
	}
}
