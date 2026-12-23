package ssplugin

import (
	"context"
	"errors"
	"net"
	"strings"

	restls "github.com/metacubex/restls-client-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/transport/sip003"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
)

func restlsConfig(ctx context.Context, args sip003.Args) (*restls.Config, error) {
	opts, err := parseTLS(args, value(args, "host", ""))
	if err != nil {
		return nil, err
	}
	password := value(args, "password", "")
	if password == "" {
		return nil, errors.New("missing Restls plugin password")
	}
	hint := value(args, "version-hint", "tls13")
	script := value(args, "restls-script", "")
	client := strings.ToLower(value(args, "client-fingerprint", "chrome"))
	config, err := restls.NewRestlsConfig(opts.host, password, hint, script, client)
	if err != nil {
		// The library may include the supplied script in parsing errors.
		return nil, errors.New("invalid Restls version hint or script")
	}
	config.RootCAs = adapter.RootPoolFromContext(ctx)
	config.Time = ntp.TimeFuncFromContext(ctx)
	config.InsecureSkipVerify = opts.insecure || opts.customVerify()
	if opts.customVerify() {
		config.VerifyPeerCertificate = opts.verifyRaw(ctx)
	}
	config.ForceTLS12, err = flag(args, "force-tls12", false)
	return config, err
}

func newRestls(ctx context.Context, args sip003.Args, _ adapter.Router, dialer N.Dialer, server M.Socksaddr) (sip003.Plugin, error) {
	config, err := restlsConfig(ctx, args)
	if err != nil {
		return nil, err
	}
	return wrapTCP(dialer, server, func(ctx context.Context, conn net.Conn) (net.Conn, error) {
		client := restls.UClient(conn, config.Clone(), *config.ClientID.Load())
		if err := client.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		return client, nil
	}), nil
}
