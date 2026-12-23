//go:build with_quic

package coreruntime

import (
	"context"

	"github.com/sagernet/sing-quic"
)

func withQUICProbeSession(ctx context.Context) context.Context {
	return qtls.ContextWithKeepSession(ctx)
}
