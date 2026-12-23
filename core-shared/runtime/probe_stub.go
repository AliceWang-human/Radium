//go:build !with_quic

package coreruntime

import "context"

func withQUICProbeSession(ctx context.Context) context.Context {
	return ctx
}
