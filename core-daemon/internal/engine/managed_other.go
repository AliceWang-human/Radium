//go:build !darwin || !mac_release

package engine

import (
	"context"
	"sync/atomic"
)

func withManagedTun(ctx context.Context, _ *atomic.Bool) context.Context { return ctx }
