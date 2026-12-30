package group

import (
	"context"
	"github.com/sagernet/sing-box/common/urltest"
	"testing"
	"time"
)

func TestMacGroupCancelledHistory(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := URLTestOutbounds(ctx, nil, urltest.NewHistoryStorage(), nil, nil, "", time.Second, true); got != nil {
		t.Error("cancelled batch published history")
	}
}
