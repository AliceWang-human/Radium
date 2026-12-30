package rpc

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"testing/synctest"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func TestEgressPreviewIsScopedToRequestingClient(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var first, other bytes.Buffer
		owner := &clientConn{writer: &first, authed: true}
		observer := &clientConn{writer: &other, authed: true}
		defer owner.closeAsync()
		defer observer.closeAsync()
		s := &Server{clients: map[*clientConn]struct{}{owner: {}, observer: {}}}
		ctx, cancel := context.WithCancel(context.WithValue(t.Context(), egressPeerKey{}, owner))
		defer cancel()
		if s.egressPreview(ctx, 0, false) != nil || s.egressPreview(t.Context(), 42, false) != nil {
			t.Fatal("legacy and non-desktop requests must not emit previews")
		}
		send := s.egressPreview(ctx, 42, true)
		info := model.EgressIpInfo{IP: "192.0.2.12", Source: "ipapi.is"}
		send(info)
		cancel()
		send(info)
		synctest.Wait()
		var frame struct {
			Method string
			Params struct {
				PreviewID uint64
				Info      model.EgressIpInfo
			}
		}
		if err := json.Unmarshal(first.Bytes(), &frame); err != nil {
			t.Fatal(err)
		}
		if frame.Method != "event/egressPreview" || frame.Params.PreviewID != 42 || !frame.Params.Info.IsDirect ||
			frame.Params.Info.IP != info.IP || info.IsDirect || other.Len() != 0 {
			t.Fatal("preview did not stay bound to its request and direct policy")
		}
	})
}
