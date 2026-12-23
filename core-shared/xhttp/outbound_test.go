package xhttp

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	singvmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service/pause"
)

func TestVMessXHTTPAutoSecurityDoesNotDowngradeToZeroUnderTLS(t *testing.T) {
	ctx := pause.WithDefaultManager(context.Background())
	var transport ExtendedTransportOptions
	if err := json.Unmarshal([]byte(`{"type":"xhttp","path":"/vmxh","mode":"auto"}`), &transport); err != nil {
		t.Fatalf("unmarshal transport: %v", err)
	}
	opts := ExtendedVMessOptions{
		VMessOutboundOptions: option.VMessOutboundOptions{
			ServerOptions: option.ServerOptions{
				Server:     "198.51.100.2",
				ServerPort: 443,
			},
			UUID:     "11111111-2222-3333-4444-555555555555",
			Security: "auto",
			OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{
				TLS: &option.OutboundTLSOptions{
					Enabled:    true,
					ServerName: "node.example",
				},
			},
		},
		Transport: &transport,
	}
	ob, err := NewVMessOutbound(ctx, nil, log.NewNOPFactory().Logger(), "vmess-xhttp", opts)
	if err != nil {
		t.Fatalf("NewVMessOutbound failed: %v", err)
	}
	vmOb, ok := ob.(*vmessXHTTPOutbound)
	if !ok {
		t.Fatalf("expected *vmessXHTTPOutbound, got %T", ob)
	}
	// Inspect sing-vmess client's chosen wire security byte (must be AEAD, never SecurityTypeNone).
	secField := reflect.ValueOf(vmOb.client).Elem().FieldByName("security")
	if !secField.IsValid() {
		t.Fatalf("sing-vmess Client.security field not found")
	}
	gotSec := byte(secField.Uint())
	if gotSec != singvmess.SecurityTypeAes128Gcm && gotSec != singvmess.SecurityTypeChacha20Poly1305 {
		t.Fatalf("expected AEAD security (aes-128-gcm=%d or chacha20-poly1305=%d) for VMess+XHTTP+TLS with security=auto, got %d",
			singvmess.SecurityTypeAes128Gcm, singvmess.SecurityTypeChacha20Poly1305, gotSec)
	}
	_ = metadata.Socksaddr{}
}
