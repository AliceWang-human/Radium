//go:build with_quic && barium_patched_quic

package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	stls "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	hy "github.com/sagernet/sing-quic/hysteria2"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// The UDP endpoints are labels for the QUIC stack only. No socket is bound
// and no packet leaves the test process. Each pipe write carries one packet.
type quicTestPipe struct {
	net.Conn
	local, remote *net.UDPAddr
}

func (p quicTestPipe) LocalAddr() net.Addr  { return p.local }
func (p quicTestPipe) RemoteAddr() net.Addr { return p.remote }
func (p quicTestPipe) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := p.Read(b)
	return n, p.remote, err
}
func (p quicTestPipe) WriteTo(b []byte, _ net.Addr) (int, error) { return p.Write(b) }
func (p quicTestPipe) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return p, nil
}
func (p quicTestPipe) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unexpected packet dial")
}

type halfCloseResponder struct{}

func (halfCloseResponder) NewPacketConnectionEx(_ context.Context, c N.PacketConn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	_ = c.Close()
}
func (halfCloseResponder) NewConnectionEx(_ context.Context, c net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	defer c.Close()
	// Wait for the FIN before sending a response. sing-quic wraps io.EOF.
	b, err := io.ReadAll(io.LimitReader(c, 32))
	if (err == nil || errors.Is(err, io.EOF)) && string(b) == "request" {
		_, _ = c.Write([]byte("reply"))
	}
}

func TestMacHysteria2HalfClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	cert, key := generateLocalTestCertPEM(t)
	serverTLS, err := stls.NewSTDServer(ctx, logger.NOP(), option.InboundTLSOptions{Enabled: true, Certificate: []string{cert}, Key: []string{key}})
	if err != nil {
		t.Fatal(err)
	}
	if err = serverTLS.Start(); err != nil {
		t.Fatal(err)
	}
	defer serverTLS.Close()
	srv, err := hy.NewService[int](hy.ServiceOptions{Context: ctx, Logger: logger.NOP(), TLSConfig: serverTLS, UDPDisabled: true, Handler: halfCloseResponder{}})
	if err != nil {
		t.Fatal(err)
	}
	server := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9001}
	client := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9002}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	srv.UpdateUsers([]int{1}, []string{"test"})
	if err = srv.Start(quicTestPipe{a, server, client}); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	clientTLS, err := stls.NewSTDClient(ctx, logger.NOP(), "127.0.0.1", option.OutboundTLSOptions{Enabled: true, Certificate: []string{cert}, ServerName: "naive.local.test"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := hy.NewClient(hy.ClientOptions{Context: ctx, Logger: logger.NOP(), TLSConfig: clientTLS, UDPDisabled: true, Password: "test", Dialer: quicTestPipe{b, client, server}, ServerAddress: M.SocksaddrFromNet(server)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseWithError(net.ErrClosed)
	stream, err := c.DialConn(ctx, M.ParseSocksaddr("127.0.0.1:9003"))
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	deadline, _ := ctx.Deadline()
	if err = stream.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if _, err = stream.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	half, ok := stream.(N.WriteCloser)
	if !ok {
		t.Fatal("Hysteria2 outbound cannot preserve replies after FIN")
	}
	if err = half.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var reply [5]byte
	if _, err = io.ReadFull(stream, reply[:]); err != nil || string(reply[:]) != "reply" {
		t.Fatalf("lost reply after FIN: %q %v", reply, err)
	}
}
