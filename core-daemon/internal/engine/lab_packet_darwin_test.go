//go:build darwin && with_gvisor

package engine

import (
	"bytes"
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/logger"
	"golang.org/x/sys/unix"
)

// Only ICMP echo frames enter this test. sing-tun handles ActionAccept itself
// for ICMP, without a TCP or UDP dialer.
type labEchoJudge struct {
	tun.Handler
	calls atomic.Int32
}

func (h *labEchoJudge) JudgeFlow(proto uint8, from, to netip.AddrPort, _ []byte) tun.FlowVerdict {
	if (proto == unix.IPPROTO_ICMP || proto == unix.IPPROTO_ICMPV6) && from.Addr().IsPrivate() && to.Addr().IsPrivate() {
		h.calls.Add(1)
		return tun.FlowVerdict{Action: tun.ActionAccept}
	}
	return tun.FlowVerdict{Action: tun.ActionDrop}
}

// Encode both request and expected response independently of gVisor, including
// Darwin's four-byte family prefix and IPv4 / ICMP / ICMPv6 checksums.
func labEchoFrame(t *testing.T, prefix netip.Prefix, seq uint16, payload []byte, reply bool) []byte {
	t.Helper()
	from, to := prefix.Addr(), prefix.Addr().Next()
	v4Type, v6Type := uint8(layers.ICMPv4TypeEchoRequest), uint8(layers.ICMPv6TypeEchoRequest)
	if reply {
		from, to = to, from
		v4Type, v6Type = layers.ICMPv4TypeEchoReply, layers.ICMPv6TypeEchoReply
	}
	var parts []gopacket.SerializableLayer
	family := byte(unix.AF_INET)
	if from.Is4() {
		ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: from.AsSlice(), DstIP: to.AsSlice(), Protocol: layers.IPProtocolICMPv4}
		echo := &layers.ICMPv4{TypeCode: layers.CreateICMPv4TypeCode(v4Type, 0), Id: 931, Seq: seq}
		parts = []gopacket.SerializableLayer{ip, echo}
	} else {
		family = unix.AF_INET6
		ip := &layers.IPv6{Version: 6, HopLimit: 64, SrcIP: from.AsSlice(), DstIP: to.AsSlice(), NextHeader: layers.IPProtocolICMPv6}
		icmp := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(v6Type, 0)}
		if err := icmp.SetNetworkLayerForChecksum(ip); err != nil {
			t.Fatal(err)
		}
		parts = []gopacket.SerializableLayer{ip, icmp, &layers.ICMPv6Echo{Identifier: 931, SeqNumber: seq}}
	}
	b := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(b, gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}, append(parts, gopacket.Payload(payload))...); err != nil {
		t.Fatal(err)
	}
	return append([]byte{0, 0, 0, family}, b.Bytes()...)
}

func TestMacLabPacketDarwin(t *testing.T) {
	defaults := model.DefaultAppSettings()
	config := fmt.Sprintf(`{"inbounds":[{"type":"tun","tag":"tun-in","address":["172.19.0.1/30","fdfe:dcba:9877::1/126"],"mtu":%d,"stack":"%s","dns_mode":"disabled","auto_route":false}]}`, defaults.TunMtu, defaults.TunStack)
	ctx := New(t.TempDir(), t.TempDir()).newBaseContext()
	wantErr := model.ErrLabTUN
	if model.IsMacRelease() {
		wantErr = errMacTunDisabled
	}
	if _, err := parseSingBoxOptions(ctx, config); err != wantErr {
		t.Fatalf("runtime accepted the offline TUN fixture: %v", err)
	}
	// Decode the fixture directly for the private AF_UNIX packet test only.
	parsed, err := singjson.UnmarshalExtendedContext[option.Options](ctx, []byte(config))
	if err != nil {
		t.Fatal(err)
	}
	in := parsed.Inbounds[0].Options.(*option.TunInboundOptions)
	if in.Stack != "gvisor" || in.AutoRoute || in.DNSMode != tun.DNSModeDisabled || in.MTU < 1280 || in.MTU > 9000 {
		t.Fatal("unexpected stack or device settings")
	}

	// Use the actual Darwin descriptor/packet code, but never open an AF_SYSTEM
	// socket. An invalid utun name also prevents fallback to kernel creation.
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[1])
	if pair[0] <= 2 {
		unix.Close(pair[0])
		t.Fatal("refusing a reserved descriptor")
	}
	deviceOptions := tun.Options{
		Name: "boreal-test-pair", FileDescriptor: pair[0], EXP_ExternalConfiguration: true,
		MTU: in.MTU, DNSMode: tun.DNSModeDisabled, Inet4Address: in.Address[:1], Inet6Address: in.Address[1:],
	}
	device, err := tun.New(deviceOptions)
	if err != nil {
		unix.Close(pair[0])
		t.Fatal(err)
	}
	defer func() {
		if err := device.Close(); err != nil {
			t.Error(err)
		}
		if _, err := unix.FcntlInt(uintptr(pair[0]), unix.F_GETFD, 0); err != unix.EBADF {
			t.Errorf("device descriptor was not released: %v", err)
		}
	}()
	judge := &labEchoJudge{}
	ipStack, err := tun.NewStack(in.Stack, tun.StackOptions{
		Context: ctx, Tun: device, TunOptions: deviceOptions, Handler: judge,
		UDPTimeout: time.Minute, ICMPTimeout: time.Minute, Logger: logger.NOP(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := ipStack.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := ipStack.Start(); err != nil {
		t.Fatal(err)
	}
	if err := device.Start(); err != nil {
		t.Fatal(err)
	}
	for seq := uint16(1); seq <= 2; seq++ {
		if seq == 2 {
			ipStack.ResetNetwork()
		}
		for _, prefix := range in.Address {
			payload := []byte("Boreal Lab echo")
			if seq == 2 {
				headers := 28
				if prefix.Addr().Is6() {
					headers = 48
				}
				payload = bytes.Repeat([]byte{0x5a}, int(in.MTU)-headers)
			}
			request := labEchoFrame(t, prefix, seq, payload, false)
			want := labEchoFrame(t, prefix, seq, payload, true)
			if n, err := unix.Write(pair[1], request); err != nil || n != len(request) {
				t.Fatalf("write %d/%d: %v", n, len(request), err)
			}
			poll := []unix.PollFd{{Fd: int32(pair[1]), Events: unix.POLLIN}}
			if n, err := unix.Poll(poll, 2000); err != nil || n != 1 || poll[0].Revents&unix.POLLIN == 0 {
				t.Fatalf("no reply for %v, seq %d: %v", prefix, seq, err)
			}
			got := make([]byte, len(want)+1)
			n, err := unix.Read(pair[1], got)
			if err != nil || n != len(want) || !bytes.Equal(got[:n], want) {
				t.Fatalf("echo mismatch %v seq %d, got %d, expected %d bytes: %v", prefix, seq, n, len(want), err)
			}
			t.Logf("AF_UNIX Darwin framing, %d-byte IP echo %v seq %d, checksums verified", n-tun.PacketOffset, prefix, seq)
		}
	}
	if judge.calls.Load() < 4 {
		t.Fatal("echo frames did not traverse the sing-tun handler")
	}
}
