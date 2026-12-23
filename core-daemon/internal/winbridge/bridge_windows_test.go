//go:build windows

package winbridge

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/sys/windows"
)

func TestWinDivertAddressLayoutAndIPHelper(t *testing.T) {
	var addr WinDivertAddress
	if got := unsafe.Sizeof(addr); got != 80 {
		t.Fatalf("sizeof(WinDivertAddress) = %d, want 80", got)
	}
	if got := unsafe.Offsetof(addr.Flags); got != 8 {
		t.Fatalf("offsetof(Flags) = %d, want 8", got)
	}
	if got := unsafe.Offsetof(addr.Data); got != 16 {
		t.Fatalf("offsetof(Data) = %d, want 16", got)
	}

	// Verify live GetExtendedTcpTable finds our own test listener's PID accurately
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	gotPID := findTCPOwnerPID(false, netip.MustParseAddr("127.0.0.1"), port)
	if gotPID != uint32(os.Getpid()) {
		t.Fatalf("findTCPOwnerPID(127.0.0.1:%d) = %d, want self PID %d", port, gotPID, os.Getpid())
	}

	// Verify multi-process bundle matcher
	pm := newProcessMatcher(false, []model.PerAppEntry{
		{Name: "Antigravity", MatchMode: model.MatchModeProcessName, Pattern: "language_server_windows_x64.exe", Enabled: true},
		{Name: "Antigravity", MatchMode: model.MatchModeDirPrefix, Pattern: `C:\Users\demo\AppData\Local\Programs\Antigravity`, Enabled: true},
	})
	if !pm.shouldIntercept(`C:\Users\demo\AppData\Local\Programs\Antigravity\Antigravity.exe`) {
		t.Fatal("expected Antigravity main exe to match")
	}
	if !pm.shouldIntercept(`C:\Users\demo\.gemini\antigravity\bin\language_server_windows_x64.exe`) {
		t.Fatal("expected Antigravity language server to match")
	}
	if pm.shouldIntercept(`C:\Program Files\WeChat\WeChat.exe`) {
		t.Fatal("expected WeChat NOT to match allowlist")
	}
}

func TestPeekTLSSNIAndHTTPHost(t *testing.T) {
	// Build a minimal valid TLS 1.2/1.3 ClientHello with SNI = daily-cloudcode-pa.googleapis.com
	sni := "daily-cloudcode-pa.googleapis.com"
	sniExt := make([]byte, 0, 9+len(sni))
	sniExt = append(sniExt, 0x00, 0x00)                                        // extension type: server_name
	sniExt = append(sniExt, byte((len(sni)+5)>>8), byte((len(sni)+5)&0xff))    // extension len
	sniExt = append(sniExt, byte((len(sni)+3)>>8), byte((len(sni)+3)&0xff))    // server_name_list len
	sniExt = append(sniExt, 0x00)                                              // host_name type
	sniExt = append(sniExt, byte(len(sni)>>8), byte(len(sni)&0xff))            // host_name len
	sniExt = append(sniExt, []byte(sni)...)

	// Add a preceding dummy 1500-byte post-quantum key_share extension to verify multi-segment ClientHello handling
	dummyExt := make([]byte, 4+1500)
	dummyExt[0], dummyExt[1] = 0x00, 0x33 // key_share
	dummyExt[2], dummyExt[3] = byte(1500>>8), byte(1500&0xff)
	allExts := append(dummyExt, sniExt...)

	body := make([]byte, 0, 64+len(allExts))
	body = append(body, 0x03, 0x03)              // TLS 1.2 legacy version
	body = append(body, make([]byte, 32)...)     // random
	body = append(body, 0x00)                    // session id len = 0
	body = append(body, 0x00, 0x02, 0x13, 0x01)  // cipher suites
	body = append(body, 0x01, 0x00)              // compression
	body = append(body, byte(len(allExts)>>8), byte(len(allExts)&0xff))
	body = append(body, allExts...)

	hs := make([]byte, 0, 4+len(body))
	hs = append(hs, 0x01, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)&0xff))
	hs = append(hs, body...)

	rec := make([]byte, 0, 5+len(hs))
	rec = append(rec, 0x16, 0x03, 0x01, byte(len(hs)>>8), byte(len(hs)&0xff))
	rec = append(rec, hs...)

	// Simulate 2-segment TCP delivery via net.Pipe
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		_, _ = c1.Write(rec[:1200])
		_, _ = c1.Write(rec[1200:])
	}()

	gotHost, initial := peekClientDomain(c2, 2*1e9)
	if gotHost != sni {
		t.Fatalf("peekClientDomain TLS SNI = %q, want %q", gotHost, sni)
	}
	if len(initial) != len(rec) {
		t.Fatalf("peekClientDomain preserved %d bytes, want %d", len(initial), len(rec))
	}

	// Verify HTTP Host extraction
	httpReq := "GET /v1/models HTTP/1.1\r\nHost: generativelanguage.googleapis.com:80\r\nUser-Agent: test\r\n\r\n"
	if got := extractHTTPHost([]byte(httpReq)); got != "generativelanguage.googleapis.com" {
		t.Fatalf("extractHTTPHost = %q, want generativelanguage.googleapis.com", got)
	}
}

// TestLiveWinBridgeSNIOverrideToAntigravity verifies end-to-end that even when local DNS
// returns a GFW-poisoned IP (31.13.112.9), winbridge.handleTCPConn peeks TLS SNI
// (daily-cloudcode-pa.googleapis.com), dials HacBox's local mixed SOCKS5 with ATYP=domain,
// completes a verified TLS 1.3 handshake with Google's authentic certificate, and gets a live HTTP response.
func TestLiveWinBridgeSNIOverrideToAntigravity(t *testing.T) {
	socksPortStr := os.Getenv("HACBOX_LIVE_SOCKS_PORT")
	if socksPortStr == "" {
		t.Skip("set HACBOX_LIVE_SOCKS_PORT to run live end-to-end Antigravity SNI verification")
	}
	socksPort, err := strconv.Atoi(socksPortStr)
	if err != nil || socksPort <= 0 {
		t.Fatalf("invalid HACBOX_LIVE_SOCKS_PORT: %q", socksPortStr)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	b := New()
	sess := &bridgeSession{
		bridge: b,
		gen:    1,
		cfg:    Config{MixedPort: socksPort},
		ctx:    context.Background(),
		tcpNat: make(map[natKey]*tcpNatEntry),
	}

	// Accept one connection and inject a deliberately GFW-poisoned NAT entry (31.13.112.9:443)
	// so the ONLY way TLS verification for daily-cloudcode-pa.googleapis.com can succeed is via
	// our winbridge TLS SNI override (SendDomainToProxy).
	done := make(chan struct{})
	go func() {
		defer close(done)
		srvConn, err := ln.Accept()
		if err != nil {
			return
		}
		ra := srvConn.RemoteAddr().(*net.TCPAddr)
		rip, _ := netip.AddrFromSlice(ra.IP)
		key := natKey{remoteIP: rip.Unmap(), clientPort: uint16(ra.Port)}
		ne := &tcpNatEntry{origDstPort: 443}
		ne.lastSeen.Store(time.Now().Unix())
		sess.natMu.Lock()
		sess.tcpNat[key] = ne
		sess.natMu.Unlock()
		sess.handleTCPConn(srvConn)
	}()

	const targetHost = "daily-cloudcode-pa.googleapis.com"
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 8 * time.Second}).DialContext(ctx, "tcp4", ln.Addr().String())
		},
		TLSClientConfig: &tls.Config{
			ServerName: targetHost,
		},
	}
	client := &http.Client{Transport: tr, Timeout: 12 * time.Second}
	resp, err := client.Get("https://" + targetHost + "/")
	if err != nil {
		t.Fatalf("live Antigravity TLS request through winbridge SNI override failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		t.Fatalf("expected verified Google TLS certificate")
	}
	t.Logf("LIVE VERIFIED: host=%s status=%d tls=0x%x certCN=%q",
		targetHost, resp.StatusCode, resp.TLS.Version, resp.TLS.PeerCertificates[0].Subject.CommonName)
	_ = resp.Body.Close()
	tr.CloseIdleConnections()
	_ = ln.Close()
	<-done
}

func TestWinDivertSCMErrorClassification(t *testing.T) {
	if !isRecoverableWinDivertSCMError(windows.ERROR_SERVICE_DISABLED) {
		t.Fatal("expected ERROR_SERVICE_DISABLED (1058) to be classified as recoverable")
	}
	if !isRecoverableWinDivertSCMError(windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		t.Fatal("expected ERROR_SERVICE_MARKED_FOR_DELETE (1072) to be classified as recoverable")
	}
	if !isRecoverableWinDivertSCMError(windows.ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
		t.Fatal("expected ERROR_SERVICE_CANNOT_ACCEPT_CTRL (1061) to be classified as recoverable")
	}
	if isRecoverableWinDivertSCMError(windows.ERROR_ACCESS_DENIED) {
		t.Fatal("ERROR_ACCESS_DENIED must not be classified as transient SCM error")
	}
	if isRecoverableWinDivertSCMError(nil) {
		t.Fatal("nil error must not be classified as recoverable")
	}
}

func findTestWinDivertDLL() string {
	candidates := []string{
		os.Getenv("HACBOX_WINDIVERT_DLL"),
		filepath.Join("..", "..", "..", "desktop", "resources", "bin", "WinDivert.dll"),
		filepath.Join("..", "..", "..", "desktop", "resources", "windivert", "WinDivert.dll"),
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

func buildTestIPv4Packet(proto uint8, src, dst string, srcPort, dstPort uint16) []byte {
	s4 := netip.MustParseAddr(src).As4()
	d4 := netip.MustParseAddr(dst).As4()
	if proto == 17 {
		totalLen := 20 + 8 + 4
		pkt := make([]byte, totalLen)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
		pkt[8] = 64
		pkt[9] = 17
		copy(pkt[12:16], s4[:])
		copy(pkt[16:20], d4[:])
		binary.BigEndian.PutUint16(pkt[20:22], srcPort)
		binary.BigEndian.PutUint16(pkt[22:24], dstPort)
		binary.BigEndian.PutUint16(pkt[24:26], 12)
		return pkt
	}
	totalLen := 20 + 20
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = 6
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	pkt[32] = 0x50 // TCP header len = 20 bytes
	pkt[33] = 0x02 // SYN
	return pkt
}

func buildTestIPv6Packet(proto uint8, src, dst string, srcPort, dstPort uint16) []byte {
	s16 := netip.MustParseAddr(src).As16()
	d16 := netip.MustParseAddr(dst).As16()
	if proto == 17 {
		payloadLen := 8 + 4
		pkt := make([]byte, 40+payloadLen)
		pkt[0] = 0x60
		binary.BigEndian.PutUint16(pkt[4:6], uint16(payloadLen))
		pkt[6] = 17
		pkt[7] = 64
		copy(pkt[8:24], s16[:])
		copy(pkt[24:40], d16[:])
		binary.BigEndian.PutUint16(pkt[40:42], srcPort)
		binary.BigEndian.PutUint16(pkt[42:44], dstPort)
		binary.BigEndian.PutUint16(pkt[44:46], uint16(payloadLen))
		return pkt
	}
	payloadLen := 20
	pkt := make([]byte, 40+payloadLen)
	pkt[0] = 0x60
	binary.BigEndian.PutUint16(pkt[4:6], uint16(payloadLen))
	pkt[6] = 6
	pkt[7] = 64
	copy(pkt[8:24], s16[:])
	copy(pkt[24:40], d16[:])
	binary.BigEndian.PutUint16(pkt[40:42], srcPort)
	binary.BigEndian.PutUint16(pkt[42:44], dstPort)
	pkt[52] = 0x50 // TCP header len = 20 bytes
	pkt[53] = 0x02 // SYN
	return pkt
}

func TestWinDivertKernelFilterPackets(t *testing.T) {
	dllPath := findTestWinDivertDLL()
	if dllPath == "" {
		t.Skip("WinDivert.dll not found on host; skipping offline WinDivertHelperEvalFilter verification")
	}

	dll := syscall.NewLazyDLL(dllPath)
	if err := dll.Load(); err != nil {
		t.Fatalf("load %s: %v", dllPath, err)
	}
	procCompile := dll.NewProc("WinDivertHelperCompileFilter")
	procEval := dll.NewProc("WinDivertHelperEvalFilter")

	filterBytes := append([]byte(winDivertFilter), 0)
	compiledObj := make([]byte, 4096)
	var errPtr uintptr
	var errPos uint32
	ret, _, callErr := procCompile.Call(
		uintptr(unsafe.Pointer(&filterBytes[0])),
		uintptr(winDivertLayerNetwork),
		uintptr(unsafe.Pointer(&compiledObj[0])),
		uintptr(len(compiledObj)),
		uintptr(unsafe.Pointer(&errPtr)),
		uintptr(unsafe.Pointer(&errPos)),
	)
	runtime.KeepAlive(filterBytes)
	if ret == 0 {
		t.Fatalf("WinDivertHelperCompileFilter failed at pos %d: %v (filter=%s)", errPos, callErr, winDivertFilter)
	}

	type testCase struct {
		name      string
		isV6      bool
		proto     uint8
		src       string
		dst       string
		srcPort   uint16
		dstPort   uint16
		flags     uint32
		intercept bool
	}

	cases := []testCase{
		// DHCPv4: must bypass (not intercepted)
		{name: "DHCPv4 Discover broadcast", proto: 17, src: "0.0.0.0", dst: "255.255.255.255", srcPort: 68, dstPort: 67, flags: addrFlagOutbound, intercept: false},
		{name: "DHCPv4 Unicast Renew RFC1918", proto: 17, src: "10.0.0.2", dst: "10.0.0.1", srcPort: 68, dstPort: 67, flags: addrFlagOutbound, intercept: false},
		{name: "DHCPv4 Unicast Renew public server", proto: 17, src: "10.0.0.2", dst: "198.51.100.1", srcPort: 68, dstPort: 67, flags: addrFlagOutbound, intercept: false},
		{name: "DHCPv4 Broadcast Rebind", proto: 17, src: "10.0.0.2", dst: "255.255.255.255", srcPort: 68, dstPort: 67, flags: addrFlagOutbound, intercept: false},
		{name: "DHCPv4 Server Reply (ICS)", proto: 17, src: "192.168.137.1", dst: "192.168.137.50", srcPort: 67, dstPort: 68, flags: addrFlagOutbound, intercept: false},

		// DHCPv6: must bypass
		{name: "DHCPv6 Solicit multicast", isV6: true, proto: 17, src: "fe80::1", dst: "ff02::1:2", srcPort: 546, dstPort: 547, flags: addrFlagOutbound | addrFlagIPv6, intercept: false},
		{name: "DHCPv6 Unicast Renew", isV6: true, proto: 17, src: "2001:db8::10", dst: "2001:db8::1", srcPort: 546, dstPort: 547, flags: addrFlagOutbound | addrFlagIPv6, intercept: false},
		{name: "DHCPv6 Server Reply", isV6: true, proto: 17, src: "fe80::1", dst: "fe80::2", srcPort: 547, dstPort: 546, flags: addrFlagOutbound | addrFlagIPv6, intercept: false},

		// IPv4 multicast 224.0.0.0/4 & limited broadcast 255.255.255.255: must bypass
		{name: "IPv4 mDNS 224.0.0.251", proto: 17, src: "10.0.0.2", dst: "224.0.0.251", srcPort: 5353, dstPort: 5353, flags: addrFlagOutbound, intercept: false},
		{name: "IPv4 LLMNR 224.0.0.252", proto: 17, src: "10.0.0.2", dst: "224.0.0.252", srcPort: 5355, dstPort: 5355, flags: addrFlagOutbound, intercept: false},
		{name: "IPv4 SSDP 239.255.255.250", proto: 17, src: "10.0.0.2", dst: "239.255.255.250", srcPort: 54321, dstPort: 1900, flags: addrFlagOutbound, intercept: false},
		{name: "IPv4 multicast lower bound 224.0.0.0", proto: 17, src: "10.0.0.2", dst: "224.0.0.0", srcPort: 12345, dstPort: 9999, flags: addrFlagOutbound, intercept: false},
		{name: "IPv4 multicast upper bound 239.255.255.255", proto: 17, src: "10.0.0.2", dst: "239.255.255.255", srcPort: 12345, dstPort: 9999, flags: addrFlagOutbound, intercept: false},
		{name: "IPv4 limited broadcast non-DHCP", proto: 17, src: "10.0.0.2", dst: "255.255.255.255", srcPort: 138, dstPort: 138, flags: addrFlagOutbound, intercept: false},

		// IPv6 multicast ff00::/8: must bypass
		{name: "IPv6 mDNS ff02::fb", isV6: true, proto: 17, src: "fe80::1", dst: "ff02::fb", srcPort: 5353, dstPort: 5353, flags: addrFlagOutbound | addrFlagIPv6, intercept: false},
		{name: "IPv6 SSDP ff05::c", isV6: true, proto: 17, src: "2001:db8::10", dst: "ff05::c", srcPort: 50000, dstPort: 1900, flags: addrFlagOutbound | addrFlagIPv6, intercept: false},
		{name: "IPv6 multicast lower bound ff00::", isV6: true, proto: 17, src: "fe80::1", dst: "ff00::", srcPort: 50000, dstPort: 50000, flags: addrFlagOutbound | addrFlagIPv6, intercept: false},

		// Cross-family DHCP port pairs must STILL be intercepted (only IPv4 gets 67/68, only IPv6 gets 546/547)
		{name: "IPv4 UDP 546->547 not DHCPv4", proto: 17, src: "10.0.0.2", dst: "1.1.1.1", srcPort: 546, dstPort: 547, flags: addrFlagOutbound, intercept: true},
		{name: "IPv4 UDP 547->546 not DHCPv4", proto: 17, src: "10.0.0.2", dst: "1.1.1.1", srcPort: 547, dstPort: 546, flags: addrFlagOutbound, intercept: true},
		{name: "IPv6 UDP 68->67 not DHCPv6", isV6: true, proto: 17, src: "2001:db8::10", dst: "2606:4700:4700::1111", srcPort: 68, dstPort: 67, flags: addrFlagOutbound | addrFlagIPv6, intercept: true},
		{name: "IPv6 UDP 67->68 not DHCPv6", isV6: true, proto: 17, src: "2001:db8::10", dst: "2606:4700:4700::1111", srcPort: 67, dstPort: 68, flags: addrFlagOutbound | addrFlagIPv6, intercept: true},

		// Exact boundary cases: must STILL be intercepted by kernel filter
		{name: "IPv4 just below multicast 223.255.255.255", proto: 17, src: "10.0.0.2", dst: "223.255.255.255", srcPort: 50000, dstPort: 53, flags: addrFlagOutbound, intercept: true},
		{name: "IPv4 Class E 240.0.0.1 (not multicast)", proto: 6, src: "10.0.0.2", dst: "240.0.0.1", srcPort: 50000, dstPort: 443, flags: addrFlagOutbound, intercept: true},
		{name: "IPv4 255.255.255.254 (not limited broadcast)", proto: 17, src: "10.0.0.2", dst: "255.255.255.254", srcPort: 50000, dstPort: 53, flags: addrFlagOutbound, intercept: true},
		{name: "IPv4 subnet directed broadcast 192.168.1.255", proto: 17, src: "192.168.1.10", dst: "192.168.1.255", srcPort: 138, dstPort: 138, flags: addrFlagOutbound, intercept: true},
		{name: "IPv4 non-DHCP unspecified src 0.0.0.0", proto: 17, src: "0.0.0.0", dst: "8.8.8.8", srcPort: 50000, dstPort: 53, flags: addrFlagOutbound, intercept: true},
		{name: "IPv6 non-DHCP unspecified src ::", isV6: true, proto: 17, src: "::", dst: "2001:4860:4860::8888", srcPort: 50000, dstPort: 53, flags: addrFlagOutbound | addrFlagIPv6, intercept: true},
		{name: "UDP single port 67 mismatch", proto: 17, src: "10.0.0.2", dst: "8.8.8.8", srcPort: 50000, dstPort: 67, flags: addrFlagOutbound, intercept: true},
		{name: "TCP ports 68->67 not excluded", proto: 6, src: "10.0.0.2", dst: "1.1.1.1", srcPort: 68, dstPort: 67, flags: addrFlagOutbound, intercept: true},

		// Normal internet traffic: must be intercepted
		{name: "IPv4 DNS UDP 53", proto: 17, src: "10.0.0.2", dst: "1.1.1.1", srcPort: 54321, dstPort: 53, flags: addrFlagOutbound, intercept: true},
		{name: "IPv4 HTTPS TCP 443", proto: 6, src: "10.0.0.2", dst: "203.0.113.46", srcPort: 54321, dstPort: 443, flags: addrFlagOutbound, intercept: true},
		{name: "IPv4 QUIC UDP 443", proto: 17, src: "10.0.0.2", dst: "203.0.113.46", srcPort: 54321, dstPort: 443, flags: addrFlagOutbound, intercept: true},
		{name: "IPv6 HTTPS TCP 443", isV6: true, proto: 6, src: "2001:db8::10", dst: "2606:4700:4700::1111", srcPort: 54321, dstPort: 443, flags: addrFlagOutbound | addrFlagIPv6, intercept: true},
		{name: "IPv6 QUIC UDP 443", isV6: true, proto: 17, src: "2001:db8::10", dst: "2606:4700:4700::1111", srcPort: 54321, dstPort: 443, flags: addrFlagOutbound | addrFlagIPv6, intercept: true},

		// Loopback & inbound: must bypass
		{name: "Loopback outbound", proto: 6, src: "127.0.0.1", dst: "127.0.0.1", srcPort: 50000, dstPort: 7890, flags: addrFlagOutbound | addrFlagLoopback, intercept: false},
		{name: "Inbound packet", proto: 6, src: "203.0.113.46", dst: "10.0.0.2", srcPort: 443, dstPort: 54321, flags: 0, intercept: false},
	}

	for _, tc := range cases {
		var pkt []byte
		if tc.isV6 {
			pkt = buildTestIPv6Packet(tc.proto, tc.src, tc.dst, tc.srcPort, tc.dstPort)
		} else {
			pkt = buildTestIPv4Packet(tc.proto, tc.src, tc.dst, tc.srcPort, tc.dstPort)
		}
		addr := WinDivertAddress{Flags: tc.flags}
		r, _, evalErr := procEval.Call(
			uintptr(unsafe.Pointer(&compiledObj[0])),
			uintptr(unsafe.Pointer(&pkt[0])),
			uintptr(len(pkt)),
			uintptr(unsafe.Pointer(&addr)),
		)
		runtime.KeepAlive(compiledObj)
		runtime.KeepAlive(pkt)
		runtime.KeepAlive(&addr)
		got := r != 0
		if !got && evalErr != syscall.Errno(0) && evalErr != nil {
			t.Fatalf("%s: WinDivertHelperEvalFilter error: %v", tc.name, evalErr)
		}
		if got != tc.intercept {
			t.Errorf("%s: filter match=%v, want %v", tc.name, got, tc.intercept)
		}
	}
}

func TestBridgeRecvFatalClosesHandleOnceWithoutDeadlock(t *testing.T) {
	b := New()
	var (
		shutdownCount atomic.Int32
		closeCount    atomic.Int32
		fatalCalled   atomic.Int32
		stateFalse    atomic.Int32
		recvTrigger   = make(chan struct{})
		closedCh      = make(chan struct{})
	)

	b.ops = &divertOps{
		open: func(_ []byte) (syscall.Handle, error) {
			return syscall.Handle(101), nil
		},
		recv: func(_ syscall.Handle, _ []byte, _ *WinDivertAddress) (uint32, error) {
			<-recvTrigger
			return 0, syscall.Errno(1617) // ERROR_DEVICE_REMOVED
		},
		send: func(_ syscall.Handle, pkt []byte, _ *WinDivertAddress) (uint32, error) {
			return uint32(len(pkt)), nil
		},
		shutdown: func(_ syscall.Handle, _ uint32) error {
			shutdownCount.Add(1)
			return nil
		},
		close: func(_ syscall.Handle) error {
			if closeCount.Add(1) == 1 {
				close(closedCh)
			}
			return nil
		},
		setParam: func(_ syscall.Handle, _ uint32, _ uint64) error { return nil },
	}

	err := b.Start(Config{
		MixedPort: 7890,
		Entries: []model.PerAppEntry{
			{Name: "Test", MatchMode: model.MatchModeProcessName, Pattern: "test.exe", Enabled: true},
		},
		OnStateChange: func(active bool, _ string) {
			if !active {
				stateFalse.Add(1)
			}
		},
		OnFatalError: func(_ string) {
			fatalCalled.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if !b.IsActive() {
		t.Fatal("expected bridge active after Start")
	}

	// Trigger fatal recv error AND race Stop() concurrently: must neither deadlock nor double-close.
	close(recvTrigger)
	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		b.Stop()
	}()

	select {
	case <-closedCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for WinDivert handle close on fatal recv")
	}
	select {
	case <-stopDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Stop() deadlocked with fatal packetLoop teardown")
	}

	if b.IsActive() {
		t.Fatal("bridge must not report active after fatal recv teardown")
	}
	if got := shutdownCount.Load(); got != 1 {
		t.Fatalf("shutdown called %d times, want 1", got)
	}
	if got := closeCount.Load(); got != 1 {
		t.Fatalf("close called %d times, want 1", got)
	}
	_ = fatalCalled.Load()
	_ = stateFalse.Load()
}

func TestBridgeSendFatalAndStreakCloseHandle(t *testing.T) {
	t.Run("fatal send errno closes handle even without recovery callback", func(t *testing.T) {
		b := New()
		var closeCount atomic.Int32
		closedCh := make(chan struct{})
		unblockRecv := make(chan struct{})
		var unblockOnce sync.Once

		b.ops = &divertOps{
			open: func(_ []byte) (syscall.Handle, error) { return syscall.Handle(201), nil },
			recv: func(_ syscall.Handle, _ []byte, _ *WinDivertAddress) (uint32, error) {
				<-unblockRecv
				return 0, syscall.Errno(995)
			},
			send: func(_ syscall.Handle, _ []byte, _ *WinDivertAddress) (uint32, error) {
				return 0, syscall.Errno(6) // ERROR_INVALID_HANDLE
			},
			shutdown: func(_ syscall.Handle, _ uint32) error {
				unblockOnce.Do(func() { close(unblockRecv) })
				return nil
			},
			close: func(_ syscall.Handle) error {
				if closeCount.Add(1) == 1 {
					close(closedCh)
				}
				return nil
			},
		}

		if err := b.Start(Config{
			MixedPort: 7890,
			Entries:   []model.PerAppEntry{{Name: "A", MatchMode: model.MatchModeProcessName, Pattern: "a.exe", Enabled: true}},
		}); err != nil {
			t.Fatalf("Start failed: %v", err)
		}

		b.stateMu.Lock()
		sess := b.session
		b.stateMu.Unlock()
		pkt := buildTestIPv4Packet(17, "10.0.0.2", "1.1.1.1", 50000, 53)
		addr := WinDivertAddress{Flags: addrFlagOutbound}
		sess.reinject(pkt, &addr, false)

		select {
		case <-closedCh:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for handle close after fatal WinDivertSend")
		}
		if got := closeCount.Load(); got != 1 {
			t.Fatalf("close count = %d, want 1", got)
		}
		if b.IsActive() {
			t.Fatal("bridge must be inactive after fatal WinDivertSend")
		}
	})

	t.Run("transient 1231/1232 errors are logged rate-limited without fatal teardown", func(t *testing.T) {
		b := New()
		unblockRecv := make(chan struct{})
		var unblockOnce sync.Once
		var mu sync.Mutex
		var logs []string
		var sendIdx atomic.Int32

		b.ops = &divertOps{
			open: func(_ []byte) (syscall.Handle, error) { return syscall.Handle(202), nil },
			recv: func(_ syscall.Handle, _ []byte, _ *WinDivertAddress) (uint32, error) {
				<-unblockRecv
				return 0, syscall.Errno(995)
			},
			send: func(_ syscall.Handle, _ []byte, _ *WinDivertAddress) (uint32, error) {
				if sendIdx.Add(1)%2 == 0 {
					return 0, syscall.Errno(1231)
				}
				return 0, syscall.Errno(1232)
			},
			shutdown: func(_ syscall.Handle, _ uint32) error {
				unblockOnce.Do(func() { close(unblockRecv) })
				return nil
			},
			close: func(_ syscall.Handle) error { return nil },
		}

		if err := b.Start(Config{
			MixedPort: 7890,
			Entries:   []model.PerAppEntry{{Name: "A", MatchMode: model.MatchModeProcessName, Pattern: "a.exe", Enabled: true}},
			LogFunc: func(_ int, msg string) {
				mu.Lock()
				logs = append(logs, msg)
				mu.Unlock()
			},
		}); err != nil {
			t.Fatalf("Start failed: %v", err)
		}

		b.stateMu.Lock()
		sess := b.session
		b.stateMu.Unlock()
		pkt := buildTestIPv4Packet(17, "10.0.0.2", "1.1.1.1", 50000, 53)
		addr := WinDivertAddress{Flags: addrFlagOutbound}
		for i := 0; i < 40; i++ {
			sess.reinject(pkt, &addr, false)
		}
		if !b.IsActive() {
			t.Fatal("transient route errors must not trigger fatal teardown")
		}
		b.Stop()

		mu.Lock()
		joined := strings.Join(logs, "\n")
		mu.Unlock()
		if !strings.Contains(joined, "errno=1231(NETWORK_UNREACHABLE)=20") || !strings.Contains(joined, "errno=1232(HOST_UNREACHABLE)=20") {
			t.Fatalf("expected rate-limited reinject error counts on flush, got logs:\n%s", joined)
		}
	})
}

func TestBridgeOldSessionUDPCannotReinjectIntoNewSession(t *testing.T) {
	b := New()
	var (
		nextHandle  atomic.Int64
		mu          sync.Mutex
		unblockers  = map[syscall.Handle]chan struct{}{}
		sendsByHdl  = map[syscall.Handle]int{}
	)

	b.ops = &divertOps{
		open: func(_ []byte) (syscall.Handle, error) {
			h := syscall.Handle(100 + nextHandle.Add(1))
			mu.Lock()
			unblockers[h] = make(chan struct{})
			mu.Unlock()
			return h, nil
		},
		recv: func(h syscall.Handle, _ []byte, _ *WinDivertAddress) (uint32, error) {
			mu.Lock()
			ch := unblockers[h]
			mu.Unlock()
			<-ch
			return 0, syscall.Errno(995)
		},
		send: func(h syscall.Handle, pkt []byte, _ *WinDivertAddress) (uint32, error) {
			mu.Lock()
			sendsByHdl[h]++
			mu.Unlock()
			return uint32(len(pkt)), nil
		},
		shutdown: func(h syscall.Handle, _ uint32) error {
			mu.Lock()
			ch := unblockers[h]
			if ch != nil {
				select {
				case <-ch:
				default:
					close(ch)
				}
			}
			mu.Unlock()
			return nil
		},
		close: func(_ syscall.Handle) error { return nil },
	}

	cfg := Config{
		MixedPort: 7890,
		Entries:   []model.PerAppEntry{{Name: "A", MatchMode: model.MatchModeProcessName, Pattern: "a.exe", Enabled: true}},
	}
	if err := b.Start(cfg); err != nil {
		t.Fatalf("Start #1 failed: %v", err)
	}
	b.stateMu.Lock()
	oldSess := b.session
	b.stateMu.Unlock()

	// Stop Session #1 and start Session #2 (handle 102).
	if err := b.Start(cfg); err != nil {
		t.Fatalf("Start #2 failed: %v", err)
	}
	defer b.Stop()

	// Simulate a delayed old udpReadLoop attempting to reinject on oldSess after Session #2 is active.
	pkt := buildUDPPacket(false, netip.MustParseAddr("1.1.1.1"), 53, netip.MustParseAddr("10.0.0.2"), 50000, []byte("dns-reply"))
	var addr WinDivertAddress
	oldSess.reinject(pkt, &addr, true)

	mu.Lock()
	newHdlSends := sendsByHdl[syscall.Handle(102)]
	oldHdlSends := sendsByHdl[syscall.Handle(101)]
	mu.Unlock()
	if newHdlSends != 0 || oldHdlSends != 0 {
		t.Fatalf("stale session reinjected packets: old=%d new=%d, want 0/0", oldHdlSends, newHdlSends)
	}
}

func TestBridgeStartWaitsForFatalCloseBeforeOpeningNewHandle(t *testing.T) {
	b := New()
	var (
		nextHandle    atomic.Int64
		mu            sync.Mutex
		events        []string
		recvTrigger   = make(chan struct{})
		closeEntered  = make(chan struct{})
		releaseClose  = make(chan struct{})
		secondUnblock = make(chan struct{})
	)

	b.ops = &divertOps{
		open: func(_ []byte) (syscall.Handle, error) {
			n := nextHandle.Add(1)
			mu.Lock()
			events = append(events, "open-"+strconv.FormatInt(n, 10))
			mu.Unlock()
			return syscall.Handle(300 + n), nil
		},
		recv: func(h syscall.Handle, _ []byte, _ *WinDivertAddress) (uint32, error) {
			if h == syscall.Handle(301) {
				<-recvTrigger
				return 0, syscall.Errno(1617)
			}
			<-secondUnblock
			return 0, syscall.Errno(995)
		},
		send: func(_ syscall.Handle, pkt []byte, _ *WinDivertAddress) (uint32, error) {
			return uint32(len(pkt)), nil
		},
		shutdown: func(h syscall.Handle, _ uint32) error {
			if h == syscall.Handle(302) {
				select {
				case <-secondUnblock:
				default:
					close(secondUnblock)
				}
			}
			return nil
		},
		close: func(h syscall.Handle) error {
			if h == syscall.Handle(301) {
				close(closeEntered)
				<-releaseClose
			}
			mu.Lock()
			events = append(events, "close-"+strconv.FormatUint(uint64(h-300), 10))
			mu.Unlock()
			return nil
		},
	}

	cfg := Config{
		MixedPort: 7890,
		Entries:   []model.PerAppEntry{{Name: "A", MatchMode: model.MatchModeProcessName, Pattern: "a.exe", Enabled: true}},
	}
	if err := b.Start(cfg); err != nil {
		t.Fatalf("Start #1 failed: %v", err)
	}

	// Trigger fatal error on Session #1 and wait until teardown is mid-Close.
	close(recvTrigger)
	select {
	case <-closeEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Session #1 close to start")
	}

	// Start #2 while Session #1 Close is still blocked: Open #2 MUST wait for Close #1!
	start2Done := make(chan error, 1)
	go func() {
		start2Done <- b.Start(cfg)
	}()

	time.Sleep(80 * time.Millisecond)
	mu.Lock()
	snapshot := append([]string(nil), events...)
	mu.Unlock()
	for _, ev := range snapshot {
		if ev == "open-2" {
			t.Fatalf("Start #2 opened a new handle before Session #1 finished closing: %v", snapshot)
		}
	}

	close(releaseClose)
	select {
	case err := <-start2Done:
		if err != nil {
			t.Fatalf("Start #2 failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Start #2 timed out after releasing Session #1 close")
	}
	b.Stop()

	mu.Lock()
	finalEvents := append([]string(nil), events...)
	mu.Unlock()
	if strings.Join(finalEvents, ",") != "open-1,close-1,open-2,close-2" {
		t.Fatalf("unexpected handle lifecycle order: %v", finalEvents)
	}
}

func TestBridgeShutdownFailureDoesNotStrandStopAndBlocksOverlap(t *testing.T) {
	b := New()
	b.stopWaitTimeout = 120 * time.Millisecond

	var (
		nextHandle  atomic.Int64
		closeCount  atomic.Int32
		recvEntered = make(chan struct{})
		unblockRecv = make(chan struct{})
		closedCh    = make(chan struct{})
		secondStop  = make(chan struct{})
	)

	b.ops = &divertOps{
		open: func(_ []byte) (syscall.Handle, error) {
			return syscall.Handle(400 + nextHandle.Add(1)), nil
		},
		recv: func(h syscall.Handle, _ []byte, _ *WinDivertAddress) (uint32, error) {
			if h == syscall.Handle(401) {
				select {
				case <-recvEntered:
				default:
					close(recvEntered)
				}
				<-unblockRecv
				return 0, syscall.Errno(995)
			}
			<-secondStop
			return 0, syscall.Errno(995)
		},
		send: func(_ syscall.Handle, pkt []byte, _ *WinDivertAddress) (uint32, error) {
			return uint32(len(pkt)), nil
		},
		shutdown: func(h syscall.Handle, _ uint32) error {
			if h == syscall.Handle(401) {
				return syscall.Errno(5) // ERROR_ACCESS_DENIED simulated shutdown failure
			}
			select {
			case <-secondStop:
			default:
				close(secondStop)
			}
			return nil
		},
		close: func(h syscall.Handle) error {
			if h == syscall.Handle(401) {
				if closeCount.Add(1) == 1 {
					close(closedCh)
				}
			}
			return nil
		},
	}

	cfg := Config{
		MixedPort: 7890,
		Entries:   []model.PerAppEntry{{Name: "A", MatchMode: model.MatchModeProcessName, Pattern: "a.exe", Enabled: true}},
	}
	if err := b.Start(cfg); err != nil {
		t.Fatalf("Start #1 failed: %v", err)
	}
	select {
	case <-recvEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for packetLoop to enter blocking WinDivertRecv")
	}

	// Stop() must return promptly after stopWaitTimeout instead of deadlocking forever.
	stopDone := make(chan struct{})
	go func() {
		defer close(stopDone)
		b.Stop()
	}()
	select {
	case <-stopDone:
	case <-time.After(1 * time.Second):
		t.Fatal("Stop() hung indefinitely after WinDivertShutdown failure")
	}

	// While old handle is still pinned, Start() MUST refuse to open a conflicting handle!
	if err := b.Start(cfg); err == nil {
		t.Fatal("Start() must refuse to open overlapping WinDivert handle while previous handle is still pinned")
	}
	if got := nextHandle.Load(); got != 1 {
		t.Fatalf("expected only 1 open call while pinned, got %d", got)
	}
	if got := closeCount.Load(); got != 0 {
		t.Fatalf("handle 401 must not be closed while recv is still blocked, got closeCount=%d", got)
	}

	// Once blocked recv finally exits, single owner finalizer closes handle 401 exact-once.
	close(unblockRecv)
	select {
	case <-closedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("finalizer failed to close handle 401 after recv exited")
	}
	if got := closeCount.Load(); got != 1 {
		t.Fatalf("closeCount = %d, want 1", got)
	}

	// Now Start() succeeds cleanly.
	if err := b.Start(cfg); err != nil {
		t.Fatalf("Start #2 after pinned handle exited failed: %v", err)
	}
	b.Stop()
}

func TestBridgeCloseFailureNotReportedAsSuccess(t *testing.T) {
	b := New()
	unblockRecv := make(chan struct{})
	var unblockOnce sync.Once
	var mu sync.Mutex
	var logs []string

	b.ops = &divertOps{
		open: func(_ []byte) (syscall.Handle, error) { return syscall.Handle(501), nil },
		recv: func(_ syscall.Handle, _ []byte, _ *WinDivertAddress) (uint32, error) {
			<-unblockRecv
			return 0, syscall.Errno(995)
		},
		send: func(_ syscall.Handle, pkt []byte, _ *WinDivertAddress) (uint32, error) {
			return uint32(len(pkt)), nil
		},
		shutdown: func(_ syscall.Handle, _ uint32) error {
			unblockOnce.Do(func() { close(unblockRecv) })
			return nil
		},
		close: func(_ syscall.Handle) error {
			return syscall.Errno(6) // ERROR_INVALID_HANDLE
		},
	}

	err := b.Start(Config{
		MixedPort: 7890,
		Entries:   []model.PerAppEntry{{Name: "A", MatchMode: model.MatchModeProcessName, Pattern: "a.exe", Enabled: true}},
		LogFunc: func(_ int, msg string) {
			mu.Lock()
			logs = append(logs, msg)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	b.Stop()

	mu.Lock()
	joined := strings.Join(logs, "\n")
	mu.Unlock()
	if strings.Contains(joined, "WinDivert handle closed") {
		t.Fatalf("must NOT log 'WinDivert handle closed' when WinDivertClose returns error:\n%s", joined)
	}
	if !strings.Contains(joined, "WinDivertClose failed") {
		t.Fatalf("expected 'WinDivertClose failed' diagnostic log, got:\n%s", joined)
	}
}

func TestBridgeEmptyAllowlistStandbyNotActive(t *testing.T) {
	b := New()
	var openCalls atomic.Int32
	b.ops = &divertOps{
		open: func(_ []byte) (syscall.Handle, error) {
			openCalls.Add(1)
			return syscall.Handle(601), nil
		},
	}
	if err := b.Start(Config{MixedPort: 7890, BypassMode: false, Entries: nil}); err != nil {
		t.Fatalf("Start standby failed: %v", err)
	}
	defer b.Stop()

	if openCalls.Load() != 0 {
		t.Fatalf("empty allowlist standby must not open WinDivert handle, openCalls=%d", openCalls.Load())
	}
	if b.IsActive() {
		t.Fatal("standby bridge with no WinDivert handle must report IsActive()=false")
	}
	if !b.IsStandby() {
		t.Fatal("standby bridge must report IsStandby()=true")
	}
}

type fakePacketConn struct {
	mu      sync.Mutex
	written [][]byte
	closed  chan struct{}
}

func (f *fakePacketConn) ReadFrom(_ []byte) (int, net.Addr, error) {
	<-f.closed
	return 0, nil, net.ErrClosed
}
func (f *fakePacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	f.mu.Lock()
	f.written = append(f.written, append([]byte(nil), p...))
	f.mu.Unlock()
	return len(p), nil
}
func (f *fakePacketConn) Close() error {
	select {
	case <-f.closed:
	default:
		close(f.closed)
	}
	return nil
}
func (f *fakePacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345} }
func (f *fakePacketConn) SetDeadline(_ time.Time) error      { return nil }
func (f *fakePacketConn) SetReadDeadline(_ time.Time) error  { return nil }
func (f *fakePacketConn) SetWriteDeadline(_ time.Time) error { return nil }

type slowBurstUDPDialer struct {
	calls   atomic.Int32
	started chan struct{}
	release chan struct{}
	conn    *fakePacketConn
}

func (d *slowBurstUDPDialer) DialContext(_ context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	return nil, syscall.EINVAL
}

func (d *slowBurstUDPDialer) ListenPacket(_ context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	if d.calls.Add(1) == 1 {
		close(d.started)
	}
	<-d.release
	return d.conn, nil
}

func TestBridgeUDPStartBurstSingleflight(t *testing.T) {
	dialer := &slowBurstUDPDialer{
		started: make(chan struct{}),
		release: make(chan struct{}),
		conn:    &fakePacketConn{closed: make(chan struct{})},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sess := &bridgeSession{
		bridge:      New(),
		gen:         1,
		cfg:         Config{ProxyDialer: dialer},
		ctx:         ctx,
		cancel:      cancel,
		done:        make(chan struct{}),
		udpSesses:   make(map[udpKey]*udpSession),
		udpInflight: make(map[udpKey]*udpPendingCreate),
	}

	srcIP := netip.MustParseAddr("10.0.0.2")
	dstIP := netip.MustParseAddr("1.1.1.1")

	var wg sync.WaitGroup
	wg.Add(32)
	for i := 0; i < 32; i++ {
		payload := []byte("pkt-" + strconv.Itoa(i))
		go func() {
			defer wg.Done()
			sess.forwardUDP(false, srcIP, 55555, dstIP, 53, 9, 0, payload)
		}()
	}

	<-dialer.started
	time.Sleep(40 * time.Millisecond)
	close(dialer.release)
	wg.Wait()
	_ = dialer.conn.Close()

	if got := dialer.calls.Load(); got != 1 {
		t.Fatalf("32 burst UDP packets triggered %d ListenPacket calls, want 1", got)
	}
	dialer.conn.mu.Lock()
	writtenCount := len(dialer.conn.written)
	dialer.conn.mu.Unlock()
	if writtenCount == 0 || writtenCount > maxUDPQueuedPerKey {
		t.Fatalf("unexpected flushed packet count = %d (want 1..%d)", writtenCount, maxUDPQueuedPerKey)
	}
	if got := sess.udpQueueDrops.Load(); got == 0 {
		t.Fatalf("expected burst overflow to record udpQueueDrops > 0, got %d", got)
	}
}

func TestBridgeStopTimeoutCoversBlockingShutdown(t *testing.T) {
	b := New()
	b.stopWaitTimeout = 25 * time.Millisecond

	entered := make(chan struct{})
	release := make(chan struct{})
	stopped := make(chan struct{})

	b.ops = &divertOps{
		open: func([]byte) (syscall.Handle, error) { return syscall.Handle(611), nil },
		recv: func(syscall.Handle, []byte, *WinDivertAddress) (uint32, error) {
			<-release
			return 0, syscall.Errno(995)
		},
		shutdown: func(syscall.Handle, uint32) error {
			close(entered)
			<-release
			return nil
		},
		close: func(syscall.Handle) error { return nil },
	}

	if err := b.Start(Config{BypassMode: true}); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	go func() {
		defer close(stopped)
		b.Stop()
	}()

	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("timed out waiting for WinDivertShutdown to start")
	}

	select {
	case <-stopped:
		close(release)
	case <-time.After(150 * time.Millisecond):
		close(release)
		<-stopped
		t.Fatalf("Stop() remained blocked beyond stopWaitTimeout (%v) while shutdown stalled", b.stopWaitTimeout)
	}
}

func TestBridgeRefusesRestartAfterUnconfirmedRelease(t *testing.T) {
	b := New()
	var opens atomic.Int32
	var once [2]sync.Once
	recvDone := []chan struct{}{make(chan struct{}), make(chan struct{})}

	b.ops = &divertOps{
		open: func([]byte) (syscall.Handle, error) {
			return syscall.Handle(opens.Add(1)), nil
		},
		recv: func(h syscall.Handle, _ []byte, _ *WinDivertAddress) (uint32, error) {
			<-recvDone[h-1]
			return 0, syscall.Errno(995)
		},
		shutdown: func(h syscall.Handle, _ uint32) error {
			once[h-1].Do(func() { close(recvDone[h-1]) })
			if h == 1 {
				return syscall.Errno(31)
			}
			return nil
		},
		close: func(h syscall.Handle) error {
			if h == 1 {
				return syscall.Errno(31)
			}
			return nil
		},
	}

	cfg := Config{BypassMode: true}
	if err := b.Start(cfg); err != nil {
		t.Fatalf("Start #1 failed: %v", err)
	}
	defer b.Stop()

	b.Stop()
	if err := b.Start(cfg); err == nil || opens.Load() > 1 {
		t.Fatalf("expected Start #2 to refuse overlapping handle after unconfirmed release: opens=%d err=%v", opens.Load(), err)
	}
}

type orderedPacketConn struct {
	fakePacketConn
	entered chan struct{}
	release chan struct{}
	orderMu sync.Mutex
	order   string
}

func (c *orderedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if string(p) == "A" {
		close(c.entered)
		<-c.release
	}
	c.orderMu.Lock()
	c.order += string(p)
	c.orderMu.Unlock()
	return c.fakePacketConn.WriteTo(p, addr)
}

func TestBridgeUDPFlushPreservesFIFOOrder(t *testing.T) {
	conn := &orderedPacketConn{
		fakePacketConn: fakePacketConn{closed: make(chan struct{})},
		entered:        make(chan struct{}),
		release:        make(chan struct{}),
	}
	defer conn.Close()

	dialer := &slowBurstUDPDialer{
		started: make(chan struct{}),
		release: make(chan struct{}),
		conn:    &conn.fakePacketConn,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Wrap dialer to return orderedPacketConn directly.
	ordDialer := &orderedUDPDialer{base: dialer, conn: conn}
	sess := &bridgeSession{
		bridge:      New(),
		gen:         1,
		cfg:         Config{ProxyDialer: ordDialer},
		ctx:         ctx,
		cancel:      cancel,
		done:        make(chan struct{}),
		udpSesses:   make(map[udpKey]*udpSession),
		udpInflight: make(map[udpKey]*udpPendingCreate),
	}

	send := func(payload string) {
		sess.forwardUDP(false, netip.MustParseAddr("192.0.2.1"), 54555, netip.MustParseAddr("198.51.100.1"), 53, 1, 0, []byte(payload))
	}

	firstDone := make(chan struct{})
	thirdDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		send("A")
	}()
	<-dialer.started
	send("B")
	close(dialer.release)
	<-conn.entered

	go func() {
		defer close(thirdDone)
		send("C")
	}()
	select {
	case <-thirdDone:
	case <-time.After(100 * time.Millisecond):
	}
	close(conn.release)
	<-firstDone
	<-thirdDone

	conn.orderMu.Lock()
	got := conn.order
	conn.orderMu.Unlock()
	if got != "ABC" || dialer.calls.Load() != 1 {
		t.Fatalf("UDP FIFO flush mismatch: order=%q calls=%d, want ABC / 1", got, dialer.calls.Load())
	}
}

type orderedUDPDialer struct {
	base *slowBurstUDPDialer
	conn *orderedPacketConn
}

func (d *orderedUDPDialer) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	return d.base.DialContext(ctx, network, dest)
}

func (d *orderedUDPDialer) ListenPacket(ctx context.Context, dest M.Socksaddr) (net.PacketConn, error) {
	_, err := d.base.ListenPacket(ctx, dest)
	if err != nil {
		return nil, err
	}
	return d.conn, nil
}

type chanOrderPacketConn struct {
	fakePacketConn
	sent chan byte
}

func (c *chanOrderPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.sent <- p[0]
	return len(p), nil
}

func TestBridgeUDPReceiveDispatchPreservesOrder(t *testing.T) {
	oldProcs := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(oldProcs)

	conn := &chanOrderPacketConn{
		fakePacketConn: fakePacketConn{closed: make(chan struct{})},
		sent:           make(chan byte, 8),
	}
	key := udpKey{srcIP: netip.MustParseAddr("192.0.2.1"), srcPort: 54555}
	sess := &udpSession{key: key, conn: conn}
	bs := &bridgeSession{
		ctx:       context.Background(),
		cfg:       Config{ProxyDialer: &slowBurstUDPDialer{}},
		udpSesses: map[udpKey]*udpSession{key: sess},
	}

	const input = "ABCDEFGH"
	for i := 0; i < len(input); i++ {
		pkt := buildTestIPv4Packet(17, "192.0.2.1", "8.8.8.8", 54555, 53)
		pkt[28] = input[i]
		bs.handleOutboundPacket(pkt, &WinDivertAddress{Flags: addrFlagOutbound})
	}

	var got []byte
	for i := 0; i < len(input); i++ {
		select {
		case b := <-conn.sent:
			got = append(got, b)
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for UDP write #%d (got=%q)", i, got)
		}
	}
	if string(got) != input {
		t.Fatalf("UDP dispatch order = %q, want %q", string(got), input)
	}
}

func TestBridgeUDPReadExitCancelsChildContext(t *testing.T) {
	parentCtx, parentCancel := context.WithCancel(context.Background())
	defer parentCancel()

	childCtx, childCancel := context.WithCancel(parentCtx)
	conn := &fakePacketConn{closed: make(chan struct{})}
	_ = conn.Close()

	key := udpKey{srcIP: netip.MustParseAddr("192.0.2.1"), srcPort: 54556}
	sess := &udpSession{
		key:    key,
		conn:   conn,
		cancel: childCancel,
	}
	bs := &bridgeSession{
		ctx:       parentCtx,
		udpSesses: map[udpKey]*udpSession{key: sess},
	}

	bs.udpReadLoop(childCtx, sess)

	if childCtx.Err() == nil {
		t.Fatal("udpReadLoop exit did not cancel session child context")
	}
	if parentCtx.Err() != nil {
		t.Fatal("udpReadLoop exit unexpectedly cancelled parent context")
	}
	bs.udpMu.Lock()
	_, stillPresent := bs.udpSesses[key]
	bs.udpMu.Unlock()
	if stillPresent {
		t.Fatal("udpReadLoop exit did not remove session from udpSesses")
	}
}
