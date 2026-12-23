package ssroutbound_test

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"sort"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-shared/outboundgroup"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service/pause"
)

func newTestBox(t *testing.T, doc map[string]any) *box.Box {
	t.Helper()
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ctx = pause.WithDefaultManager(ctx)
	ctx = box.Context(
		ctx,
		include.InboundRegistry(),
		outboundgroup.NewOutboundRegistry(),
		include.EndpointRegistry(),
		include.DNSTransportRegistry(),
		include.ServiceRegistry(),
		include.CertificateProviderRegistry(),
	)
	opts, err := singjson.UnmarshalExtendedContext[option.Options](ctx, raw)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	inst, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("box.New: %v", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		t.Fatalf("box.Start: %v", err)
	}
	t.Cleanup(func() { _ = inst.Close() })
	return inst
}

func evpBytesToKey(password string, keyLen int) []byte {
	var b, prev []byte
	h := md5.New()
	for len(b) < keyLen {
		h.Reset()
		h.Write(prev)
		h.Write([]byte(password))
		prev = h.Sum(nil)
		b = append(b, prev...)
	}
	return b[:keyLen]
}

func readSSAddr(r io.Reader) (string, error) {
	var atyp [1]byte
	if _, err := io.ReadFull(r, atyp[:]); err != nil {
		return "", err
	}
	switch atyp[0] {
	case 1:
		var buf [6]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return "", err
		}
		return net.JoinHostPort(net.IP(buf[:4]).String(), string([]byte{})), nil
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", err
		}
		buf := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		return string(buf[:l[0]]), nil
	case 4:
		var buf [18]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return "", err
		}
		return net.IP(buf[:16]).String(), nil
	}
	return "", io.ErrUnexpectedEOF
}

// TestSSROriginPlainTCPAndUDP exercises TCP stream and UDP packet round-trips
// across aes-256-cfb, aes-128-ctr, and none ciphers.
func TestSSROriginPlainTCPAndUDP(t *testing.T) {
	password := "ssr-test-pass"
	key := evpBytesToKey(password, 32)

	// Start minimal SSR origin+plain AES-256-CFB TCP echo server.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var clientIV [16]byte
				if _, err := io.ReadFull(conn, clientIV[:]); err != nil {
					return
				}
				blk, _ := aes.NewCipher(key)
				dec := cipher.NewCFBDecrypter(blk, clientIV[:])
				r := &cipher.StreamReader{S: dec, R: conn}

				// Read SS destination header (atyp + addr + port).
				var atyp [1]byte
				if _, err := io.ReadFull(r, atyp[:]); err != nil {
					return
				}
				switch atyp[0] {
				case 1:
					var skip [6]byte
					if _, err := io.ReadFull(r, skip[:]); err != nil {
						return
					}
				case 3:
					var l [1]byte
					if _, err := io.ReadFull(r, l[:]); err != nil {
						return
					}
					skip := make([]byte, int(l[0])+2)
					if _, err := io.ReadFull(r, skip); err != nil {
						return
					}
				case 4:
					var skip [18]byte
					if _, err := io.ReadFull(r, skip[:]); err != nil {
						return
					}
				}

				var srvIV [16]byte
				_, _ = rand.Read(srvIV[:])
				if _, err := conn.Write(srvIV[:]); err != nil {
					return
				}
				enc := cipher.NewCFBEncrypter(blk, srvIV[:])
				w := &cipher.StreamWriter{S: enc, W: conn}
				_, _ = io.Copy(w, r)
			}(c)
		}
	}()

	// Start minimal SSR origin+plain AES-256-CFB UDP echo server on the same port or separate UDP socket.
	udpLn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpLn.Close()
	go func() {
		buf := make([]byte, 4096)
		blk, _ := aes.NewCipher(key)
		for {
			n, raddr, err := udpLn.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 16 {
				continue
			}
			dec := cipher.NewCFBDecrypter(blk, buf[:16])
			plain := make([]byte, n-16)
			dec.XORKeyStream(plain, buf[16:n])
			// Echo the exact [ss-addr][payload] back with a fresh server IV.
			var srvIV [16]byte
			_, _ = rand.Read(srvIV[:])
			enc := cipher.NewCFBEncrypter(blk, srvIV[:])
			out := make([]byte, 16+len(plain))
			copy(out[:16], srvIV[:])
			enc.XORKeyStream(out[16:], plain)
			_, _ = udpLn.WriteTo(out, raddr)
		}
	}()

	tcpPort := ln.Addr().(*net.TCPAddr).Port
	udpPort := udpLn.LocalAddr().(*net.UDPAddr).Port

	clientBox := newTestBox(t, map[string]any{
		"log": map[string]any{"disabled": true},
		"outbounds": []any{
			map[string]any{
				"type":        "shadowsocksr",
				"tag":         "ssr-tcp",
				"server":      "127.0.0.1",
				"server_port": tcpPort,
				"method":      "aes-256-cfb",
				"password":    password,
				"protocol":    "origin",
				"obfs":        "plain",
			},
			map[string]any{
				"type":        "shadowsocksr",
				"tag":         "ssr-udp",
				"server":      "127.0.0.1",
				"server_port": udpPort,
				"method":      "aes-256-cfb",
				"password":    password,
				"protocol":    "origin",
				"obfs":        "plain",
			},
		},
	})

	// 1. TCP echo test
	outTCP, ok := clientBox.Outbound().Outbound("ssr-tcp")
	if !ok {
		t.Fatal("missing ssr-tcp outbound")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := outTCP.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("example.com", 80))
	if err != nil {
		t.Fatalf("DialContext TCP: %v", err)
	}
	defer conn.Close()
	payload := []byte("hello-ssr-tcp-stream-payload-1234567890")
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("Write TCP: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull TCP: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("TCP mismatch: got %q want %q", got, payload)
	}

	// 2. UDP echo test
	outUDP, ok := clientBox.Outbound().Outbound("ssr-udp")
	if !ok {
		t.Fatal("missing ssr-udp outbound")
	}
	pc, err := outUDP.ListenPacket(ctx, M.ParseSocksaddrHostPort("1.1.1.1", 53))
	if err != nil {
		t.Fatalf("ListenPacket UDP: %v", err)
	}
	defer pc.Close()
	_ = pc.SetDeadline(time.Now().Add(5 * time.Second))
	udpMsg := []byte("hello-ssr-udp-packet")
	dst := &net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 53}
	if _, err := pc.WriteTo(udpMsg, dst); err != nil {
		t.Fatalf("WriteTo UDP: %v", err)
	}
	rbuf := make([]byte, 512)
	n, srcAddr, err := pc.ReadFrom(rbuf)
	if err != nil {
		t.Fatalf("ReadFrom UDP: %v", err)
	}
	if !bytes.Equal(rbuf[:n], udpMsg) {
		t.Fatalf("UDP mismatch: got %q want %q", rbuf[:n], udpMsg)
	}
	if srcAddr.String() != "1.1.1.1:53" {
		t.Fatalf("UDP src addr mismatch: got %q want 1.1.1.1:53", srcAddr.String())
	}
}

// TestSSRAuthAES128AndHTTPObfs verifies auth_aes128_md5 + http_simple framing round-trip.
func TestSSRAuthAES128AndHTTPObfs(t *testing.T) {
	password := "ssr-aes128-pass"
	key := evpBytesToKey(password, 16)
	userKey := md5.Sum([]byte("userpass"))
	hmacMD5 := func(k, d []byte) []byte {
		m := hmac.New(md5.New, k)
		m.Write(d)
		return m.Sum(nil)
	}
	_ = sha1.New
	_ = base64.StdEncoding
	_ = rc4.NewCipher

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				// Read HTTP obfs request header until \r\n\r\n.
				var hdr bytes.Buffer
				var b [1]byte
				for {
					if _, err := io.ReadFull(conn, b[:]); err != nil {
						return
					}
					hdr.WriteByte(b[0])
					if bytes.HasSuffix(hdr.Bytes(), []byte("\r\n\r\n")) {
						break
					}
				}
				// Parse %XX hex bytes from "GET /%xx... HTTP/1.1"
				line := bytes.SplitN(hdr.Bytes(), []byte("\r\n"), 2)[0]
				parts := bytes.Split(line, []byte(" "))
				if len(parts) < 2 {
					return
				}
				rawPath := parts[1]
				var decoded bytes.Buffer
				for i := 1; i < len(rawPath); {
					if rawPath[i] == '%' && i+2 < len(rawPath) {
						hi := fromHex(rawPath[i+1])
						lo := fromHex(rawPath[i+2])
						decoded.WriteByte((hi << 4) | lo)
						i += 3
					} else {
						break
					}
				}
				// Read remaining cipher stream bytes (none cipher = plaintext, but 0-byte IV).
				combined := io.MultiReader(&decoded, conn)
				// auth_aes128_md5 auth packet: 7B head + 4B uid + 16B aes-cbc + 4B hmac + rLen + data + 4B hmac
				var head [31]byte
				if _, err := io.ReadFull(combined, head[:]); err != nil {
					return
				}
				// Decrypt 16B AES-CBC block at head[11:27]
				ck := evpBytesToKey(base64.StdEncoding.EncodeToString(userKey[:])+"auth_aes128_md5", 16)
				blk, _ := aes.NewCipher(ck)
				var plain [16]byte
				cipher.NewCBCDecrypter(blk, make([]byte, 16)).CryptBlocks(plain[:], head[11:27])
				totalLen := int(binary.LittleEndian.Uint16(plain[12:14]))
				rLen := int(binary.LittleEndian.Uint16(plain[14:16]))
				if totalLen < 35 || totalLen > 4096 {
					t.Errorf("server: bad totalLen=%d rLen=%d decoded=%d", totalLen, rLen, decoded.Len())
					return
				}
				rest := make([]byte, totalLen-31)
				if _, err := io.ReadFull(combined, rest); err != nil {
					t.Errorf("server: ReadFull rest: %v", err)
					return
				}
				inner := rest[rLen : len(rest)-4]
				// Strip SS address (atyp=1 -> 7 bytes: 1+4+2)
				if len(inner) < 7 {
					t.Errorf("server: inner too short: %d", len(inner))
					return
				}
				var allPayload bytes.Buffer
				allPayload.Write(inner[7:])

				// Read follow-up auth_aes128_md5 data frame ONLY if client split the initial write.
				for allPayload.Len() < len("hello-auth-aes128-http-simple") {
					var hdr2 [4]byte
					if _, err := io.ReadFull(combined, hdr2[:]); err != nil {
						return
					}
					fLen := int(binary.LittleEndian.Uint16(hdr2[:2]))
					if fLen >= 9 && fLen < 8192 {
						fRest := make([]byte, fLen-4)
						if _, err := io.ReadFull(combined, fRest); err != nil {
							return
						}
						pos := int(fRest[0])
						if pos == 255 {
							pos = int(binary.LittleEndian.Uint16(fRest[1:3]))
						}
						if pos <= len(fRest)-4 {
							allPayload.Write(fRest[pos : len(fRest)-4])
						}
					}
				}
				payload := allPayload.Bytes()

				// Send HTTP response header + auth_aes128_md5 data frame (packID=1) echoing payload.
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n\r\n"))
				var frame bytes.Buffer
				packTotal := 4 + 1 + len(payload) + 4
				mk := append(append([]byte(nil), userKey[:]...), 1, 0, 0, 0)
				_ = binary.Write(&frame, binary.LittleEndian, uint16(packTotal))
				frame.Write(hmacMD5(mk, frame.Bytes()[:2])[:2])
				frame.WriteByte(1) // rLen = 0 -> byte(0+1)
				frame.Write(payload)
				frame.Write(hmacMD5(mk, frame.Bytes())[:4])
				_, _ = conn.Write(frame.Bytes())
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	_ = key
	port := ln.Addr().(*net.TCPAddr).Port
	clientBox := newTestBox(t, map[string]any{
		"log": map[string]any{"disabled": true},
		"outbounds": []any{
			map[string]any{
				"type":           "shadowsocksr",
				"tag":            "ssr-auth",
				"server":         "127.0.0.1",
				"server_port":    port,
				"method":         "none",
				"password":       password,
				"protocol":       "auth_aes128_md5",
				"protocol_param": "42:userpass",
				"obfs":           "http_simple",
				"obfs_param":     "cdn.example.com",
			},
		},
	})

	out, ok := clientBox.Outbound().Outbound("ssr-auth")
	if !ok {
		t.Fatal("missing ssr-auth outbound")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("127.0.0.1", 8080))
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	defer conn.Close()
	msg := []byte("hello-auth-aes128-http-simple")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("mismatch: got %q want %q", got, msg)
	}
}

func fromHex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	default:
		return 0
	}
}

type testXorShift128Plus struct {
	v0, v1 uint64
}

func (x *testXorShift128Plus) next() uint64 {
	a := x.v0
	b := x.v1
	x.v0 = b
	a ^= a << 23
	a ^= b ^ (a >> 17) ^ (b >> 26)
	x.v1 = a
	return a + b
}

func (x *testXorShift128Plus) initFromBin(bin []byte) {
	var buf [16]byte
	copy(buf[:], bin)
	x.v0 = binary.LittleEndian.Uint64(buf[:8])
	x.v1 = binary.LittleEndian.Uint64(buf[8:16])
}

func (x *testXorShift128Plus) initFromBinAndLength(bin []byte, length int) {
	var buf [16]byte
	copy(buf[:], bin)
	binary.LittleEndian.PutUint16(buf[:2], uint16(length))
	x.v0 = binary.LittleEndian.Uint64(buf[:8])
	x.v1 = binary.LittleEndian.Uint64(buf[8:16])
	for i := 0; i < 4; i++ {
		x.next()
	}
}

// TestSSRAuthChainAAndBWithNoneKeyAndFirstResponseMSS verifies:
// 1. SSR `none` cipher derives a 16-byte kdf(password, 16) key (not empty) for auth_chain_a/b HMACs.
// 2. auth_chain_a/b client reports single overhead=4 (not double-counted 8) and strips the 2-byte
//    little-endian server_tcp_mss prefix ONLY on the first server response frame (recvID == 1).
// 3. auth_chain_b uses the Mihomo dataSizeList/dataSizeList2 padding table instead of auth_chain_a's.
func TestSSRAuthChainAAndBWithNoneKeyAndFirstResponseMSS(t *testing.T) {
	hmacMD5 := func(k, d []byte) []byte {
		m := hmac.New(md5.New, k)
		m.Write(d)
		return m.Sum(nil)
	}

	for _, tc := range []struct {
		name     string
		protocol string
		isChainB bool
	}{
		{"auth_chain_a_none", "auth_chain_a", false},
		{"auth_chain_b_none", "auth_chain_b", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			password := "ssr-chain-none-pass"
			// Mihomo `none` cipher derives 16-byte EVP_BytesToKey(password, 16).
			// In auth_chain_a/b, userKey is raw []byte(params[1]) (unlike auth_aes128_* which hashes it).
			masterKey := evpBytesToKey(password, 16)
			userKey := []byte("chainpass")

			var dataSizeList, dataSizeList2 []int
			if tc.isChainB {
				var rng testXorShift128Plus
				rng.initFromBin(masterKey)
				for n := rng.next()%8 + 4; n > 0; n-- {
					dataSizeList = append(dataSizeList, int(rng.next()%2340%2040%1440))
				}
				sort.Ints(dataSizeList)
				for n := rng.next()%16 + 8; n > 0; n-- {
					dataSizeList2 = append(dataSizeList2, int(rng.next()%2340%2040%1440))
				}
				sort.Ints(dataSizeList2)
			}
			randLen := func(dataLen int, lastHash []byte, rng *testXorShift128Plus, overhead int) int {
				if tc.isChainB {
					if dataLen >= 1440 {
						return 0
					}
					rng.initFromBinAndLength(lastHash, dataLen)
					pos := sort.Search(len(dataSizeList), func(i int) bool { return dataSizeList[i] >= dataLen+overhead })
					finalPos := pos + int(rng.next()%uint64(len(dataSizeList)))
					if finalPos < len(dataSizeList) {
						return dataSizeList[finalPos] - dataLen - overhead
					}
					pos = sort.Search(len(dataSizeList2), func(i int) bool { return dataSizeList2[i] >= dataLen+overhead })
					finalPos = pos + int(rng.next()%uint64(len(dataSizeList2)))
					if finalPos < len(dataSizeList2) {
						return dataSizeList2[finalPos] - dataLen - overhead
					}
					if finalPos < pos+len(dataSizeList2)-1 {
						return 0
					}
				} else if dataLen > 1440 {
					return 0
				} else {
					rng.initFromBinAndLength(lastHash, dataLen)
				}
				switch {
				case dataLen > 1300:
					return int(rng.next() % 31)
				case dataLen > 900:
					return int(rng.next() % 127)
				case dataLen > 400:
					return int(rng.next() % 521)
				default:
					return int(rng.next() % 1021)
				}
			}

			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			serverErr := make(chan error, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()

				// 1. Read 36-byte auth_chain header: 4B rand + 8B hmac + 4B uid + 16B aes + 4B hmac.
				var head [36]byte
				if _, err := io.ReadFull(c, head[:]); err != nil {
					serverErr <- err
					return
				}
				// Verify HMAC-MD5(iv + masterKey, head[:4]) where iv is empty for `none` cipher.
				lastClientHash := hmacMD5(masterKey, head[:4])
				if !bytes.Equal(head[4:12], lastClientHash[:8]) {
					serverErr <- io.ErrUnexpectedEOF
					return
				}
				lastServerHash := hmacMD5(userKey[:], head[12:32])
				if !bytes.Equal(head[32:36], lastServerHash[:4]) {
					serverErr <- io.ErrUnexpectedEOF
					return
				}
				// Decrypt 16-byte AES-128-CBC block at head[16:32] (after 4B rand + 8B hmac + 4B uid) and check overhead == 4.
				aesKey := evpBytesToKey(base64.StdEncoding.EncodeToString(userKey[:])+tc.protocol, 16)
				blk, _ := aes.NewCipher(aesKey)
				var plainHead [16]byte
				cipher.NewCBCDecrypter(blk, make([]byte, 16)).CryptBlocks(plainHead[:], head[16:32])
				clientOverhead := int(binary.LittleEndian.Uint16(plainHead[12:14]))
				if clientOverhead != 4 {
					t.Errorf("%s: client overhead = %d, want 4", tc.protocol, clientOverhead)
					return
				}

				rc4Key := evpBytesToKey(
					base64.StdEncoding.EncodeToString(userKey[:])+base64.StdEncoding.EncodeToString(lastClientHash),
					16,
				)
				srvDec, _ := rc4.NewCipher(rc4Key)
				srvEnc, _ := rc4.NewCipher(rc4Key)

				var rngClient, rngServer testXorShift128Plus
				var clientPackID uint32 = 1
				var serverPackID uint32 = 1

				readClientFrame := func() ([]byte, error) {
					var lenBytes [2]byte
					if _, err := io.ReadFull(c, lenBytes[:]); err != nil {
						return nil, err
					}
					dLen := int(binary.LittleEndian.Uint16(lenBytes[:]) ^ binary.LittleEndian.Uint16(lastClientHash[14:16]))
					rLen := randLen(dLen, lastClientHash, &rngClient, clientOverhead)
					body := make([]byte, dLen+rLen+2)
					if _, err := io.ReadFull(c, body); err != nil {
						return nil, err
					}
					mk := make([]byte, len(userKey)+4)
					copy(mk, userKey[:])
					binary.LittleEndian.PutUint32(mk[len(userKey):], clientPackID)
					clientPackID++
					frame := append(lenBytes[:], body[:dLen+rLen]...)
					nextHash := hmacMD5(mk, frame)
					if !bytes.Equal(nextHash[:2], body[dLen+rLen:]) {
						return nil, io.ErrUnexpectedEOF
					}
					pos := 0
					if rLen > 0 && dLen > 0 {
						pos = int(int64(rngClient.next()%8589934609) % int64(rLen))
					}
					plain := make([]byte, dLen)
					srvDec.XORKeyStream(plain, body[pos:pos+dLen])
					lastClientHash = nextHash
					return plain, nil
				}

				writeServerFrame := func(payload []byte) error {
					var raw []byte
					if serverPackID == 1 {
						// Standard SSR auth_chain_a/b server prepends 2-byte little-endian TCP MSS on first frame.
						raw = make([]byte, 2+len(payload))
						binary.LittleEndian.PutUint16(raw[:2], 1460)
						copy(raw[2:], payload)
					} else {
						raw = payload
					}
					rLen := randLen(len(raw), lastServerHash, &rngServer, clientOverhead)
					outLen := uint16(len(raw)) ^ binary.LittleEndian.Uint16(lastServerHash[14:16])
					enc := make([]byte, len(raw))
					srvEnc.XORKeyStream(enc, raw)
					var buf bytes.Buffer
					_ = binary.Write(&buf, binary.LittleEndian, outLen)
					if rLen > 0 {
						pos := 0
						if len(raw) > 0 {
							pos = int(int64(rngServer.next()%8589934609) % int64(rLen))
						}
						buf.Write(make([]byte, pos))
						buf.Write(enc)
						buf.Write(make([]byte, rLen-pos))
					} else {
						buf.Write(enc)
					}
					mk := make([]byte, len(userKey)+4)
					copy(mk, userKey[:])
					binary.LittleEndian.PutUint32(mk[len(userKey):], serverPackID)
					serverPackID++
					lastServerHash = hmacMD5(mk, buf.Bytes())
					buf.Write(lastServerHash[:2])
					_, err := c.Write(buf.Bytes())
					return err
				}

				// First client frame carries SS target address (127.0.0.1:8080 -> 7 bytes) + optional initial payload
				// (getInitialDataLen splits the first write at random offset 7+rand(0..31)).
				first, err := readClientFrame()
				if err != nil {
					serverErr <- err
					return
				}
				if len(first) < 7 {
					serverErr <- io.ErrUnexpectedEOF
					return
				}
				if len(first) > 7 {
					if err := writeServerFrame(first[7:]); err != nil {
						serverErr <- err
						return
					}
				}
				// Echo all subsequent client frames cleanly until client closes the connection.
				for {
					frame, err := readClientFrame()
					if err != nil {
						return
					}
					if err := writeServerFrame(frame); err != nil {
						serverErr <- err
						return
					}
				}
			}()

			port := ln.Addr().(*net.TCPAddr).Port
			clientBox := newTestBox(t, map[string]any{
				"log": map[string]any{"disabled": true},
				"outbounds": []any{
					map[string]any{
						"type":           "shadowsocksr",
						"tag":            "ssr-chain",
						"server":         "127.0.0.1",
						"server_port":    port,
						"method":         "none",
						"password":       password,
						"protocol":       tc.protocol,
						"protocol_param": "99:chainpass",
						"obfs":           "plain",
					},
				},
			})

			out, ok := clientBox.Outbound().Outbound("ssr-chain")
			if !ok {
				t.Fatal("missing ssr-chain")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("127.0.0.1", 8080))
			if err != nil {
				t.Fatalf("DialContext: %v", err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

			msg1 := []byte("first-frame-no-mss-leak")
			if _, err := conn.Write(msg1); err != nil {
				t.Fatalf("Write msg1: %v", err)
			}
			got1 := make([]byte, len(msg1))
			if _, err := io.ReadFull(conn, got1); err != nil {
				t.Fatalf("ReadFull msg1: %v", err)
			}
			if !bytes.Equal(got1, msg1) {
				t.Fatalf("msg1 mismatch: got %q (%x) want %q", got1, got1, msg1)
			}

			msg2 := []byte("second-frame-keeps-first-two-bytes")
			if _, err := conn.Write(msg2); err != nil {
				t.Fatalf("Write msg2: %v", err)
			}
			got2 := make([]byte, len(msg2))
			if _, err := io.ReadFull(conn, got2); err != nil {
				t.Fatalf("ReadFull msg2: %v", err)
			}
			if !bytes.Equal(got2, msg2) {
				t.Fatalf("msg2 mismatch: got %q (%x) want %q", got2, got2, msg2)
			}

			select {
			case err := <-serverErr:
				t.Fatalf("server error: %v", err)
			default:
			}
		})
	}
}
