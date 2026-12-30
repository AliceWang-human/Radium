package ssroutbound

import (
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"hash/adler32"
	"hash/crc32"
	"io"
	"math"
	mathrand "math/rand/v2"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

type ssrProtocol interface {
	overhead() int
	wrapStream(conn net.Conn, iv []byte) net.Conn
	encodePacket(plain []byte) ([]byte, error)
	decodePacket(pkt []byte) ([]byte, error)
}

type protoBase struct {
	key      []byte
	overhead int
	param    string
}

type authState struct {
	mu           sync.Mutex
	clientID     [4]byte
	connectionID uint32
}

func (a *authState) next() ([4]byte, uint32) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.connectionID > 0xff000000 || a.connectionID == 0 {
		_, _ = rand.Read(a.clientID[:])
		a.connectionID = mathrand.Uint32() & 0xffffff
	}
	a.connectionID++
	return a.clientID, a.connectionID
}

func pickProtocol(name string, base protoBase) (ssrProtocol, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	case "", "origin":
		return originProtocol{}, nil
	case "verify_deflate":
		return verifyDeflateProtocol{}, nil
	case "auth_sha1_v4", "auth_sha1_v4_compatible":
		base.overhead += 7
		return &authSHA1V4Proto{protoBase: base, state: &authState{}}, nil
	case "auth_aes128_md5":
		base.overhead += 9
		return newAuthAES128Proto(base, "auth_aes128_md5", hmacMD5, md5Sum), nil
	case "auth_aes128_sha1":
		base.overhead += 9
		return newAuthAES128Proto(base, "auth_aes128_sha1", hmacSHA1, sha1Sum), nil
	case "auth_chain_a":
		base.overhead += 4
		return newAuthChainAProto(base, "auth_chain_a", false), nil
	case "auth_chain_b":
		base.overhead += 4
		return newAuthChainAProto(base, "auth_chain_b", true), nil
	default:
		return nil, E.New("ssr: unsupported protocol: ", name)
	}
}

func hmacMD5(key, data []byte) []byte {
	m := hmac.New(md5.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func hmacSHA1(key, data []byte) []byte {
	m := hmac.New(sha1.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func md5Sum(b []byte) []byte {
	s := md5.Sum(b)
	return s[:]
}

func sha1Sum(b []byte) []byte {
	s := sha1.Sum(b)
	return s[:]
}

func appendRandBytes(dst *bytes.Buffer, n int) {
	if n <= 0 {
		return
	}
	b := make([]byte, n)
	_, _ = rand.Read(b)
	dst.Write(b)
}

func getSSRHeadSize(b []byte, def int) int {
	if len(b) < 2 {
		return def
	}
	switch b[0] & 7 {
	case 1:
		return 7
	case 4:
		return 19
	case 3:
		return 4 + int(b[1])
	default:
		return def
	}
}

func getInitialDataLen(b []byte) int {
	n := getSSRHeadSize(b, 30) + mathrand.IntN(32)
	if len(b) < n {
		return len(b)
	}
	return n
}

// framedProtoConn wraps a stream net.Conn with encode/decode framing.
type framedProtoConn struct {
	net.Conn
	encodeFn     func(dst *bytes.Buffer, plain []byte) error
	decodeFn     func(dst, src *bytes.Buffer) error
	decoded      bytes.Buffer
	underDecoded bytes.Buffer
	readMu       sync.Mutex
	writeMu      sync.Mutex
	codecMu      sync.Mutex // shared session state only, never held during network I/O
}

func (c *framedProtoConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	var buf [16384]byte
	for {
		if c.decoded.Len() > 0 {
			return c.decoded.Read(p)
		}
		if c.underDecoded.Len() > 0 {
			c.codecMu.Lock()
			err := c.decodeFn(&c.decoded, &c.underDecoded)
			c.codecMu.Unlock()
			if err != nil {
				return 0, err
			}
			if c.decoded.Len() > 0 {
				return c.decoded.Read(p)
			}
		}
		n, err := c.Conn.Read(buf[:])
		if n == 0 && err != nil {
			return 0, err
		}
		c.underDecoded.Write(buf[:n])
	}
}

func (c *framedProtoConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	var buf bytes.Buffer
	c.codecMu.Lock()
	err := c.encodeFn(&buf, p)
	c.codecMu.Unlock()
	if err != nil {
		return 0, err
	}
	if _, err := c.Conn.Write(buf.Bytes()); err != nil {
		return 0, err
	}
	return len(p), nil
}

// --- origin ---

type originProtocol struct{}

func (originProtocol) overhead() int                            { return 0 }
func (originProtocol) wrapStream(c net.Conn, _ []byte) net.Conn { return c }
func (originProtocol) encodePacket(p []byte) ([]byte, error)    { return p, nil }
func (originProtocol) decodePacket(p []byte) ([]byte, error)    { return p, nil }

// --- verify_deflate ---

type verifyDeflateProtocol struct{}

func (verifyDeflateProtocol) overhead() int                         { return 0 }
func (verifyDeflateProtocol) encodePacket(p []byte) ([]byte, error) { return p, nil }
func (verifyDeflateProtocol) decodePacket(p []byte) ([]byte, error) { return p, nil }
func (verifyDeflateProtocol) wrapStream(c net.Conn, _ []byte) net.Conn {
	return &framedProtoConn{
		Conn: c,
		encodeFn: func(dst *bytes.Buffer, b []byte) error {
			for len(b) > 0 {
				chunk := len(b)
				if chunk > 32700 {
					chunk = 32700
				}
				var comp bytes.Buffer
				comp.Write([]byte{0x78, 0x9c})
				fw, _ := flate.NewWriter(&comp, flate.DefaultCompression)
				_, _ = fw.Write(b[:chunk])
				_ = fw.Close()
				_ = binary.Write(&comp, binary.BigEndian, adler32.Checksum(b[:chunk]))
				raw := comp.Bytes()[2:] // strip zlib header
				_ = binary.Write(dst, binary.BigEndian, uint16(len(raw)+2))
				dst.Write(raw)
				b = b[chunk:]
			}
			return nil
		},
		decodeFn: func(dst, src *bytes.Buffer) error {
			for src.Len() >= 2 {
				total := int(binary.BigEndian.Uint16(src.Bytes()[:2]))
				if total < 6 || total > 32768 {
					return E.New("ssr verify_deflate: invalid length")
				}
				if src.Len() < total {
					break
				}
				frame := src.Next(total)[2:]
				body := frame[:len(frame)-4]
				wantAdler := binary.BigEndian.Uint32(frame[len(frame)-4:])
				fr := flate.NewReader(bytes.NewReader(body))
				plain, err := io.ReadAll(io.LimitReader(fr, 32768+1))
				_ = fr.Close()
				if err != nil {
					return err
				}
				if len(plain) > 32768 {
					return E.New("ssr verify_deflate: expanded frame too large")
				}
				if adler32.Checksum(plain) != wantAdler {
					return E.New("ssr verify_deflate: adler32 mismatch")
				}
				if len(plain) > 0 {
					dst.Write(plain)
					return nil // decode the next frame only after this one is consumed
				}
			}
			return nil
		},
	}
}

// --- auth_sha1_v4 ---

type authSHA1V4Proto struct {
	protoBase
	state *authState
}

func (p *authSHA1V4Proto) overhead() int                         { return 7 }
func (p *authSHA1V4Proto) encodePacket(b []byte) ([]byte, error) { return b, nil }
func (p *authSHA1V4Proto) decodePacket(b []byte) ([]byte, error) { return b, nil }

func (p *authSHA1V4Proto) wrapStream(c net.Conn, iv []byte) net.Conn {
	cid, connID := p.state.next()
	sess := &authSHA1V4Session{
		key:          p.key,
		iv:           append([]byte(nil), iv...),
		clientID:     cid,
		connectionID: connID,
	}
	return &framedProtoConn{
		Conn:     c,
		encodeFn: sess.encode,
		decodeFn: sess.decode,
	}
}

type authSHA1V4Session struct {
	key           []byte
	iv            []byte
	clientID      [4]byte
	connectionID  uint32
	hasSentHeader bool
}

func (s *authSHA1V4Session) randLen(dataLen int) int {
	if dataLen > 1300 {
		return 0
	}
	if dataLen > 400 {
		return mathrand.IntN(128)
	}
	return mathrand.IntN(1024)
}

func (s *authSHA1V4Session) writeRand(dst *bytes.Buffer, n int) {
	if n < 128 {
		dst.WriteByte(byte(n + 1))
	} else {
		dst.WriteByte(255)
		_ = binary.Write(dst, binary.BigEndian, uint16(n+3))
	}
	appendRandBytes(dst, n)
}

func (s *authSHA1V4Session) encode(dst *bytes.Buffer, b []byte) error {
	if !s.hasSentHeader {
		s.hasSentHeader = true
		n := getInitialDataLen(b)
		s.packAuth(dst, b[:n])
		b = b[n:]
	}
	for len(b) > 8100 {
		s.packData(dst, b[:8100])
		b = b[8100:]
	}
	if len(b) > 0 {
		s.packData(dst, b)
	}
	return nil
}

func (s *authSHA1V4Session) packAuth(dst *bytes.Buffer, data []byte) {
	rLen := s.randLen(12 + len(data))
	total := 2 + 4 + 3 + rLen + 12 + len(data) + 10
	if rLen < 128 {
		total -= 2
	}
	start := dst.Len()
	_ = binary.Write(dst, binary.BigEndian, uint16(total))
	salt := append(append([]byte(nil), dst.Bytes()[start:start+2]...), []byte("auth_sha1_v4")...)
	salt = append(salt, s.key...)
	_ = binary.Write(dst, binary.LittleEndian, crc32.ChecksumIEEE(salt))
	s.writeRand(dst, rLen)
	_ = binary.Write(dst, binary.LittleEndian, uint32(time.Now().Unix()))
	dst.Write(s.clientID[:])
	_ = binary.Write(dst, binary.LittleEndian, s.connectionID)
	dst.Write(data)
	hmacKey := append(append([]byte(nil), s.iv...), s.key...)
	dst.Write(hmacSHA1(hmacKey, dst.Bytes()[start:])[:10])
}

func (s *authSHA1V4Session) packData(dst *bytes.Buffer, data []byte) {
	rLen := s.randLen(len(data))
	total := 2 + 2 + 3 + rLen + len(data) + 4
	if rLen < 128 {
		total -= 2
	}
	start := dst.Len()
	_ = binary.Write(dst, binary.BigEndian, uint16(total))
	_ = binary.Write(dst, binary.LittleEndian, uint16(crc32.ChecksumIEEE(dst.Bytes()[start:start+2])&0xffff))
	s.writeRand(dst, rLen)
	dst.Write(data)
	_ = binary.Write(dst, binary.LittleEndian, adler32.Checksum(dst.Bytes()[start:]))
}

func (s *authSHA1V4Session) decode(dst, src *bytes.Buffer) error {
	for src.Len() > 4 {
		b := src.Bytes()
		if uint16(crc32.ChecksumIEEE(b[:2])&0xffff) != binary.LittleEndian.Uint16(b[2:4]) {
			src.Reset()
			return E.New("ssr auth_sha1_v4: crc32 mismatch")
		}
		length := int(binary.BigEndian.Uint16(b[:2]))
		if length >= 8192 || length < 7 {
			src.Reset()
			return E.New("ssr auth_sha1_v4: invalid frame length")
		}
		if length > src.Len() {
			break
		}
		if adler32.Checksum(b[:length-4]) != binary.LittleEndian.Uint32(b[length-4:length]) {
			src.Reset()
			return E.New("ssr auth_sha1_v4: adler32 mismatch")
		}
		pos := int(b[4])
		if pos < 255 {
			pos += 4
		} else {
			pos = int(binary.BigEndian.Uint16(b[5:7])) + 4
		}
		if pos > length-4 {
			src.Reset()
			return E.New("ssr auth_sha1_v4: invalid padding offset")
		}
		dst.Write(b[pos : length-4])
		src.Next(length)
	}
	return nil
}

// --- auth_aes128_md5 / auth_aes128_sha1 ---

type authAES128Proto struct {
	protoBase
	salt    string
	hmacFn  func(key, data []byte) []byte
	hashFn  func(data []byte) []byte
	state   *authState
	userID  [4]byte
	userKey []byte
}

func newAuthAES128Proto(base protoBase, salt string, hmacFn func([]byte, []byte) []byte, hashFn func([]byte) []byte) *authAES128Proto {
	p := &authAES128Proto{
		protoBase: base,
		salt:      salt,
		hmacFn:    hmacFn,
		hashFn:    hashFn,
		state:     &authState{},
	}
	if parts := strings.SplitN(base.param, ":", 2); len(parts) == 2 {
		if uid, err := strconv.ParseUint(parts[0], 10, 32); err == nil {
			binary.LittleEndian.PutUint32(p.userID[:], uint32(uid))
			p.userKey = hashFn([]byte(parts[1]))
		}
	}
	if len(p.userKey) == 0 {
		p.userKey = base.key
		_, _ = rand.Read(p.userID[:])
	}
	return p
}

func (p *authAES128Proto) overhead() int { return 9 }

func (p *authAES128Proto) wrapStream(c net.Conn, iv []byte) net.Conn {
	cid, connID := p.state.next()
	sess := &authAES128Session{
		proto:        p,
		iv:           append([]byte(nil), iv...),
		clientID:     cid,
		connectionID: connID,
		packID:       1,
		recvID:       1,
	}
	return &framedProtoConn{
		Conn:     c,
		encodeFn: sess.encode,
		decodeFn: sess.decode,
	}
}

func (p *authAES128Proto) encodePacket(b []byte) ([]byte, error) {
	out := make([]byte, len(b)+4+4)
	copy(out, b)
	copy(out[len(b):len(b)+4], p.userID[:])
	copy(out[len(b)+4:], p.hmacFn(p.userKey, out[:len(b)+4])[:4])
	return out, nil
}

func (p *authAES128Proto) decodePacket(b []byte) ([]byte, error) {
	if len(b) < 4 {
		return nil, E.New("ssr auth_aes128: udp packet too short")
	}
	if !hmac.Equal(p.hmacFn(p.key, b[:len(b)-4])[:4], b[len(b)-4:]) {
		return nil, E.New("ssr auth_aes128: udp packet hmac mismatch")
	}
	return b[:len(b)-4], nil
}

type authAES128Session struct {
	proto         *authAES128Proto
	iv            []byte
	clientID      [4]byte
	connectionID  uint32
	hasSentHeader bool
	packID        uint32
	recvID        uint32
}

func (s *authAES128Session) encode(dst *bytes.Buffer, b []byte) error {
	fullLen := len(b)
	if !s.hasSentHeader {
		s.hasSentHeader = true
		n := getInitialDataLen(b)
		s.packAuth(dst, b[:n])
		b = b[n:]
	}
	for len(b) > 8100 {
		s.packData(dst, b[:8100], fullLen)
		b = b[8100:]
	}
	if len(b) > 0 {
		s.packData(dst, b, fullLen)
	}
	return nil
}

func (s *authAES128Session) packAuth(dst *bytes.Buffer, data []byte) {
	if len(data) == 0 {
		return
	}
	rLen := 0
	if len(data) <= 400 {
		rLen = mathrand.IntN(512)
	}
	total := 7 + 4 + 16 + 4 + rLen + len(data) + 4
	start := dst.Len()
	// 1B check byte + 6B HMAC
	check := byte(mathrand.IntN(256))
	dst.WriteByte(check)
	hmacKey := append(append([]byte(nil), s.iv...), s.proto.key...)
	dst.Write(s.proto.hmacFn(hmacKey, dst.Bytes()[start:start+1])[:6])

	// 4B userID + 16B AES-128-CBC(authData || total || rLen) + 4B HMAC
	uidStart := dst.Len()
	dst.Write(s.proto.userID[:])
	var plain [16]byte
	binary.LittleEndian.PutUint32(plain[0:4], uint32(time.Now().Unix()))
	copy(plain[4:8], s.clientID[:])
	binary.LittleEndian.PutUint32(plain[8:12], s.connectionID)
	binary.LittleEndian.PutUint16(plain[12:14], uint16(total))
	binary.LittleEndian.PutUint16(plain[14:16], uint16(rLen))
	cipherKey := kdf(base64.StdEncoding.EncodeToString(s.proto.userKey)+s.proto.salt, 16)
	blk, _ := aes.NewCipher(cipherKey)
	cipher.NewCBCEncrypter(blk, make([]byte, 16)).CryptBlocks(plain[:], plain[:])
	dst.Write(plain[:])
	dst.Write(s.proto.hmacFn(hmacKey, dst.Bytes()[uidStart:])[:4])

	appendRandBytes(dst, rLen)
	dst.Write(data)
	dst.Write(s.proto.hmacFn(s.proto.userKey, dst.Bytes()[start:])[:4])
}

func (s *authAES128Session) packData(dst *bytes.Buffer, data []byte, fullLen int) {
	rLen := 0
	if fullLen <= 1200 {
		rLen = mathrand.IntN(32)
		if fullLen <= 400 {
			rLen = mathrand.IntN(128)
		}
	}
	total := 4 + 1 + rLen + len(data) + 4
	if rLen >= 128 {
		total += 2
	}
	start := dst.Len()
	var macKey [64]byte
	mk := append(macKey[:0], s.proto.userKey...)
	var idBytes [4]byte
	binary.LittleEndian.PutUint32(idBytes[:], s.packID)
	mk = append(mk, idBytes[:]...)
	s.packID++

	_ = binary.Write(dst, binary.LittleEndian, uint16(total))
	dst.Write(s.proto.hmacFn(mk, dst.Bytes()[start:start+2])[:2])
	if rLen < 128 {
		dst.WriteByte(byte(rLen + 1))
	} else {
		dst.WriteByte(255)
		_ = binary.Write(dst, binary.LittleEndian, uint16(rLen+3))
	}
	appendRandBytes(dst, rLen)
	dst.Write(data)
	dst.Write(s.proto.hmacFn(mk, dst.Bytes()[start:])[:4])
}

func (s *authAES128Session) decode(dst, src *bytes.Buffer) error {
	for src.Len() > 4 {
		b := src.Bytes()
		mk := make([]byte, len(s.proto.userKey)+4)
		copy(mk, s.proto.userKey)
		binary.LittleEndian.PutUint32(mk[len(s.proto.userKey):], s.recvID)
		if !hmac.Equal(s.proto.hmacFn(mk, b[:2])[:2], b[2:4]) {
			src.Reset()
			return E.New("ssr auth_aes128: header mac mismatch")
		}
		length := int(binary.LittleEndian.Uint16(b[:2]))
		if length >= 8192 || length < 7 {
			src.Reset()
			return E.New("ssr auth_aes128: invalid frame length")
		}
		if length > src.Len() {
			break
		}
		if !hmac.Equal(s.proto.hmacFn(mk, b[:length-4])[:4], b[length-4:length]) {
			src.Reset()
			return E.New("ssr auth_aes128: frame mac mismatch")
		}
		s.recvID++
		pos := int(b[4])
		if pos < 255 {
			pos += 4
		} else {
			pos = int(binary.LittleEndian.Uint16(b[5:7])) + 4
		}
		if pos > length-4 {
			src.Reset()
			return E.New("ssr auth_aes128: invalid padding offset")
		}
		dst.Write(b[pos : length-4])
		src.Next(length)
	}
	return nil
}

// --- auth_chain_a / auth_chain_b ---

type xorShift128Plus struct {
	s [2]uint64
}

func (r *xorShift128Plus) next() uint64 {
	x := r.s[0]
	y := r.s[1]
	r.s[0] = y
	x ^= x << 23
	x ^= y ^ (x >> 17) ^ (y >> 26)
	r.s[1] = x
	return x + y
}

func (r *xorShift128Plus) initFromBin(bin []byte) {
	var full [16]byte
	copy(full[:], bin)
	r.s[0] = binary.LittleEndian.Uint64(full[:8])
	r.s[1] = binary.LittleEndian.Uint64(full[8:16])
}

func (r *xorShift128Plus) initFromBinAndLength(bin []byte, length int) {
	var full [16]byte
	copy(full[:], bin)
	binary.LittleEndian.PutUint16(full[:2], uint16(length))
	r.s[0] = binary.LittleEndian.Uint64(full[:8])
	r.s[1] = binary.LittleEndian.Uint64(full[8:16])
	for i := 0; i < 4; i++ {
		r.next()
	}
}

type authChainAProto struct {
	protoBase
	salt     string
	isChainB bool
	state    *authState
	userID   [4]byte
	userKey  []byte
}

func newAuthChainAProto(base protoBase, salt string, isChainB bool) *authChainAProto {
	p := &authChainAProto{
		protoBase: base,
		salt:      salt,
		isChainB:  isChainB,
		state:     &authState{},
	}
	if parts := strings.SplitN(base.param, ":", 2); len(parts) == 2 {
		if uid, err := strconv.ParseUint(parts[0], 10, 32); err == nil {
			binary.LittleEndian.PutUint32(p.userID[:], uint32(uid))
			p.userKey = []byte(parts[1])
		}
	}
	if len(p.userKey) == 0 {
		p.userKey = base.key
		_, _ = rand.Read(p.userID[:])
	}
	return p
}

func (p *authChainAProto) overhead() int { return 4 }

func (p *authChainAProto) wrapStream(c net.Conn, iv []byte) net.Conn {
	cid, connID := p.state.next()
	sess := &authChainASession{
		proto:        p,
		iv:           append([]byte(nil), iv...),
		clientID:     cid,
		connectionID: connID,
		packID:       1,
		recvID:       1,
	}
	if p.isChainB {
		sess.initDataSizeB()
	}
	return &framedProtoConn{
		Conn:     c,
		encodeFn: sess.encode,
		decodeFn: sess.decode,
	}
}

func (p *authChainAProto) encodePacket(b []byte) ([]byte, error) {
	var authData [3]byte
	_, _ = rand.Read(authData[:])
	md5data := hmacMD5(p.key, authData[:])
	var rng xorShift128Plus
	rng.initFromBin(md5data)
	rLen := int(rng.next() % 127)
	rc4Key := kdf(base64.StdEncoding.EncodeToString(p.userKey)+base64.StdEncoding.EncodeToString(md5data), 16)
	ciph, err := rc4.NewCipher(rc4Key)
	if err != nil {
		return nil, err
	}
	enc := make([]byte, len(b))
	ciph.XORKeyStream(enc, b)
	var out bytes.Buffer
	out.Write(enc)
	appendRandBytes(&out, rLen)
	out.Write(authData[:])
	uid := binary.LittleEndian.Uint32(p.userID[:]) ^ binary.LittleEndian.Uint32(md5data[:4])
	_ = binary.Write(&out, binary.LittleEndian, uid)
	out.Write(hmacMD5(p.userKey, out.Bytes())[:1])
	return out.Bytes(), nil
}

func (p *authChainAProto) decodePacket(b []byte) ([]byte, error) {
	if len(b) < 9 {
		return nil, E.New("ssr auth_chain: udp packet too short")
	}
	if hmacMD5(p.userKey, b[:len(b)-1])[0] != b[len(b)-1] {
		return nil, E.New("ssr auth_chain: udp hmac mismatch")
	}
	md5data := hmacMD5(p.key, b[len(b)-8:len(b)-1])
	var rng xorShift128Plus
	rng.initFromBin(md5data)
	rLen := int(rng.next() % 127)
	if len(b)-8-rLen < 0 {
		return nil, E.New("ssr auth_chain: invalid udp padding")
	}
	rc4Key := kdf(base64.StdEncoding.EncodeToString(p.userKey)+base64.StdEncoding.EncodeToString(md5data), 16)
	ciph, err := rc4.NewCipher(rc4Key)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(b)-8-rLen)
	ciph.XORKeyStream(plain, b[:len(plain)])
	return plain, nil
}

type authChainASession struct {
	proto          *authChainAProto
	iv             []byte
	clientID       [4]byte
	connectionID   uint32
	hasSentHeader  bool
	lastClientHash []byte
	lastServerHash []byte
	encrypter      cipher.Stream
	decrypter      cipher.Stream
	randomClient   xorShift128Plus
	randomServer   xorShift128Plus
	dataSizeList   []int
	dataSizeList2  []int
	packID         uint32
	recvID         uint32
}

func (s *authChainASession) initDataSizeB() {
	s.dataSizeList = s.dataSizeList[:0]
	s.dataSizeList2 = s.dataSizeList2[:0]

	s.randomServer.initFromBin(s.proto.key)
	n := s.randomServer.next()%8 + 4
	for ; n > 0; n-- {
		s.dataSizeList = append(s.dataSizeList, int(s.randomServer.next()%2340%2040%1440))
	}
	sort.Ints(s.dataSizeList)

	n = s.randomServer.next()%16 + 8
	for ; n > 0; n-- {
		s.dataSizeList2 = append(s.dataSizeList2, int(s.randomServer.next()%2340%2040%1440))
	}
	sort.Ints(s.dataSizeList2)
}

func (s *authChainASession) randLen(dataLen int, lastHash []byte, rng *xorShift128Plus) int {
	if s.proto.isChainB {
		if dataLen >= 1440 {
			return 0
		}
		rng.initFromBinAndLength(lastHash, dataLen)
		overhead := s.proto.protoBase.overhead
		pos := sort.Search(len(s.dataSizeList), func(i int) bool { return s.dataSizeList[i] >= dataLen+overhead })
		finalPos := pos + int(rng.next()%uint64(len(s.dataSizeList)))
		if finalPos < len(s.dataSizeList) {
			return s.dataSizeList[finalPos] - dataLen - overhead
		}
		pos = sort.Search(len(s.dataSizeList2), func(i int) bool { return s.dataSizeList2[i] >= dataLen+overhead })
		finalPos = pos + int(rng.next()%uint64(len(s.dataSizeList2)))
		if finalPos < len(s.dataSizeList2) {
			return s.dataSizeList2[finalPos] - dataLen - overhead
		}
		if finalPos < pos+len(s.dataSizeList2)-1 {
			return 0
		}
		if dataLen > 1300 {
			return int(rng.next() % 31)
		}
		if dataLen > 900 {
			return int(rng.next() % 127)
		}
		if dataLen > 400 {
			return int(rng.next() % 521)
		}
		return int(rng.next() % 1021)
	}
	if dataLen > 1440 {
		return 0
	}
	rng.initFromBinAndLength(lastHash, dataLen)
	if dataLen > 1300 {
		return int(rng.next() % 31)
	}
	if dataLen > 900 {
		return int(rng.next() % 127)
	}
	if dataLen > 400 {
		return int(rng.next() % 521)
	}
	return int(rng.next() % 1021)
}

func (s *authChainASession) encode(dst *bytes.Buffer, b []byte) error {
	if !s.hasSentHeader {
		s.hasSentHeader = true
		n := getInitialDataLen(b)
		s.packAuth(dst, b[:n])
		b = b[n:]
	}
	for len(b) > 2800 {
		s.packData(dst, b[:2800])
		b = b[2800:]
	}
	if len(b) > 0 {
		s.packData(dst, b)
	}
	return nil
}

func (s *authChainASession) packAuth(dst *bytes.Buffer, data []byte) {
	start := dst.Len()
	// 4B random + 8B HMAC-MD5(iv+key, random)
	var checkHead [4]byte
	_, _ = rand.Read(checkHead[:])
	dst.Write(checkHead[:])
	hmacKey := append(append([]byte(nil), s.iv...), s.proto.key...)
	s.lastClientHash = hmacMD5(hmacKey, checkHead[:])
	dst.Write(s.lastClientHash[:8])

	// 4B XORed uid
	uid := binary.LittleEndian.Uint32(s.proto.userID[:]) ^ binary.LittleEndian.Uint32(s.lastClientHash[8:12])
	_ = binary.Write(dst, binary.LittleEndian, uid)

	// 16B AES-128-CBC(ts, clientID, connID, overhead, 0)
	var plain [16]byte
	binary.LittleEndian.PutUint32(plain[0:4], uint32(time.Now().Unix()))
	copy(plain[4:8], s.clientID[:])
	binary.LittleEndian.PutUint32(plain[8:12], s.connectionID)
	binary.LittleEndian.PutUint16(plain[12:14], uint16(s.proto.protoBase.overhead))
	binary.LittleEndian.PutUint16(plain[14:16], 0)
	cipherKey := kdf(base64.StdEncoding.EncodeToString(s.proto.userKey)+s.proto.salt, 16)
	blk, _ := aes.NewCipher(cipherKey)
	cipher.NewCBCEncrypter(blk, make([]byte, 16)).CryptBlocks(plain[:], plain[:])
	dst.Write(plain[:])

	s.lastServerHash = hmacMD5(s.proto.userKey, dst.Bytes()[start+12:])
	dst.Write(s.lastServerHash[:4])

	rc4Key := kdf(base64.StdEncoding.EncodeToString(s.proto.userKey)+base64.StdEncoding.EncodeToString(s.lastClientHash), 16)
	s.encrypter, _ = rc4.NewCipher(rc4Key)
	s.decrypter, _ = rc4.NewCipher(rc4Key)

	if len(data) > 0 {
		s.packData(dst, data)
	}
}

func (s *authChainASession) packData(dst *bytes.Buffer, data []byte) {
	start := dst.Len()
	rLen := s.randLen(len(data), s.lastClientHash, &s.randomClient)
	outLen := uint16(len(data)) ^ binary.LittleEndian.Uint16(s.lastClientHash[14:16])
	_ = binary.Write(dst, binary.LittleEndian, outLen)

	enc := make([]byte, len(data))
	s.encrypter.XORKeyStream(enc, data)
	if rLen > 0 {
		pos := 0
		if len(data) > 0 {
			pos = int(int64(s.randomClient.next()%8589934609) % int64(rLen))
		}
		appendRandBytes(dst, pos)
		dst.Write(enc)
		appendRandBytes(dst, rLen-pos)
	} else {
		dst.Write(enc)
	}

	mk := make([]byte, len(s.proto.userKey)+4)
	copy(mk, s.proto.userKey)
	binary.LittleEndian.PutUint32(mk[len(s.proto.userKey):], s.packID)
	s.packID++
	s.lastClientHash = hmacMD5(mk, dst.Bytes()[start:])
	dst.Write(s.lastClientHash[:2])
}

func (s *authChainASession) decode(dst, src *bytes.Buffer) error {
	if len(s.lastServerHash) < 16 || s.decrypter == nil {
		return E.New("ssr auth_chain: response before initialization")
	}
	for src.Len() > 4 {
		b := src.Bytes()
		mk := make([]byte, len(s.proto.userKey)+4)
		copy(mk, s.proto.userKey)
		binary.LittleEndian.PutUint32(mk[len(s.proto.userKey):], s.recvID)
		dataLen := int(binary.LittleEndian.Uint16(b[:2]) ^ binary.LittleEndian.Uint16(s.lastServerHash[14:16]))
		rLen := s.randLen(dataLen, s.lastServerHash, &s.randomServer)
		totalPayload := dataLen + rLen
		if dataLen < 0 || rLen < 0 || totalPayload >= 4096 {
			src.Reset()
			return E.New("ssr auth_chain: invalid frame length")
		}
		if 4+totalPayload > src.Len() {
			break
		}
		serverHash := hmacMD5(mk, b[:2+totalPayload])
		if !hmac.Equal(serverHash[:2], b[2+totalPayload:4+totalPayload]) {
			src.Reset()
			return E.New("ssr auth_chain: frame hmac mismatch")
		}
		pos := 2
		if dataLen > 0 && rLen > 0 {
			pos += int(int64(s.randomServer.next()%8589934609) % int64(rLen))
		}
		plain := make([]byte, dataLen)
		s.decrypter.XORKeyStream(plain, b[pos:pos+dataLen])
		if s.recvID == 1 {
			// The first server frame in auth_chain_a/b prefixes the payload with a 2-byte
			// little-endian server_tcp_mss header that must be consumed before returning data.
			if len(plain) < 2 {
				src.Reset()
				return E.New("ssr auth_chain: first server frame shorter than 2-byte MSS header")
			}
			dst.Write(plain[2:])
		} else {
			dst.Write(plain)
		}
		s.lastServerHash = serverHash
		s.recvID++
		src.Next(4 + totalPayload)
	}
	return nil
}

// suppress unused math import if needed
var _ = math.MaxUint16
