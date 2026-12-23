package ssroutbound

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"

	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/crypto/chacha20"
)

type streamCipherSpec struct {
	keyLen int
	ivLen  int
	newEnc func(key, iv []byte) (cipher.Stream, error)
	newDec func(key, iv []byte) (cipher.Stream, error)
}

func kdf(password string, keyLen int) []byte {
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

type noopStream struct{}

func (noopStream) XORKeyStream(dst, src []byte) {
	copy(dst, src)
}

func newRC4MD5(key, iv []byte) (cipher.Stream, error) {
	h := md5.New()
	h.Write(key)
	h.Write(iv)
	return rc4.NewCipher(h.Sum(nil))
}

func newAESCFBEnc(key, iv []byte) (cipher.Stream, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewCFBEncrypter(blk, iv), nil
}

func newAESCFBDec(key, iv []byte) (cipher.Stream, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewCFBDecrypter(blk, iv), nil
}

func newAESCTR(key, iv []byte) (cipher.Stream, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewCTR(blk, iv), nil
}

func newChaCha20IETF(key, iv []byte) (cipher.Stream, error) {
	return chacha20.NewUnauthenticatedCipher(key, iv)
}

// chacha20Original implements original DJB ChaCha20 with 8-byte nonce (legacy SSR "chacha20").
type chacha20Original struct {
	key     [8]uint32
	nonce   [2]uint32
	counter uint64
	buf     [64]byte
	bufPos  int
}

func newChaCha20Original(key, iv []byte) (cipher.Stream, error) {
	if len(key) != 32 || len(iv) != 8 {
		return nil, E.New("ssr: invalid chacha20 key/iv length")
	}
	c := &chacha20Original{bufPos: 64}
	for i := 0; i < 8; i++ {
		c.key[i] = binary.LittleEndian.Uint32(key[i*4 : (i+1)*4])
	}
	c.nonce[0] = binary.LittleEndian.Uint32(iv[0:4])
	c.nonce[1] = binary.LittleEndian.Uint32(iv[4:8])
	return c, nil
}

func (c *chacha20Original) refill() {
	var state [16]uint32
	state[0] = 0x61707865
	state[1] = 0x3320646e
	state[2] = 0x79622d32
	state[3] = 0x6b206574
	copy(state[4:12], c.key[:])
	state[12] = uint32(c.counter)
	state[13] = uint32(c.counter >> 32)
	state[14] = c.nonce[0]
	state[15] = c.nonce[1]

	x := state
	qround := func(a, b, d, e int) {
		x[a] += x[b]
		x[e] ^= x[a]
		x[e] = (x[e] << 16) | (x[e] >> 16)
		x[d] += x[e]
		x[b] ^= x[d]
		x[b] = (x[b] << 12) | (x[b] >> 20)
		x[a] += x[b]
		x[e] ^= x[a]
		x[e] = (x[e] << 8) | (x[e] >> 24)
		x[d] += x[e]
		x[b] ^= x[d]
		x[b] = (x[b] << 7) | (x[b] >> 25)
	}
	for i := 0; i < 10; i++ {
		qround(0, 4, 8, 12)
		qround(1, 5, 9, 13)
		qround(2, 6, 10, 14)
		qround(3, 7, 11, 15)
		qround(0, 5, 10, 15)
		qround(1, 6, 11, 12)
		qround(2, 7, 8, 13)
		qround(3, 4, 9, 14)
	}
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(c.buf[i*4:(i+1)*4], x[i]+state[i])
	}
	c.counter++
	c.bufPos = 0
}

func (c *chacha20Original) XORKeyStream(dst, src []byte) {
	for i, b := range src {
		if c.bufPos >= 64 {
			c.refill()
		}
		dst[i] = b ^ c.buf[c.bufPos]
		c.bufPos++
	}
}

var cipherSpecs = map[string]streamCipherSpec{
	"none":          {0, 0, func(_, _ []byte) (cipher.Stream, error) { return noopStream{}, nil }, func(_, _ []byte) (cipher.Stream, error) { return noopStream{}, nil }},
	"aes-128-cfb":   {16, 16, newAESCFBEnc, newAESCFBDec},
	"aes-192-cfb":   {24, 16, newAESCFBEnc, newAESCFBDec},
	"aes-256-cfb":   {32, 16, newAESCFBEnc, newAESCFBDec},
	"aes-128-ctr":   {16, 16, newAESCTR, newAESCTR},
	"aes-192-ctr":   {24, 16, newAESCTR, newAESCTR},
	"aes-256-ctr":   {32, 16, newAESCTR, newAESCTR},
	"rc4-md5":       {16, 16, newRC4MD5, newRC4MD5},
	"rc4-md5-6":     {16, 6, newRC4MD5, newRC4MD5},
	"chacha20":      {32, 8, newChaCha20Original, newChaCha20Original},
	"chacha20-ietf": {32, 12, newChaCha20IETF, newChaCha20IETF},
}

type ssrCipher struct {
	name string
	spec streamCipherSpec
	key  []byte
}

func newSSRCipher(method, password string) (*ssrCipher, error) {
	m := strings.ToLower(strings.TrimSpace(method))
	if m == "" {
		m = "aes-256-cfb"
	}
	spec, ok := cipherSpecs[m]
	if !ok {
		return nil, E.New("ssr: unsupported cipher method: ", method)
	}
	var key []byte
	if spec.keyLen > 0 {
		key = kdf(password, spec.keyLen)
	} else if m == "none" {
		// SSR "none" disables the outer stream cipher (ivLen=0), while protocol and obfs
		// layers still derive a 16-byte KDF key from password (matching official SSR / mihomo).
		key = kdf(password, 16)
	}
	return &ssrCipher{name: m, spec: spec, key: key}, nil
}

type streamCipherConn struct {
	net.Conn
	c         *ssrCipher
	enc       cipher.Stream
	dec       cipher.Stream
	writeIV   []byte
	ivSent    bool
	readMu    sync.Mutex
	writeMu   sync.Mutex
}

func (c *ssrCipher) wrapStream(conn net.Conn) (*streamCipherConn, error) {
	var iv []byte
	if c.spec.ivLen > 0 {
		iv = make([]byte, c.spec.ivLen)
		if _, err := io.ReadFull(rand.Reader, iv); err != nil {
			return nil, err
		}
	}
	enc, err := c.spec.newEnc(c.key, iv)
	if err != nil {
		return nil, err
	}
	return &streamCipherConn{
		Conn:    conn,
		c:       c,
		enc:     enc,
		writeIV: iv,
	}, nil
}

func (sc *streamCipherConn) Read(p []byte) (int, error) {
	sc.readMu.Lock()
	defer sc.readMu.Unlock()
	if sc.dec == nil {
		var iv []byte
		if sc.c.spec.ivLen > 0 {
			iv = make([]byte, sc.c.spec.ivLen)
			if _, err := io.ReadFull(sc.Conn, iv); err != nil {
				return 0, err
			}
		}
		dec, err := sc.c.spec.newDec(sc.c.key, iv)
		if err != nil {
			return 0, err
		}
		sc.dec = dec
	}
	n, err := sc.Conn.Read(p)
	if n > 0 {
		sc.dec.XORKeyStream(p[:n], p[:n])
	}
	return n, err
}

func (sc *streamCipherConn) Write(p []byte) (int, error) {
	sc.writeMu.Lock()
	defer sc.writeMu.Unlock()
	var out []byte
	if !sc.ivSent {
		sc.ivSent = true
		out = make([]byte, len(sc.writeIV)+len(p))
		copy(out, sc.writeIV)
		if len(p) > 0 {
			sc.enc.XORKeyStream(out[len(sc.writeIV):], p)
		}
	} else {
		out = make([]byte, len(p))
		sc.enc.XORKeyStream(out, p)
	}
	if _, err := sc.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *ssrCipher) encryptPacket(plain []byte) ([]byte, error) {
	var iv []byte
	if c.spec.ivLen > 0 {
		iv = make([]byte, c.spec.ivLen)
		if _, err := io.ReadFull(rand.Reader, iv); err != nil {
			return nil, err
		}
	}
	enc, err := c.spec.newEnc(c.key, iv)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(iv)+len(plain))
	copy(out, iv)
	enc.XORKeyStream(out[len(iv):], plain)
	return out, nil
}

func (c *ssrCipher) decryptPacket(pkt []byte) ([]byte, error) {
	if len(pkt) < c.spec.ivLen {
		return nil, E.New("ssr: udp packet shorter than IV")
	}
	iv := pkt[:c.spec.ivLen]
	body := pkt[c.spec.ivLen:]
	dec, err := c.spec.newDec(c.key, iv)
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(body))
	dec.XORKeyStream(plain, body)
	return plain, nil
}
