package ssroutbound

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	mathrand "math/rand/v2"
	"net"
	"strings"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

type ssrObfs interface {
	overhead() int
	wrap(conn net.Conn) net.Conn
}

type obfsBase struct {
	host  string
	port  uint16
	key   []byte
	ivLen int
	param string
}

func pickObfs(name string, base obfsBase) (ssrObfs, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	case "", "plain":
		return plainObfs{}, nil
	case "http_simple":
		return &httpSimpleObfs{obfsBase: base, method: "GET"}, nil
	case "http_post":
		return &httpSimpleObfs{obfsBase: base, method: "POST"}, nil
	case "random_head":
		return &randomHeadObfs{obfsBase: base}, nil
	case "tls1.2_ticket_auth", "tls1.2_ticket_fastauth":
		t := &tls12TicketObfs{obfsBase: base}
		_, _ = rand.Read(t.clientID[:])
		return t, nil
	default:
		return nil, E.New("ssr: unsupported obfs: ", name)
	}
}

// --- plain ---

type plainObfs struct{}

func (plainObfs) overhead() int        { return 0 }
func (plainObfs) wrap(c net.Conn) net.Conn { return c }

// --- http_simple / http_post ---

type httpSimpleObfs struct {
	obfsBase
	method string
}

func (o *httpSimpleObfs) overhead() int { return 0 }
func (o *httpSimpleObfs) wrap(c net.Conn) net.Conn {
	return &httpSimpleConn{Conn: c, o: o}
}

type httpSimpleConn struct {
	net.Conn
	o            *httpSimpleObfs
	hasSentHead  bool
	hasRecvHead  bool
	readLeftover bytes.Buffer
	readMu       sync.Mutex
	writeMu      sync.Mutex
}

func (c *httpSimpleConn) pickHost() string {
	host := c.o.host
	if p := strings.TrimSpace(c.o.param); p != "" {
		// Param may contain "host1,host2#custom_headers"
		if idx := strings.IndexByte(p, '#'); idx >= 0 {
			p = p[:idx]
		}
		parts := strings.Split(p, ",")
		if len(parts) > 0 {
			chosen := strings.TrimSpace(parts[mathrand.IntN(len(parts))])
			if chosen != "" {
				host = chosen
			}
		}
	}
	if !strings.Contains(host, ":") && c.o.port != 80 && c.o.port != 0 {
		host = fmt.Sprintf("%s:%d", host, c.o.port)
	}
	return host
}

func (c *httpSimpleConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.hasSentHead {
		return c.Conn.Write(p)
	}
	c.hasSentHead = true
	headLen := c.o.ivLen + 30
	if headLen > len(p) {
		headLen = len(p)
	}
	var encoded strings.Builder
	for _, b := range p[:headLen] {
		fmt.Fprintf(&encoded, "%%%02x", b)
	}
	var req bytes.Buffer
	req.WriteString(c.o.method)
	req.WriteString(" /")
	req.WriteString(encoded.String())
	req.WriteString(" HTTP/1.1\r\nHost: ")
	req.WriteString(c.pickHost())
	req.WriteString("\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.8\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\n\r\n")
	if headLen < len(p) {
		req.Write(p[headLen:])
	}
	if _, err := c.Conn.Write(req.Bytes()); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *httpSimpleConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.readLeftover.Len() > 0 {
		return c.readLeftover.Read(p)
	}
	if c.hasRecvHead {
		return c.Conn.Read(p)
	}
	var headerBuf bytes.Buffer
	tmp := make([]byte, 4096)
	for {
		n, err := c.Conn.Read(tmp)
		if n > 0 {
			headerBuf.Write(tmp[:n])
			if idx := bytes.Index(headerBuf.Bytes(), []byte("\r\n\r\n")); idx >= 0 {
				c.hasRecvHead = true
				rest := headerBuf.Bytes()[idx+4:]
				if len(rest) > 0 {
					c.readLeftover.Write(rest)
					return c.readLeftover.Read(p)
				}
				return c.Conn.Read(p)
			}
			if headerBuf.Len() > 65536 {
				return 0, E.New("ssr http_simple: response header too large")
			}
		}
		if err != nil {
			return 0, err
		}
	}
}

// --- random_head ---

type randomHeadObfs struct {
	obfsBase
}

func (o *randomHeadObfs) overhead() int { return 0 }
func (o *randomHeadObfs) wrap(c net.Conn) net.Conn {
	return &randomHeadConn{Conn: c}
}

type randomHeadConn struct {
	net.Conn
	hasSentHead bool
	hasRecvHead bool
	pending     bytes.Buffer
	mu          sync.Mutex
}

func (c *randomHeadConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hasSentHead && c.hasRecvHead {
		return c.Conn.Write(p)
	}
	c.pending.Write(p)
	if !c.hasSentHead {
		c.hasSentHead = true
		randLen := mathrand.IntN(96) + 4
		pkt := make([]byte, randLen+4)
		_, _ = rand.Read(pkt[:randLen])
		crc := (0xffffffff - crc32.ChecksumIEEE(pkt[:randLen])) & 0xffffffff
		binary.LittleEndian.PutUint32(pkt[randLen:], crc)
		if _, err := c.Conn.Write(pkt); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (c *randomHeadConn) Read(p []byte) (int, error) {
	if !c.hasRecvHead {
		tmp := make([]byte, 2048)
		if _, err := c.Conn.Read(tmp); err != nil {
			return 0, err
		}
		c.mu.Lock()
		c.hasRecvHead = true
		if c.pending.Len() > 0 {
			data := c.pending.Bytes()
			_, err := c.Conn.Write(data)
			c.pending.Reset()
			c.mu.Unlock()
			if err != nil {
				return 0, err
			}
		} else {
			c.mu.Unlock()
		}
	}
	return c.Conn.Read(p)
}

// --- tls1.2_ticket_auth / tls1.2_ticket_fastauth ---

type tls12TicketObfs struct {
	obfsBase
	clientID [32]byte
}

func (o *tls12TicketObfs) overhead() int { return 5 }
func (o *tls12TicketObfs) wrap(c net.Conn) net.Conn {
	return &tls12TicketConn{Conn: c, o: o}
}

type tls12TicketConn struct {
	net.Conn
	o               *tls12TicketObfs
	handshakeStatus int
	decoded         bytes.Buffer
	underDecoded    bytes.Buffer
	sendBuf         bytes.Buffer
	mu              sync.Mutex
}

func (c *tls12TicketConn) hmacSHA1(data []byte) []byte {
	key := make([]byte, len(c.o.key)+len(c.o.clientID))
	copy(key, c.o.key)
	copy(key[len(c.o.key):], c.o.clientID[:])
	mac := hmac.New(sha1.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func (c *tls12TicketConn) pickSNI() string {
	host := c.o.host
	if p := strings.TrimSpace(c.o.param); p != "" {
		parts := strings.Split(p, ",")
		chosen := strings.TrimSpace(parts[mathrand.IntN(len(parts))])
		if chosen != "" {
			host = chosen
		}
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return host
}

func packTLSAppData(dst *bytes.Buffer, payload []byte) {
	dst.Write([]byte{0x17, 0x03, 0x03})
	_ = binary.Write(dst, binary.BigEndian, uint16(len(payload)))
	dst.Write(payload)
}

func (c *tls12TicketConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	origLen := len(p)
	if c.handshakeStatus == 8 {
		var out bytes.Buffer
		for len(p) > 2048 {
			chunk := mathrand.IntN(4096) + 100
			if chunk > len(p) {
				chunk = len(p)
			}
			packTLSAppData(&out, p[:chunk])
			p = p[chunk:]
		}
		if len(p) > 0 {
			packTLSAppData(&out, p)
		}
		if _, err := c.Conn.Write(out.Bytes()); err != nil {
			return 0, err
		}
		return origLen, nil
	}

	if len(p) > 0 {
		packTLSAppData(&c.sendBuf, p)
	}

	if c.handshakeStatus == 0 {
		c.handshakeStatus = 1
		var hello bytes.Buffer
		hello.Write([]byte{0x03, 0x03}) // TLS 1.2
		// 32-byte Client Random: 4B timestamp + 18B random + 10B HMAC-SHA1
		var auth [32]byte
		binary.BigEndian.PutUint32(auth[0:4], uint32(time.Now().Unix()))
		_, _ = rand.Read(auth[4:22])
		copy(auth[22:32], c.hmacSHA1(auth[0:22])[:10])
		hello.Write(auth[:])
		hello.WriteByte(0x20)
		hello.Write(c.o.clientID[:])
		hello.Write([]byte{
			0x00, 0x1c,
			0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8,
			0xcc, 0x14, 0xcc, 0x13, 0xc0, 0x0a, 0xc0, 0x14,
			0xc0, 0x09, 0xc0, 0x13, 0x00, 0x9c, 0x00, 0x35,
			0x00, 0x2f, 0x00, 0x0a,
		})
		hello.Write([]byte{0x01, 0x00}) // compression methods

		var ext bytes.Buffer
		host := c.pickSNI()
		ext.Write([]byte{0xff, 0x01, 0x00, 0x01, 0x00}) // renegotiation_info
		// SNI extension
		ext.Write([]byte{0x00, 0x00})
		_ = binary.Write(&ext, binary.BigEndian, uint16(len(host)+5))
		_ = binary.Write(&ext, binary.BigEndian, uint16(len(host)+3))
		ext.WriteByte(0x00)
		_ = binary.Write(&ext, binary.BigEndian, uint16(len(host)))
		ext.WriteString(host)
		// extended_master_secret
		ext.Write([]byte{0x00, 0x17, 0x00, 0x00})
		// session_ticket
		ticketLen := 16 * (mathrand.IntN(17) + 8)
		ext.Write([]byte{0x00, 0x23})
		_ = binary.Write(&ext, binary.BigEndian, uint16(ticketLen))
		ticket := make([]byte, ticketLen)
		_, _ = rand.Read(ticket)
		ext.Write(ticket)
		// signature_algorithms + ec_point_formats + supported_groups
		ext.Write([]byte{
			0x00, 0x0d, 0x00, 0x16, 0x00, 0x14,
			0x06, 0x01, 0x06, 0x03, 0x05, 0x01, 0x05, 0x03,
			0x04, 0x01, 0x04, 0x03, 0x03, 0x01, 0x03, 0x03,
			0x02, 0x01, 0x02, 0x03,
			0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x12, 0x00, 0x00,
			0x75, 0x50, 0x00, 0x00,
			0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
			0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00, 0x18,
		})

		_ = binary.Write(&hello, binary.BigEndian, uint16(ext.Len()))
		hello.Write(ext.Bytes())

		var record bytes.Buffer
		record.Write([]byte{0x16, 0x03, 0x01})
		_ = binary.Write(&record, binary.BigEndian, uint16(hello.Len()+4))
		record.WriteByte(0x01) // ClientHello
		record.WriteByte(0x00)
		_ = binary.Write(&record, binary.BigEndian, uint16(hello.Len()))
		record.Write(hello.Bytes())

		if _, err := c.Conn.Write(record.Bytes()); err != nil {
			return 0, err
		}
		return origLen, nil
	}

	if c.handshakeStatus == 1 && len(p) == 0 {
		// Called after ServerHello verified: flush ChangeCipherSpec + Finish + buffered data
		c.handshakeStatus = 8
		var finish bytes.Buffer
		finish.Write([]byte{0x14, 0x03, 0x03, 0x00, 0x01, 0x01})
		finish.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x20})
		rnd := make([]byte, 22)
		_, _ = rand.Read(rnd)
		finish.Write(rnd)
		finish.Write(c.hmacSHA1(finish.Bytes())[:10])
		if c.sendBuf.Len() > 0 {
			finish.Write(c.sendBuf.Bytes())
			c.sendBuf.Reset()
		}
		if _, err := c.Conn.Write(finish.Bytes()); err != nil {
			return 0, err
		}
	}
	return origLen, nil
}

func (c *tls12TicketConn) Read(p []byte) (int, error) {
	for {
		if c.decoded.Len() > 0 {
			return c.decoded.Read(p)
		}
		tmp := make([]byte, 16384)
		n, err := c.Conn.Read(tmp)
		if err != nil {
			return 0, err
		}
		if c.handshakeStatus == 8 {
			c.underDecoded.Write(tmp[:n])
			for c.underDecoded.Len() >= 5 {
				hdr := c.underDecoded.Bytes()[:5]
				if hdr[0] != 0x17 || hdr[1] != 0x03 || hdr[2] != 0x03 {
					c.underDecoded.Reset()
					return 0, E.New("ssr tls1.2_ticket_auth: invalid TLS record header")
				}
				size := int(binary.BigEndian.Uint16(hdr[3:5]))
				if c.underDecoded.Len() < 5+size {
					break
				}
				c.underDecoded.Next(5)
				c.decoded.Write(c.underDecoded.Next(size))
			}
			if c.decoded.Len() > 0 {
				return c.decoded.Read(p)
			}
			continue
		}
		// Handshake ServerHello verification
		if n < 11+32+1+32 {
			return 0, E.New("ssr tls1.2_ticket_auth: ServerHello too short")
		}
		if !hmac.Equal(tmp[33:43], c.hmacSHA1(tmp[11:33])[:10]) || !hmac.Equal(tmp[n-10:n], c.hmacSHA1(tmp[:n-10])[:10]) {
			return 0, E.New("ssr tls1.2_ticket_auth: ServerHello HMAC mismatch")
		}
		if _, err := c.Write(nil); err != nil {
			return 0, err
		}
	}
}
