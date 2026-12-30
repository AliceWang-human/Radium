//go:build with_quic

package juicityoutbound

import (
	"net"
	"testing"
	"time"
)

func TestJuicityDatagramDeadlineBoundaries(t *testing.T) {
	for _, size := range []int{0, 1, 7, 8, 10} {
		left, right := net.Pipe()
		pc := &juicityPacketConn{conn: left}
		frame := []byte{atypIPv4, 127, 0, 0, 1, 0, 53, 0, 2, 1, 2}
		_ = pc.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if size != 0 {
			go func() { _, _ = right.Write(frame[:size]) }()
		}
		var buf [16]byte
		if _, _, err := pc.ReadFrom(buf[:]); err == nil {
			t.Fatal("incomplete datagram")
		}
		_ = pc.SetReadDeadline(time.Now().Add(time.Second))
		_ = right.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
		if size == 0 {
			go func() { _, _ = right.Write(frame) }()
			if n, _, err := pc.ReadFrom(buf[:]); err != nil || n != 2 {
				t.Fatal("lost frame after idle timeout", err)
			}
		} else if n, err := right.Write(frame); n != 0 || err == nil || isTimeout(err) {
			t.Fatal("incomplete frame did not close stream")
		}
		_ = pc.Close()
		_ = right.Close()
	}
}
func isTimeout(err error) bool {
	netErr, ok := err.(net.Error)
	return ok && netErr.Timeout()
}
