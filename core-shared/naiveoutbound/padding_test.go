package naiveoutbound

import (
	"bytes"
	"io"
	"testing"
)

func TestPaddingReadMakesProgress(t *testing.T) {
	data := []byte{0, 0, 1, 1, 0, 0, 0, 0, 2, 1, 65, 66, 0}
	c := &naiveStreamConn{reader: io.NopCloser(bytes.NewReader(data)), usePadding: true}
	var buf [1]byte
	if n, e := c.Read(nil); e != nil || n != 0 || c.readPadding != 0 {
		t.Fatal(n, e)
	}
	for _, b := range []byte("AB") {
		if n, e := c.Read(buf[:]); e != nil || n != 1 || buf[0] != b {
			t.Fatal(n, e)
		}
	}
	if _, e := c.Read(buf[:]); e == nil {
		t.Fatal("missing EOF")
	}
}
