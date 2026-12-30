package srs

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"
)

func TestMacRuleSetDecodeBudget(t *testing.T) {
	var encoded bytes.Buffer
	encoded.Write(MagicBytes[:])
	encoded.WriteByte(1)
	w := zlib.NewWriter(&encoded)
	_, _ = w.Write(binary.AppendUvarint(nil, 32769))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(bytes.NewReader(encoded.Bytes()), false); !errors.Is(err, errRuleSetBudget) {
		t.Fatalf("count: %v", err)
	}
	r := newRuleSetReader(bytes.NewReader([]byte("abc")))
	if err := chargeItems(r, 524288); err != nil {
		t.Fatal(err)
	}
	if err := chargeItems(r, 1); !errors.Is(err, errRuleSetBudget) {
		t.Fatal("item count")
	}
	r.bytes.N = 3
	_, _ = io.Copy(io.Discard, r)
	if !errors.Is(r.finish(), errRuleSetBudget) {
		t.Fatal("bytes")
	}
	r = newRuleSetReader(bytes.NewReader(nil))
	r.deadline = time.Time{}
	if !errors.Is(chargeRules(r, 1), errRuleSetBudget) {
		t.Fatal("deadline")
	}
}
