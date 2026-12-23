package main

import (
	"os"
	"testing"
)

func TestMacQUICSendPolicy(t *testing.T) {
	const gso = "QUIC_GO_DISABLE_GSO"
	const ecn = "QUIC_GO_DISABLE_ECN"
	if os.Getenv(gso) != "true" {
		t.Fatal("daemon startup did not disable Darwin QUIC batch writes")
	}
	for _, initial := range []string{"", "false", "true"} {
		t.Setenv(gso, initial)
		t.Setenv(ecn, initial)
		if err := disableDarwinQUICBatchSend(); err != nil {
			t.Fatal(err)
		}
		if os.Getenv(gso) != "true" || os.Getenv(ecn) != initial {
			t.Fatalf("unexpected QUIC flags with inherited value %q", initial)
		}
	}
}
