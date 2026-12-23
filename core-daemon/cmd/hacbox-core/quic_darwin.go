package main

import "os"

// The Darwin backend in sagernet/quic-go calls sendmsg_x for batched
// datagrams ("GSO"). On macOS 14, repeated sends with ECN control messages
// leave ancillary mbufs allocated even after the connection closes. Use
// individual sends in this daemon only. Keep ECN, QUIC and receive batching.
// Do this before any transport caches its socket capabilities.
func init() {
	if err := disableDarwinQUICBatchSend(); err != nil {
		panic(err)
	}
}

func disableDarwinQUICBatchSend() error {
	return os.Setenv("QUIC_GO_DISABLE_GSO", "true")
}
