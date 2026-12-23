//go:build windows

package rpc

import (
	"testing"
	"unsafe"
)

func TestWinRouteProbeStructLayouts(t *testing.T) {
	if got := unsafe.Sizeof(winRawSockaddrInet{}); got != 28 {
		t.Fatalf("sizeof(winRawSockaddrInet) = %d, want 28", got)
	}
	if got := unsafe.Sizeof(winIPAddressPrefix{}); got != 32 {
		t.Fatalf("sizeof(winIPAddressPrefix) = %d, want 32", got)
	}
	var prefix winIPAddressPrefix
	if got := unsafe.Offsetof(prefix.PrefixLength); got != 28 {
		t.Fatalf("offsetof(winIPAddressPrefix.PrefixLength) = %d, want 28", got)
	}

	if got := unsafe.Sizeof(winMibIPForwardRow2{}); got != 104 {
		t.Fatalf("sizeof(winMibIPForwardRow2) = %d, want 104", got)
	}
	var fwd winMibIPForwardRow2
	if got := unsafe.Offsetof(fwd.DestinationPrefix); got != 12 {
		t.Fatalf("offsetof(winMibIPForwardRow2.DestinationPrefix) = %d, want 12", got)
	}
	if got := unsafe.Offsetof(fwd.Metric); got != 84 {
		t.Fatalf("offsetof(winMibIPForwardRow2.Metric) = %d, want 84", got)
	}
	if got := unsafe.Offsetof(fwd.Loopback); got != 92 {
		t.Fatalf("offsetof(winMibIPForwardRow2.Loopback) = %d, want 92", got)
	}

	var fwdTab winMibIPForwardTable2
	if got := unsafe.Offsetof(fwdTab.Table); got != 8 {
		t.Fatalf("offsetof(winMibIPForwardTable2.Table) = %d, want 8", got)
	}

	if got := unsafe.Sizeof(winMibIfRow2{}); got != 1352 {
		t.Fatalf("sizeof(winMibIfRow2) = %d, want 1352", got)
	}
	var ifRow winMibIfRow2
	if got := unsafe.Offsetof(ifRow.Alias); got != 28 {
		t.Fatalf("offsetof(winMibIfRow2.Alias) = %d, want 28", got)
	}
	if got := unsafe.Offsetof(ifRow.Type); got != 1128 {
		t.Fatalf("offsetof(winMibIfRow2.Type) = %d, want 1128", got)
	}
	if got := unsafe.Offsetof(ifRow.OperStatus); got != 1156 {
		t.Fatalf("offsetof(winMibIfRow2.OperStatus) = %d, want 1156", got)
	}
	if got := unsafe.Offsetof(ifRow.TransmitLinkSpeed); got != 1192 {
		t.Fatalf("offsetof(winMibIfRow2.TransmitLinkSpeed) = %d, want 1192", got)
	}

	if got := unsafe.Sizeof(winMibIPInterfaceRow{}); got != 168 {
		t.Fatalf("sizeof(winMibIPInterfaceRow) = %d, want 168", got)
	}
	var ipRow winMibIPInterfaceRow
	if got := unsafe.Offsetof(ipRow.InterfaceLUID); got != 8 {
		t.Fatalf("offsetof(winMibIPInterfaceRow.InterfaceLUID) = %d, want 8", got)
	}
	if got := unsafe.Offsetof(ipRow.Metric); got != 148 {
		t.Fatalf("offsetof(winMibIPInterfaceRow.Metric) = %d, want 148", got)
	}
	if got := unsafe.Offsetof(ipRow.Connected); got != 156 {
		t.Fatalf("offsetof(winMibIPInterfaceRow.Connected) = %d, want 156", got)
	}
	if got := unsafe.Offsetof(ipRow.DisableDefaultRoutes); got != 166 {
		t.Fatalf("offsetof(winMibIPInterfaceRow.DisableDefaultRoutes) = %d, want 166", got)
	}
}

func TestLiveProbePlatformNetwork(t *testing.T) {
	res := probePlatformNetwork()
	if res.ProbeErr != "" {
		t.Fatalf("probePlatformNetwork returned error: %s", res.ProbeErr)
	}
	t.Logf("live Windows route probe: %s", res.summary())
}
