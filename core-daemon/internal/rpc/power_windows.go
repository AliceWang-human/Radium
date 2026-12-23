//go:build windows

package rpc

import (
	"fmt"
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	winIfOperStatusUp        uint32 = 1
	winIfTypeLoopback        uint32 = 24
	winIfTypePropVirtual     uint32 = 53
	winIfMaxStringSize              = 256
	winIfMaxPhysAddrLen             = 32
	winScopeLevelCount              = 16
	winAnySize                      = 1
)

var (
	iphlpapiRouteDLL         = syscall.NewLazyDLL("iphlpapi.dll")
	procGetIpForwardTable2   = iphlpapiRouteDLL.NewProc("GetIpForwardTable2")
	procFreeMibTable         = iphlpapiRouteDLL.NewProc("FreeMibTable")
	procGetIfEntry2          = iphlpapiRouteDLL.NewProc("GetIfEntry2")
	procGetIpInterfaceEntry  = iphlpapiRouteDLL.NewProc("GetIpInterfaceEntry")
	procInitIpInterfaceEntry = iphlpapiRouteDLL.NewProc("InitializeIpInterfaceEntry")
)

type winRawSockaddrInet struct {
	Family uint16
	Data   [26]byte
}

type winIPAddressPrefix struct {
	RawPrefix    winRawSockaddrInet
	PrefixLength uint8
	_            [2]byte
}

type winMibIPForwardRow2 struct {
	InterfaceLUID        uint64
	InterfaceIndex       uint32
	DestinationPrefix    winIPAddressPrefix
	NextHop              winRawSockaddrInet
	SitePrefixLength     uint8
	ValidLifetime        uint32
	PreferredLifetime    uint32
	Metric               uint32
	Protocol             uint32
	Loopback             bool
	AutoconfigureAddress bool
	Publish              bool
	Immortal             bool
	Age                  uint32
	Origin               uint32
}

type winMibIPForwardTable2 struct {
	NumEntries uint32
	_          uint32 // 8-byte alignment for Table[0].InterfaceLUID (uint64) on both 32-bit and 64-bit
	Table      [winAnySize]winMibIPForwardRow2
}

type winMibIfRow2 struct {
	InterfaceLUID               uint64
	InterfaceIndex              uint32
	InterfaceGUID               windows.GUID
	Alias                       [winIfMaxStringSize + 1]uint16
	Description                 [winIfMaxStringSize + 1]uint16
	PhysicalAddressLength       uint32
	PhysicalAddress             [winIfMaxPhysAddrLen]byte
	PermanentPhysicalAddress    [winIfMaxPhysAddrLen]byte
	MTU                         uint32
	Type                        uint32
	TunnelType                  uint32
	MediaType                   uint32
	PhysicalMediumType          uint32
	AccessType                  uint32
	DirectionType               uint32
	InterfaceAndOperStatusFlags uint8
	OperStatus                  uint32
	AdminStatus                 uint32
	MediaConnectState           uint32
	NetworkGUID                 windows.GUID
	ConnectionType              uint32
	_                           uint32 // explicit 8-byte alignment before uint64 counters (matches 32-bit & 64-bit ABI)
	TransmitLinkSpeed           uint64
	ReceiveLinkSpeed            uint64
	InOctets                    uint64
	InUcastPkts                 uint64
	InNUcastPkts                uint64
	InDiscards                  uint64
	InErrors                    uint64
	InUnknownProtos             uint64
	InUcastOctets               uint64
	InMulticastOctets           uint64
	InBroadcastOctets           uint64
	OutOctets                   uint64
	OutUcastPkts                uint64
	OutNUcastPkts               uint64
	OutDiscards                 uint64
	OutErrors                   uint64
	OutUcastOctets              uint64
	OutMulticastOctets          uint64
	OutBroadcastOctets          uint64
	OutQLen                     uint64
}

type winMibIPInterfaceRow struct {
	Family                               uint16
	_                                    [6]byte // explicit 8-byte alignment for InterfaceLUID (matches 32-bit & 64-bit ABI)
	InterfaceLUID                        uint64
	InterfaceIndex                       uint32
	MaxReassemblySize                    uint32
	InterfaceIdentifier                  uint64
	MinRouterAdvertisementInterval       uint32
	MaxRouterAdvertisementInterval       uint32
	AdvertisingEnabled                   bool
	ForwardingEnabled                    bool
	WeakHostSend                         bool
	WeakHostReceive                      bool
	UseAutomaticMetric                   bool
	UseNeighborUnreachabilityDetection   bool
	ManagedAddressConfigurationSupported bool
	OtherStatefulConfigurationSupported  bool
	AdvertiseDefaultRoute                bool
	RouterDiscoveryBehavior              int32
	DadTransmits                         uint32
	BaseReachableTime                    uint32
	RetransmitTime                       uint32
	PathMTUDiscoveryTimeout              uint32
	LinkLocalAddressBehavior             int32
	LinkLocalAddressTimeout              uint32
	ZoneIndices                          [winScopeLevelCount]uint32
	SitePrefixLength                     uint32
	Metric                               uint32
	NLMTU                                uint32
	Connected                            bool
	SupportsWakeUpPatterns               bool
	SupportsNeighborDiscovery            bool
	SupportsRouterDiscovery              bool
	ReachableTime                        uint32
	TransmitOffload                      uint8
	ReceiveOffload                       uint8
	DisableDefaultRoutes                 bool
}

func probePlatformNetwork() networkReadiness {
	ipv4Iface, hasV4, errV4 := findBestDefaultRouteWindows(windows.AF_INET)
	ipv6Iface, hasV6, errV6 := findBestDefaultRouteWindows(windows.AF_INET6)

	res := networkReadiness{
		HasIPv4DefaultRoute: hasV4,
		HasIPv6DefaultRoute: hasV6,
		IPv4Interface:       ipv4Iface,
		IPv6Interface:       ipv6Iface,
	}
	if errV4 != nil {
		res.IPv4ProbeErr = errV4.Error()
	}
	if errV6 != nil {
		res.IPv6ProbeErr = errV6.Error()
	}
	switch {
	case errV4 != nil && errV6 != nil:
		res.ProbeErr = fmt.Sprintf("v4=%v; v6=%v", errV4, errV6)
	case errV4 != nil:
		res.ProbeErr = fmt.Sprintf("v4=%v", errV4)
	case errV6 != nil:
		res.ProbeErr = fmt.Sprintf("v6=%v", errV6)
	}
	return res
}

func findBestDefaultRouteWindows(family uint16) (string, bool, error) {
	var tab *winMibIPForwardTable2
	r1, _, _ := procGetIpForwardTable2.Call(uintptr(family), uintptr(unsafe.Pointer(&tab)))
	if r1 != 0 {
		return "", false, syscall.Errno(r1)
	}
	if tab == nil {
		return "", false, nil
	}
	defer procFreeMibTable.Call(uintptr(unsafe.Pointer(tab)))

	if tab.NumEntries == 0 {
		return "", false, nil
	}

	rows := unsafe.Slice(&tab.Table[0], tab.NumEntries)
	lowestMetric := ^uint32(0)
	bestAlias := ""

	for i := range rows {
		row := &rows[i]
		if row.DestinationPrefix.PrefixLength != 0 {
			continue
		}
		if row.Loopback {
			continue
		}

		var ifRow winMibIfRow2
		ifRow.InterfaceLUID = row.InterfaceLUID
		if r, _, _ := procGetIfEntry2.Call(uintptr(unsafe.Pointer(&ifRow))); r != 0 {
			continue
		}
		if ifRow.OperStatus != winIfOperStatusUp {
			continue
		}
		if ifRow.Type == winIfTypePropVirtual || ifRow.Type == winIfTypeLoopback {
			continue
		}

		var ipRow winMibIPInterfaceRow
		_, _, _ = procInitIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&ipRow)))
		ipRow.InterfaceLUID = row.InterfaceLUID
		ipRow.Family = family
		if r, _, _ := procGetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&ipRow))); r != 0 {
			continue
		}
		if !ipRow.Connected || ipRow.DisableDefaultRoutes {
			continue
		}
		if !interfaceHasUsableFamilyAddr(int(ifRow.InterfaceIndex), family) {
			continue
		}

		metric := row.Metric + ipRow.Metric
		if metric < lowestMetric {
			lowestMetric = metric
			bestAlias = windows.UTF16ToString(ifRow.Alias[:])
			if bestAlias == "" {
				bestAlias = fmt.Sprintf("if#%d", ifRow.InterfaceIndex)
			}
		}
	}

	if bestAlias == "" {
		return "", false, nil
	}
	return bestAlias, true, nil
}

func interfaceHasUsableFamilyAddr(ifIndex int, family uint16) bool {
	if ifIndex <= 0 {
		return false
	}
	iface, err := net.InterfaceByIndex(ifIndex)
	if err != nil || iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
		return false
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			continue
		}
		if family == windows.AF_INET {
			if ip.To4() != nil {
				return true
			}
		} else if family == windows.AF_INET6 {
			if ip.To4() == nil && ip.To16() != nil {
				return true
			}
		}
	}
	return false
}
