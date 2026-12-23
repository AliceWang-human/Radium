//go:build darwin && mac_release

package mactun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func socket(domain, kind, protocol int) (int, error) {
	// Darwin has no SOCK_CLOEXEC. The control socket must never be
	// inherited by ifconfig or passed to the core by accident.
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fd, err := unix.Socket(domain, kind, protocol)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	return fd, err
}

func allocate(mtu uint32) (int, string, error) {
	const (
		sysProtoControl          = 2
		utunOptIfname            = 2
		utunOptMaxPendingPackets = 16
	)
	fd, err := socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysProtoControl)
	if err != nil {
		return -1, "", err
	}
	var ctl unix.CtlInfo
	copy(ctl.Name[:], "com.apple.net.utun_control")
	if err := unix.IoctlCtlInfo(fd, &ctl); err != nil {
		return -1, "", errors.Join(err, unix.Close(fd))
	}
	// Unit zero asks the kernel to allocate an unused interface atomically.
	if err := unix.Connect(fd, &unix.SockaddrCtl{ID: ctl.Id}); err != nil {
		return -1, "", errors.Join(err, unix.Close(fd))
	}
	// Match sing-tun's Darwin queue sizing before transferring the FD.
	// The unprivileged core need only mark its socket nonblocking.
	batchSize := (512*1024)/int(mtu) + 1
	if err := unix.SetsockoptInt(fd, sysProtoControl, utunOptMaxPendingPackets, batchSize); err != nil {
		return -1, "", errors.Join(fmt.Errorf("set utun queue size: %w", err), unix.Close(fd))
	}
	name, err := unix.GetsockoptString(fd, sysProtoControl, utunOptIfname)
	if err != nil {
		return -1, "", errors.Join(err, unix.Close(fd))
	}
	return fd, name, nil
}

func ifconfig(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/sbin/ifconfig", args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	return cmd.Run()
}

// Use direct AF_LINK routes so the gateway is this utun even when another
// interface has a similar address. RTF_IFSCOPE would also restrict *lookups*
// to clients explicitly bound to utun, bypassing ordinary desktop traffic.
func linkRoute(index, sequence int, prefix netip.Prefix) *route.RouteMessage {
	addr := prefix.Addr()
	mask := net.CIDRMask(prefix.Bits(), addr.BitLen())
	var dst, netmask route.Addr
	if addr.Is4() {
		dst = &route.Inet4Addr{IP: addr.As4()}
		netmask = &route.Inet4Addr{IP: [4]byte(mask)}
	} else {
		dst = &route.Inet6Addr{IP: addr.As16()}
		netmask = &route.Inet6Addr{IP: [16]byte(mask)}
	}
	flags := unix.RTF_UP
	if prefix.Bits() == addr.BitLen() {
		flags |= unix.RTF_HOST
	}
	return &route.RouteMessage{
		Version: unix.RTM_VERSION, Type: unix.RTM_ADD, Flags: flags,
		Index: index, ID: uintptr(os.Getpid()), Seq: sequence,
		Addrs: []route.Addr{
			unix.RTAX_DST:     dst,
			unix.RTAX_GATEWAY: &route.LinkAddr{Index: index},
			unix.RTAX_NETMASK: netmask,
		},
	}
}

func addRoutes(name string, routes []netip.Prefix) error {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	if iface.Index <= 0 || iface.Index > 65535 || iface.Flags&net.FlagPointToPoint == 0 {
		return errors.New("invalid utun link")
	}
	fd, err := socket(unix.AF_ROUTE, unix.SOCK_RAW, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return writeRoutes(iface.Index, routes, func(request []byte) (int, error) {
		return unix.Write(fd, request)
	})
}

func writeRoutes(index int, routes []netip.Prefix, write func([]byte) (int, error)) error {
	for i, prefix := range routes {
		request, err := linkRoute(index, i+1, prefix).Marshal()
		if err != nil {
			return err
		}
		// RTM_ADD is exclusive. Treat EEXIST as a conflict even if the
		// destination is one of the standard split routes.
		n, err := write(request)
		if err != nil {
			return fmt.Errorf("add TUN route %s: %w", prefix, err)
		}
		if n != len(request) {
			return io.ErrShortWrite
		}
	}
	return nil
}
