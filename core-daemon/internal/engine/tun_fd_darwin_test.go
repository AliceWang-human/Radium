//go:build with_gvisor && barium_patched_tun

package engine

import (
	"os"
	"strconv"
	"testing"

	"github.com/sagernet/gvisor/pkg/tcpip/stack"
	tun "github.com/sagernet/sing-tun"
	"golang.org/x/sys/unix"
)

// Exercise both NativeTun and the gVisor dispatcher over an anonymous socket
// pair. No traffic, real interface, DNS registration or route change is needed.
func TestMacTunDispatcherReleasesStopPipe(t *testing.T) {
	pipes := func() map[int]uint64 {
		t.Helper()
		dir, err := os.Open("/dev/fd")
		if err != nil {
			t.Fatal(err)
		}
		defer dir.Close()
		names, err := dir.Readdirnames(-1)
		if err != nil {
			t.Fatal(err)
		}
		result := make(map[int]uint64)
		for _, name := range names {
			fd, err := strconv.Atoi(name)
			var st unix.Stat_t
			if err != nil || unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
				continue
			}
			// Darwin also reports a kqueue as S_IFIFO, but it is read/write.
			// Stop pipes have one nonblocking reader and one nonblocking writer.
			flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
			if err == nil && flags&unix.O_ACCMODE != unix.O_RDWR && flags&unix.O_NONBLOCK != 0 {
				result[fd] = st.Ino
			}
		}
		return result
	}
	cycle := func() map[int]uint64 {
		t.Helper()
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(pair[1])
		if pair[0] == 0 { // sing-tun treats zero as a request for a real device.
			unix.Close(pair[0])
			t.Fatal("expected a nonzero socket descriptor")
		}
		dev, err := tun.New(tun.Options{
			FileDescriptor: pair[0], MTU: 1500, EXP_ExternalConfiguration: true,
		})
		if err != nil {
			unix.Close(pair[0])
			t.Fatal(err)
		}
		defer dev.Close()
		before := pipes()
		ep, nic, err := dev.(tun.GVisorTun).NewEndpoint()
		if err != nil {
			t.Fatal(err)
		}
		defer nic.QDisc.Close()
		defer ep.Close()
		ep.Attach(struct{ stack.NetworkDispatcher }{})
		defer func() {
			ep.Attach(nil)
			ep.Wait()
		}()
		// Only track the extra pipe created by NewEndpoint, not the one
		// owned by NativeTun or unrelated pipes inherited by the test.
		added := pipes()
		for fd, ino := range before {
			if added[fd] == ino {
				delete(added, fd)
			}
		}
		if len(added) != 2 {
			t.Fatalf("dispatcher stop pipe not observed: %v", added)
		}
		return added
	}

	for i := 1; i <= 100; i++ {
		added := cycle()
		remaining := pipes()
		for fd, ino := range added {
			if current, open := remaining[fd]; !open || ino != current {
				delete(added, fd)
			}
		}
		if len(added) != 0 {
			t.Fatalf("cycle %d: %d dispatcher pipe FDs leaked after detach and close: %v", i, len(added), added)
		}
	}
}
