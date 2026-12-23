//go:build darwin && mac_release

package macnet

import (
	"net"
	"os"
	"os/exec"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

var liveChildren atomic.Int32

func Running() bool { return liveChildren.Load() > 0 }

// The child gets one end of an already-connected socket. There is no
// filesystem listener and no root service waiting for other clients.
func sessionPair() (*net.UnixConn, *os.File, error) {
	syscall.ForkLock.RLock()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err == nil {
		unix.CloseOnExec(fds[0])
		unix.CloseOnExec(fds[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, err
	}
	child := os.NewFile(uintptr(fds[1]), "helper-session")
	parent, err := SessionConn(uintptr(fds[0]))
	if err != nil {
		child.Close()
		return nil, nil, err
	}
	return parent, child, nil
}

// SessionConn takes ownership of the descriptor, including on failure.
func SessionConn(fd uintptr) (*net.UnixConn, error) {
	f := os.NewFile(fd, "session")
	if f == nil {
		return nil, ErrUnavailable
	}
	defer f.Close()
	c, err := net.FileConn(f)
	if err != nil {
		return nil, ErrUnavailable
	}
	conn, ok := c.(*net.UnixConn)
	if !ok || conn.LocalAddr().Network() != "unix" {
		c.Close()
		return nil, ErrUnavailable
	}
	return conn, nil
}

func dial() (*net.UnixConn, error) {
	if _, err := coreGrant(); err != nil {
		return nil, err
	}
	cmd := exec.Command(Tool, "session")
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=/var/root"}
	// Let the worker finish restoring its own settings if the desktop's
	// process group is terminated. Owner loss is signaled by socket EOF.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return launchSession(cmd)
}

func launchSession(cmd *exec.Cmd) (*net.UnixConn, error) {
	parent, child, err := sessionPair()
	if err != nil {
		return nil, ErrUnavailable
	}
	defer child.Close()
	cmd.ExtraFiles = []*os.File{child}
	if err = cmd.Start(); err != nil {
		parent.Close()
		return nil, ErrUnavailable
	}
	liveChildren.Add(1)
	go func() {
		_ = cmd.Wait()
		liveChildren.Add(-1)
	}()
	return parent, nil
}
