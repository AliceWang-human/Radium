//go:build darwin && mac_release

// Package macnet defines the fixed capability boundary between the desktop
// core and its network helper. No filenames, scripts or profiles cross it.
package macnet

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hacrubin/hacbox/core-daemon/internal/macidentity"
	"github.com/hacrubin/hacbox/core-daemon/internal/tunpolicy"
)

const (
	Label      = macidentity.NetworkLabel
	Socket     = "/private/var/run/" + Label + ".sock"
	Tool       = "/Library/PrivilegedHelperTools/" + Label
	BundleBin  = "/Applications/" + macidentity.ProductName + ".app/Contents/Resources/bin/"
	Core       = BundleBin + "boreal-core"
	DNSKey     = "State:/Network/Service/" + macidentity.ApplicationID + "/DNS"
	MaxRequest = 32768
	Timeout    = 15 * time.Second
)

var (
	ErrUnavailable = errors.New("mac_network_service_required")
	ErrLost        = errors.New("mac_network_disconnected")
	ErrBusy        = errors.New("mac_network_busy")
	ErrPending     = errors.New("mac_network_recovery_pending")
	ErrTun         = errors.New("mac_tun_start_failed")
	ErrProxy       = errors.New("mac_proxy_apply_failed")
	ErrConflict    = errors.New("mac_proxy_conflict")
)

type TunConfig struct {
	MTU     uint32
	IPv6    bool
	Exclude []string
}

type Request struct {
	Op     string
	Port   int
	Bypass []string
	Tun    *TunConfig
}

func (r Request) valid() bool {
	switch r.Op {
	case "proxy", "tun-proxy":
		return r.Tun == nil && r.Port >= 1024 && r.Port <= 65535 && len(r.Bypass) <= 512
	case "open":
		return r.Tun != nil && r.Port == 0 && len(r.Bypass) == 0 && len(r.Tun.Exclude) <= tunpolicy.MaxExclusions
	case "ping", "clean", "start", "close", "unproxy":
		return r.Tun == nil && r.Port == 0 && len(r.Bypass) == 0
	}
	return false
}

// Only a four-byte header may block indefinitely on an active lease.
// Its lifetime is the lifetime of the kernel socket, including during sleep.
func Receive(c *net.UnixConn, active bool) (r Request, err error) {
	deadline := time.Now().Add(Timeout)
	if active {
		deadline = time.Time{}
	}
	if err = c.SetReadDeadline(deadline); err != nil {
		return
	}
	var header [4]byte
	if _, err = io.ReadFull(c, header[:1]); err != nil {
		return
	}
	if err = c.SetReadDeadline(time.Now().Add(Timeout)); err != nil {
		return
	}
	if _, err = io.ReadFull(c, header[1:]); err != nil {
		return
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > MaxRequest {
		return r, ErrLost
	}
	data := make([]byte, n)
	if _, err = io.ReadFull(c, data); err != nil {
		return
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(new(any)) != io.EOF || !r.valid() {
		return Request{}, ErrLost
	}
	return r, nil
}

// Keep previously shipped reply bytes stable.
var replies = []error{nil, ErrLost, ErrBusy, ErrPending, ErrTun, ErrProxy, ErrUnavailable, ErrConflict}

func Reply(c *net.UnixConn, result error, fd int) error {
	var rights []byte
	code := byte(1)
	for i, v := range replies {
		if result == v {
			code = byte(i)
			break
		}
	}
	if result == nil && fd >= 0 {
		rights = unix.UnixRights(fd)
	}
	if err := c.SetWriteDeadline(time.Now().Add(Timeout)); err != nil {
		return err
	}
	n, oob, err := c.WriteMsgUnix([]byte{code}, rights, nil)
	if err != nil || n != 1 || oob != len(rights) {
		return ErrLost
	}
	return nil
}

func send(c *net.UnixConn, r Request) error {
	data, err := json.Marshal(r)
	if err != nil || len(data) > MaxRequest || !r.valid() {
		return ErrLost
	}
	buf := make([]byte, 4, len(data)+4)
	binary.BigEndian.PutUint32(buf, uint32(len(data)))
	if c.SetWriteDeadline(time.Now().Add(Timeout)) != nil {
		return ErrLost
	}
	n, err := c.Write(append(buf, data...))
	if err != nil || n != 4+len(data) {
		return ErrLost
	}
	return nil
}

func readReply(c *net.UnixConn, wantFD bool) (int, error) {
	if c.SetReadDeadline(time.Now().Add(Timeout)) != nil {
		return -1, ErrLost
	}
	return receiveReply(c, wantFD)
}

// The TUN monitor also reads while idle. Its sender sets a deadline only
// when a command is in flight.
func receiveReply(c *net.UnixConn, wantFD bool) (int, error) {
	var data [1]byte
	oob := make([]byte, unix.CmsgSpace(4))
	n, anc, flags, _, err := c.ReadMsgUnix(data[:], oob)
	if err != nil || n != 1 {
		return -1, ErrLost
	}
	var fds []int
	messages, err := unix.ParseSocketControlMessage(oob[:anc])
	for _, m := range messages {
		rights, e := unix.ParseUnixRights(&m)
		if e != nil {
			err = e
			continue
		}
		for _, fd := range rights {
			unix.CloseOnExec(fd)
		}
		fds = append(fds, rights...)
	}
	if err == nil && flags&unix.MSG_CTRUNC == 0 && int(data[0]) < len(replies) {
		if len(fds) == 0 && (!wantFD || data[0] != 0) {
			return -1, replies[data[0]]
		}
		if wantFD && data[0] == 0 && len(fds) == 1 && fds[0] > 2 {
			return fds[0], nil
		}
	}
	for _, fd := range fds {
		_ = unix.Close(fd)
	}
	return -1, ErrLost
}
