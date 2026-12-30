//go:build darwin && mac_release

package main

import (
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/macnet"
	"github.com/hacrubin/hacbox/core-daemon/internal/sysproxy"
	"golang.org/x/sys/unix"
)

// Exercise the actual service and wire format with an unnamed socketpair.
// No listener, system lock, installed job, network interface or proxy is used.
const (
	openFrame     = `{"Op":"open","Tun":{"MTU":1500,"IPv6":true,"Exclude":["10.0.0.0/8"]}}`
	startFrame    = `{"Op":"start"}`
	closeFrame    = `{"Op":"close"}`
	proxyFrame    = `{"Op":"proxy","Port":17891,"Bypass":["localhost"]}`
	tunProxyFrame = `{"Op":"tun-proxy","Port":17891,"Bypass":["localhost"]}`
	unproxyFrame  = `{"Op":"unproxy"}`
	pingFrame     = `{"Op":"ping"}`
	cleanFrame    = `{"Op":"clean"}`
)

const (
	replyOK byte = iota
	replyLost
	replyBusy
	replyPending
	replyTun
	replyProxy
	_
	replyConflict
)

type fakeDrivers struct {
	service
	reader, writer     *os.File
	events             []string
	fail               map[string]int
	staleJournal       bool
	checks, conflictAt int
}

func drivers(t *testing.T) *fakeDrivers {
	t.Helper()
	rd, wr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rd.Close(); wr.Close() })
	f := &fakeDrivers{reader: rd, writer: wr, fail: map[string]int{}}
	f.proxy = f
	f.lock = func() (func(), error) {
		return func() { f.step("unlock") }, f.step("lock")
	}
	f.open = func(cfg macnet.TunConfig) (device, error) {
		if cfg.MTU != 1500 || !cfg.IPv6 || !slices.Equal(cfg.Exclude, []string{"10.0.0.0/8"}) {
			t.Errorf("incorrect tunnel parameters: %+v", cfg)
		}
		return f, f.step("open")
	}
	return f
}

// Service operations run under service.owner. Tests only inspect this log
// after joining the handler, including in the competing-client cases.
func (f *fakeDrivers) step(op string) error {
	f.events = append(f.events, op)
	if f.fail[op] > 0 {
		f.fail[op]--
		return errors.New("injected " + op + " error")
	}
	return nil
}

func (f *fakeDrivers) check(t *testing.T, want string) {
	t.Helper()
	if got := strings.Join(f.events, " "); got != want {
		t.Fatalf("driver calls: got %q, want %q", got, want)
	}
	f.events = nil
}

func (f *fakeDrivers) Enable(port int, bypass []string) error {
	if f.fail["external"] != 0 {
		return sysproxy.ErrProxyChanged
	}
	if port != 17891 || !slices.Equal(bypass, []string{"localhost"}) {
		return errors.New("incorrect proxy parameters")
	}
	return f.step("enable")
}
func (f *fakeDrivers) CleanupPending() bool { return f.staleJournal }
func (f *fakeDrivers) CheckTunnel() error {
	f.checks++
	if f.checks == f.conflictAt {
		return sysproxy.ErrProxyChanged
	}
	return nil
}
func (f *fakeDrivers) Disable() error { return f.step("disable") }
func (f *fakeDrivers) Recover() error {
	err := f.step("recover")
	if err != nil && f.staleJournal {
		return sysproxy.ErrDetachedCleanup
	}
	return err
}
func (f *fakeDrivers) FD() int      { return int(f.writer.Fd()) }
func (f *fakeDrivers) Start() error { return f.step("start") }
func (f *fakeDrivers) Close() error { return errors.Join(f.step("close"), f.writer.Close()) }

type testPeer struct {
	*net.UnixConn
	t    *testing.T
	done chan struct{}
}

func (f *fakeDrivers) connect(t *testing.T) *testPeer {
	return f.connectContext(t, context.Background())
}

func (f *fakeDrivers) connectContext(t *testing.T, ctx context.Context) *testPeer {
	t.Helper()
	raw, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	wrap := func(fd int) *net.UnixConn {
		file := os.NewFile(uintptr(fd), "anonymous-test-socket")
		conn, err := net.FileConn(file)
		file.Close()
		if err != nil {
			t.Fatal(err)
		}
		return conn.(*net.UnixConn)
	}
	client, server := wrap(raw[0]), wrap(raw[1])
	p := &testPeer{client, t, make(chan struct{})}
	t.Cleanup(p.disconnect)
	go func() {
		defer close(p.done)
		f.serveSession(ctx, server)
	}()
	if err := client.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *testPeer) wait() {
	p.t.Helper()
	select {
	case <-p.done:
	case <-time.After(4 * time.Second):
		p.t.Fatal("service handler did not terminate")
	}
}

func (p *testPeer) disconnect() {
	p.t.Helper()
	p.Close()
	p.wait()
}

func (p *testPeer) send(frame string) {
	p.t.Helper()
	buf := binary.BigEndian.AppendUint32(nil, uint32(len(frame)))
	n, err := p.Write(append(buf, frame...))
	if err != nil || n != len(frame)+4 {
		p.t.Fatalf("write request: %d / %v", n, err)
	}
}

func (p *testPeer) exchange(frame string, want byte) *os.File {
	p.t.Helper()
	p.send(frame)
	var code [1]byte
	oob := make([]byte, unix.CmsgSpace(4))
	n, anc, flags, _, err := p.ReadMsgUnix(code[:], oob)
	if err != nil || n != 1 || flags&unix.MSG_CTRUNC != 0 || code[0] != want {
		p.t.Fatalf("reply to %s: got %d, want %d, error %v", frame, code[0], want, err)
	}
	if frame != openFrame || want != replyOK {
		if anc != 0 {
			p.t.Fatal("unexpected descriptor")
		}
		return nil
	}
	msg, err := unix.ParseSocketControlMessage(oob[:anc])
	if err != nil || len(msg) != 1 {
		p.t.Fatal("missing descriptor", err)
	}
	fds, err := unix.ParseUnixRights(&msg[0])
	if err != nil || len(fds) != 1 || fds[0] < 3 {
		p.t.Fatal("invalid descriptor", err)
	}
	fd := os.NewFile(uintptr(fds[0]), "received-tunnel")
	p.t.Cleanup(func() { fd.Close() })
	return fd
}

func TestMacServiceTunnel(t *testing.T) {
	for _, tc := range []struct{ name, fail, calls string }{
		{"success", "", "open start close"},
		{"abort", "", "open close"},
		{"lost-before-start", "", "open close"},
		{"lost-after-start", "", "open start close"},
		{"unexpected-proxy", "", "open start close"},
		{"failed-open", "open", "open"},
		{"failed-start", "start", "open start close"},
		{"failed-close", "close", "open start close"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := drivers(t)
			f.fail[tc.fail] = 1
			p := f.connect(t)
			if tc.fail == "open" {
				p.exchange(openFrame, replyTun)
			} else {
				fd := p.exchange(openFrame, replyOK)
				switch tc.name {
				case "lost-before-start":
					p.disconnect()
				case "abort":
					p.exchange(closeFrame, replyOK)
				case "failed-start":
					p.exchange(startFrame, replyTun)
				default:
					p.exchange(startFrame, replyOK)
					switch tc.name {
					case "lost-after-start":
						p.disconnect()
					case "unexpected-proxy":
						p.send(proxyFrame)
					case "failed-close":
						p.exchange(closeFrame, replyTun)
					default:
						p.exchange(closeFrame, replyOK)
					}
				}
				p.wait()
				// The received descriptor must outlive the service's copy.
				if _, err := fd.Write([]byte{42}); err != nil {
					t.Fatal(err)
				}
				fd.Close()
				if err := f.reader.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				if got, err := io.ReadAll(f.reader); err != nil || !slices.Equal(got, []byte{42}) {
					t.Fatalf("tunnel descriptor transfer or release: %v / %v", got, err)
				}
			}
			p.wait()
			f.check(t, "lock recover "+tc.calls+" unlock")
		})
	}
}

func TestMacServiceTunnelProxy(t *testing.T) {
	for _, exit := range []string{"stop", "close", "eof", "invalid", "apply-failure", "handoff", "external"} {
		t.Run(exit, func(t *testing.T) {
			f := drivers(t)
			want := replyOK
			events := "lock recover open start enable disable close unlock"
			switch exit {
			case "apply-failure":
				f.fail["enable"], want = 1, replyProxy
			case "handoff":
				f.proxy = detachedProxy{f.proxy}
			case "external":
				f.fail["external"], want = 1, replyConflict
				events = "lock recover open start disable close unlock"
			}
			p := f.connect(t)
			p.exchange(openFrame, replyOK).Close()
			p.exchange(startFrame, replyOK)
			p.exchange(tunProxyFrame, want)
			switch exit {
			case "eof":
				p.disconnect()
			case "invalid":
				p.send(proxyFrame)
			case "close", "apply-failure":
				p.exchange(closeFrame, replyOK)
			default:
				if exit == "handoff" {
					p.exchange(pingFrame, replyPending)
				} else {
					p.exchange(pingFrame, replyOK)
				}
				p.exchange(unproxyFrame, replyOK)
				other := f.connect(t)
				other.exchange(proxyFrame, replyBusy)
				other.wait()
				p.exchange(closeFrame, replyOK)
			}
			p.wait()
			f.check(t, events)
		})
	}
}

func TestMacServiceTunnelProxyRetry(t *testing.T) {
	f := drivers(t)
	f.fail["disable"] = 3
	p := f.connect(t)
	p.exchange(openFrame, replyOK).Close()
	p.exchange(startFrame, replyOK)
	p.exchange(tunProxyFrame, replyOK)
	p.exchange(unproxyFrame, replyPending)
	p.exchange(pingFrame, replyPending)
	p.exchange(tunProxyFrame, replyPending)
	p.exchange(unproxyFrame, replyOK)
	p.exchange(closeFrame, replyOK)
	p.wait()
	f.check(t, "lock recover open start enable disable disable disable disable close unlock")
}

func TestMacServiceTunnelProxyInterruptedRecovery(t *testing.T) {
	f := drivers(t)
	f.fail["disable"] = 3
	p := f.connect(t)
	p.exchange(openFrame, replyOK).Close()
	p.exchange(startFrame, replyOK)
	p.exchange(tunProxyFrame, replyOK)
	p.exchange(closeFrame, replyPending)
	p.wait()
	if !f.pending.Load() {
		t.Fatal("lost proxy restoration after closing TUN")
	}
	f.recover()
	if f.pending.Load() {
		t.Fatal("proxy recovery never completed")
	}
	f.check(t, "lock recover open start enable disable disable disable close unlock lock recover unlock")
}

func TestMacServiceExclusiveLease(t *testing.T) {
	f := drivers(t)
	owner := f.connect(t)
	owner.exchange(proxyFrame, replyOK)
	// The periodic recovery worker and new clients must leave the live
	// connection untouched. Health checks remain available.
	f.recover()
	for _, frame := range []string{openFrame, proxyFrame, cleanFrame, pingFrame} {
		other := f.connect(t)
		if frame == pingFrame {
			other.exchange(frame, replyOK)
		} else {
			other.exchange(frame, replyBusy)
		}
		other.wait()
	}
	owner.exchange(closeFrame, replyOK)
	owner.wait()
	f.check(t, "lock recover enable disable unlock")
	f.fail["lock"] = 1
	blocked := f.connect(t)
	blocked.exchange(openFrame, replyBusy)
	blocked.wait()
	f.check(t, "lock")
	next := f.connect(t)
	next.exchange(cleanFrame, replyOK)
	next.wait()
	f.check(t, "lock recover unlock")
}

func TestMacServiceProxyRetry(t *testing.T) {
	f := drivers(t)
	f.fail["enable"], f.fail["disable"] = 1, 3
	p := f.connect(t)
	p.exchange(proxyFrame, replyProxy)
	p.exchange(proxyFrame, replyOK)
	p.exchange(closeFrame, replyPending)
	p.exchange(proxyFrame, replyPending)
	probe := f.connect(t)
	probe.exchange(pingFrame, replyPending)
	probe.wait()
	p.exchange(closeFrame, replyOK)
	probe = f.connect(t)
	probe.exchange(pingFrame, replyOK)
	probe.wait()
	p.wait()
	f.check(t, "lock recover enable enable disable disable disable disable unlock")
}

func TestMacServiceSessionSettlesTransientFailure(t *testing.T) {
	f := drivers(t)
	f.fail["disable"] = 2
	p := f.connect(t)
	p.exchange(proxyFrame, replyOK)
	p.exchange(closeFrame, replyOK)
	p.wait()
	if f.pending.Load() {
		t.Fatal("owner did not resolve the transient failure")
	}
	f.check(t, "lock recover enable disable disable disable unlock")
}

func TestMacServiceCloseAcknowledgesReleasedLease(t *testing.T) {
	f := drivers(t)
	unlocking, release := make(chan struct{}), make(chan struct{})
	f.lock = func() (func(), error) {
		return func() {
			close(unlocking)
			<-release
		}, nil
	}
	p := f.connect(t)
	p.exchange(proxyFrame, replyOK)
	p.send(closeFrame)
	select {
	case <-unlocking:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("helper did not attempt to release the lease")
	}
	// A reply queued before unlock would already be readable here.
	var buf [1]byte
	raw, err := p.SyscallConn()
	var peek error
	if err == nil {
		err = raw.Control(func(fd uintptr) {
			_, _, peek = unix.Recvfrom(int(fd), buf[:], unix.MSG_PEEK|unix.MSG_DONTWAIT)
		})
	}
	close(release)
	if err != nil || !errors.Is(peek, unix.EAGAIN) {
		t.Fatal("close returned before lease release", err, peek)
	}
	if _, err := io.ReadFull(p, buf[:]); err != nil || buf[0] != replyOK {
		t.Fatal("missing released lease confirmation", err)
	}
	p.wait()
}

func TestMacServiceImmediateSwitch(t *testing.T) {
	for range 100 {
		t.Run("proxy-tun-proxy", func(t *testing.T) {
			f := drivers(t)
			// Deliberately do not join the previous handler before switching.
			first := f.connect(t)
			first.exchange(proxyFrame, replyOK)
			first.exchange(closeFrame, replyOK)
			tun := f.connect(t)
			fd := tun.exchange(openFrame, replyOK)
			tun.exchange(startFrame, replyOK)
			fd.Close()
			tun.exchange(closeFrame, replyOK)
			last := f.connect(t)
			last.exchange(proxyFrame, replyOK)
			last.exchange(closeFrame, replyOK)
			first.wait()
			tun.wait()
			last.wait()
			f.check(t, "lock recover enable disable unlock lock recover open start close unlock lock recover enable disable unlock")
		})
	}
}

func TestMacServiceDetachedBeforeJournalCleanup(t *testing.T) {
	f := drivers(t)
	f.staleJournal = true
	p := f.connect(t)
	p.exchange(proxyFrame, replyOK)
	p.exchange(closeFrame, replyOK)
	p.wait()
	if !f.pending.Load() {
		t.Fatal("lost independent cleanup task")
	}
	f.check(t, "lock recover enable disable unlock")
	f.fail["recover"] = 2
	for _, v := range []struct {
		op   string
		want byte
	}{{proxyFrame, replyPending}, {cleanFrame, replyOK}} {
		q := f.connect(t)
		q.exchange(v.op, v.want)
		q.wait()
		f.check(t, "lock recover unlock")
	}
	f.staleJournal = false
	f.recover()
	if f.pending.Load() {
		t.Fatal("background recovery did not clear the task")
	}
	f.check(t, "lock recover unlock")
}

func TestMacServiceProtectExternalProxy(t *testing.T) {
	f := drivers(t)
	f.fail["external"] = 1
	p := f.connect(t)
	p.exchange(proxyFrame, replyConflict)
	p.exchange(closeFrame, replyOK)
	p.wait()
	f.check(t, "lock recover disable unlock")
	for _, check := range []int{1, 2} {
		f := drivers(t)
		f.conflictAt = check
		p := f.connect(t)
		if check == 1 {
			p.exchange(openFrame, replyConflict)
			p.wait()
			f.check(t, "lock recover unlock")
		} else {
			fd := p.exchange(openFrame, replyOK)
			p.exchange(startFrame, replyConflict)
			fd.Close()
			p.wait()
			f.check(t, "lock recover open close unlock")
		}
	}
}

func TestMacServiceCrashRecovery(t *testing.T) {
	f := drivers(t)
	f.fail["disable"] = 3 // exhaust the bounded close retries
	p := f.connect(t)
	p.exchange(proxyFrame, replyOK)
	p.disconnect()
	f.check(t, "lock recover enable disable disable disable unlock")
	probe := func(want byte) {
		health := f.connect(t)
		health.exchange(pingFrame, want)
		health.wait()
	}
	probe(replyPending)
	f.fail["recover"] = 1
	blocked := f.connect(t)
	blocked.exchange(openFrame, replyPending)
	blocked.wait()
	f.check(t, "lock recover unlock")
	f.fail["lock"] = 1
	f.recover()
	probe(replyPending)
	f.check(t, "lock")
	f.recover()
	probe(replyOK)
	f.check(t, "lock recover unlock")
}

func TestMacServiceProtocolErrors(t *testing.T) {
	f := drivers(t)
	for _, frame := range []string{
		`{"Op":"open","Tun":{"MTU":1500,"Path":"/tmp/device"}}`,
		`{"Op":"proxy","Port":80}`, `{"Op":"run"}`, `{"Op":"ping"}{}`, "",
		`{"Op":"tun-proxy","Port":80}`, `{"Op":"unproxy","Port":17891}`,
	} {
		p := f.connect(t)
		p.send(frame)
		p.wait()
		f.check(t, "")
	}
	for _, frame := range []string{startFrame, closeFrame, tunProxyFrame, unproxyFrame} {
		p := f.connect(t)
		p.exchange(frame, replyLost)
		p.wait()
		f.check(t, "lock recover unlock")
	}
	for _, frame := range []string{openFrame, "{", tunProxyFrame, unproxyFrame} {
		p := f.connect(t)
		p.exchange(proxyFrame, replyOK)
		p.send(frame)
		p.wait()
		f.check(t, "lock recover enable disable unlock")
	}
	for _, frame := range []string{tunProxyFrame, unproxyFrame} {
		f := drivers(t)
		p := f.connect(t)
		p.exchange(openFrame, replyOK).Close()
		p.send(frame)
		p.wait()
		f.check(t, "lock recover open close unlock")
	}
}

func TestMacServicePrincipalAndLegacyFingerprint(t *testing.T) {
	hash := strings.Repeat("ab", 20)
	for _, uid := range []string{"", "0", "-1", "+501", "0501", " 501", "2147483648", "4294967296", "501;echo"} {
		if _, err := principal(uid, hash); !errors.Is(err, macnet.ErrUnavailable) {
			t.Fatalf("accepted malformed owner %q", uid)
		}
	}
	for _, invalid := range []string{"", hash[1:], hash + "00", strings.Repeat("xx", 20), "</string>"} {
		if _, err := principal("501", invalid); !errors.Is(err, macnet.ErrUnavailable) {
			t.Fatal("accepted malformed identity")
		}
	}
	for _, args := range [][]string{nil, {"install"}, {"serve", "501"}, {"serve", "501", hash}, {"session", "extra"}, {"session"}, {"serve", "501", hash, "extra"}, {"serve", "0", hash}, {"unknown", "0", hash}} {
		if !errors.Is(run(args), macnet.ErrUnavailable) {
			t.Fatalf("accepted invalid arguments %q", args)
		}
	}
	uid, err := principal("501", hash)
	if err != nil || uid != 501 {
		t.Fatal(uid, err)
	}
	var config struct {
		Keys   []string `xml:"dict>key"`
		Values []string `xml:"dict>string"`
		Args   []string `xml:"dict>array>string"`
	}
	if err := xml.Unmarshal(job(uid, hash), &config); err != nil ||
		!slices.Equal(config.Keys, []string{"Label", "ProgramArguments", "RunAtLoad", "KeepAlive", "ProcessType", "ThrottleInterval"}) ||
		!slices.Equal(config.Values, []string{macnet.Label, "Background"}) ||
		!slices.Equal(config.Args, []string{macnet.Tool, "serve", "501", hash}) {
		t.Fatalf("incorrect launch job: %+v / %v", config, err)
	}
}

type detachedProxy struct{ proxyDriver }

func (detachedProxy) Healthy() bool { return false }

func TestMacServicePingReportsExternalHandoff(t *testing.T) {
	f := drivers(t)
	f.proxy = detachedProxy{f.proxy}
	owner := f.connect(t)
	owner.exchange(proxyFrame, replyOK)
	owner.exchange(pingFrame, replyPending)
	probe := f.connect(t)
	probe.exchange(pingFrame, replyPending)
	probe.wait()
	owner.exchange(closeFrame, replyOK)
	owner.wait()
	f.check(t, "lock recover enable disable unlock")
}

// Deliver SIGTERM only to a disposable copy of the test binary. Keep the
// client socket open, as happens when the helper terminates before the UI.
func TestMacServiceTerminateBeforeCore(t *testing.T) {
	if os.Getenv("RADIUM_TEST_HELPER_TERM") != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestMacServiceTerminateBeforeCore$")
		cmd.Env = append(os.Environ(), "RADIUM_TEST_HELPER_TERM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("termination: %s %v", out, err)
		}
		return
	}
	for _, tun := range []bool{false, true} {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
		f := drivers(t)
		p := f.connectContext(t, ctx)
		expected := "lock recover enable disable unlock"
		if tun {
			p.exchange(openFrame, replyOK).Close()
			p.exchange(startFrame, replyOK)
			p.exchange(tunProxyFrame, replyOK)
			expected = "lock recover open start enable disable close unlock"
		} else {
			p.exchange(proxyFrame, replyOK)
		}
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		p.wait()
		stop()
		f.check(t, expected)
	}
}
