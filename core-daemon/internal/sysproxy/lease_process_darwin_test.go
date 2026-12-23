//go:build darwin

package sysproxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// Both processes stage against one synthetic plist and serialize it with CF.
// The test never uses native Commit, system Apply, or a shared macOwner.
func TestMacOfflineLeaseProcess(t *testing.T) {
	if name := os.Getenv("BOREAL_OFFLINE_CHILD_PLIST"); name != "" {
		holdOfflineLease(t, name)
		return
	}
	t.Run("simulated-listener", func(t *testing.T) {
		runOfflineLeaseProcess(t, nil)
	})
	t.Run("ephemeral-loopback", func(t *testing.T) {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Skipf("loopback bind restricted: %v", err)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		runOfflineLeaseProcess(t, listener)
	})
}

func runOfflineLeaseProcess(t *testing.T, listener net.Listener) {
	f := newOfflineFixture(t, false)
	want := f.snapshot(t)
	restart := f.owner(t)

	// Keep this ephemeral port under test control for the entire live probe.
	// It represents another process retaining the port after the owner dies.
	port := 49152 + rand.IntN(16384) // synthetic journal only, never dialed
	if listener != nil {
		port = listener.Addr().(*net.TCPAddr).Port
	}
	probes := 0
	restart.busy = func(ctx context.Context, candidate int) bool {
		if candidate != port {
			t.Fatalf("refusing to probe a port outside this fixture")
		}
		probes++
		return listener == nil || listenerPresent(ctx, candidate)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, exe, "-test.run=^TestMacOfflineLeaseProcess$", "-test.count=1")
	child.Dir = filepath.Dir(f.path)
	child.Env = append(os.Environ(),
		"BOREAL_OFFLINE_CHILD_PLIST="+filepath.Base(f.path),
		"BOREAL_OFFLINE_CHILD_PORT="+strconv.Itoa(port))
	child.Stderr = os.Stderr
	keepAlive, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer keepAlive.Close()
	ready, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			cancel()
			_ = child.Wait()
		}
	}()
	if line, err := bufio.NewReader(ready).ReadString('\n'); err != nil || line != "lease-ready\n" {
		t.Fatalf("child failed to establish the lease: %q, %v", line, err)
	}
	active := f.snapshot(t)
	target := (&proxyJournal{Port: port, Bypass: []string{"child.invalid"}}).target()
	if !reflect.DeepEqual(active["first"].Proxy, target) || !reflect.DeepEqual(active["second"].Proxy, target) {
		t.Fatal("child did not persist both proxy configurations")
	}
	if err := restart.recover(ctx); !errors.Is(err, ErrProxyRecoveryDeferred) ||
		!errors.Is(err, syscall.EWOULDBLOCK) || probes != 0 || f.writes != 0 {
		t.Fatalf("live child's kernel lock did not block recovery: %v", err)
	}
	t.Log("child owns the file lock, parent recovery refused before any listener probe")

	// A separate SC session changes HTTPS and bypass before the crash.
	changed := active["first"].Proxy
	host := "independent.invalid"
	changed.Endpoints[1].Host = &host
	changed.Bypass = []string{"later.invalid"}
	f.externalChange(t, "first", changed)
	original := want["first"]
	original.Proxy.Endpoints[1] = changed.Endpoints[1]
	original.Proxy.Bypass = changed.Bypass
	want["first"] = original
	beforeCrash := f.snapshot(t)

	// Kill only the test child created above, never a PID from disk.
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	var exit *exec.ExitError
	if err := child.Wait(); !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL || ctx.Err() != nil {
		t.Fatalf("unexpected test child termination: %v", err)
	}
	if err := restart.recover(ctx); !errors.Is(err, ErrProxyRecoveryDeferred) ||
		probes != 1 || f.writes != 1 || !reflect.DeepEqual(f.snapshot(t), beforeCrash) {
		t.Fatalf("recovery did not defer for the occupied loopback port: %v", err)
	}
	if listener != nil {
		t.Log("SIGKILL released the file lock, ephemeral loopback listener blocked recovery")
		if err := listener.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		t.Log("SIGKILL released the file lock, simulated listener blocked recovery")
	}
	// Once our socket is closed the port can be reassigned. Do not dial it.
	restart.busy = func(context.Context, int) bool { return false }
	if err := restart.recover(ctx); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.snapshot(t), want) || f.writes != 2 || f.checks != 1 || restart.lease != nil {
		t.Fatal("recovery failed to restore only child-owned settings")
	}
	if _, err := os.Stat(restart.journalPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("recovery journal was not removed")
	}
	if err := restart.recover(ctx); err != nil || f.writes != 2 || f.checks != 1 {
		t.Fatalf("repeated recovery must be a no-op: %v", err)
	}
	t.Log("reopened private plist verified restored endpoints, preserved external edits and idempotent cleanup")
}

func holdOfflineLease(t *testing.T, name string) {
	t.Helper()
	if filepath.Base(name) != name {
		t.Fatal("expected a private fixture basename")
	}
	path, err := filepath.Abs(name)
	if err != nil {
		t.Fatal(err)
	}
	f := &offlineFixture{path: path, nativeCommit: false}
	f.snapshot(t) // also checks the absolute private file name before opening SC
	raw, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, []byte(offlinePlist)) {
		t.Fatal("child expected a new offline fixture")
	}
	port, err := strconv.Atoi(os.Getenv("BOREAL_OFFLINE_CHILD_PORT"))
	if err != nil {
		t.Fatal(err)
	}
	m := f.owner(t)
	if err := m.enable(port, []string{"child.invalid"}); err != nil {
		t.Fatal(err)
	}
	if m.lease == nil || !m.active || f.writes != 1 || f.checks != 1 {
		t.Fatal("child did not complete the offline transaction")
	}
	fmt.Fprintln(os.Stdout, "lease-ready")
	// EOF also lets the child exit if its parent terminates unexpectedly.
	_, _ = io.Copy(io.Discard, os.Stdin)
}
