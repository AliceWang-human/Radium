//go:build darwin && mac_release

package macnet

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Exercise the actual inherited socket and kernel peer credentials without
// privileges, a filesystem listener, application data or network access.
func TestMacSessionChild(t *testing.T) {
	if os.Getenv("BARIUM_TEST_CHILD") != "yes" {
		return
	}
	c, err := SessionConn(3)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	hash, err := SelfHash()
	if err != nil {
		t.Fatal(err)
	}
	pid, err := CheckPeer(c, uint32(os.Getuid()), hash)
	if err != nil || pid != os.Getppid() {
		t.Fatalf("wrong parent %v %d %d", err, pid, os.Getppid())
	}
	if _, err := CheckPeer(c, uint32(os.Getuid()), strings.Repeat("0", 40)); err == nil {
		t.Fatal("accepted wrong parent signature")
	}
	r, err := Receive(c, false)
	if err != nil || r.Op != "ping" || Reply(c, nil, -1) != nil {
		t.Fatal("handshake", err)
	}
	r, err = Receive(c, true)
	if err == io.EOF {
		return
	}
	if err != nil || r.Op != "close" || Reply(c, nil, -1) != nil {
		t.Fatal("close", err)
	}
}

func TestMacSessionLifetime(t *testing.T) {
	if Running() || Probe("") == nil || Running() {
		t.Fatal("uninstalled status probe activated a worker")
	}
	if _, e := dial(); e == nil || Running() {
		t.Fatal("launched from a development build")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, lost := range []bool{false, true} {
		t.Run(fmt.Sprintf("owner-loss=%t", lost), func(t *testing.T) {
			cmd := exec.Command(exe, "-test.run=^TestMacSessionChild$", "-test.timeout=8s")
			cmd.Env = append(os.Environ(), "BARIUM_TEST_CHILD=yes")
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			c, err := launchSession(cmd)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if _, err = exchange(c, Request{Op: "ping"}); err != nil || !Running() {
				t.Fatal("failed to authenticate session", err)
			}
			if !lost {
				if _, err = exchange(c, Request{Op: "close"}); err != nil {
					t.Fatal(err)
				}
			}
			c.Close()
			deadline := time.Now().Add(4 * time.Second)
			for Running() && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if Running() || cmd.ProcessState == nil || !cmd.ProcessState.Success() {
				t.Fatal("worker did not exit cleanly")
			}
		})
	}
}

func TestMacGrantFormat(t *testing.T) {
	hash := strings.Repeat("a", 40)
	data := EncodeGrant(501, hash, []byte("fixture"))
	g, err := ParseGrant(data)
	if err != nil || g.UID != 501 || g.CoreHash != hash || len(g.SHA256) != 64 {
		t.Fatal(g, err)
	}
	for _, uid := range []string{"0", "0501", "2147483648", "-1", "1/2"} {
		if _, err = ParseGrant([]byte(uid + string(data[3:]))); err == nil {
			t.Fatal(uid)
		}
	}
	for _, v := range []string{"", string(data) + "extra", strings.ToUpper(string(data)), strings.Replace(string(data), hash, "!", 1), string(data[:len(data)-1])} {
		if _, err = ParseGrant([]byte(v)); err == nil {
			t.Fatal("accepted malformed grant")
		}
	}
	mode := os.ModeSetuid | 0750
	if !validFile(mode, 0, 80, 1, true) || !validFile(0644, 0, 0, 1, false) ||
		validFile(mode, 501, 80, 1, true) || validFile(mode, 0, 20, 1, true) ||
		validFile(0750, 0, 80, 1, true) || validFile(mode|0001, 0, 80, 1, true) ||
		validFile(mode, 0, 80, 2, true) || validFile(0664, 0, 0, 1, false) ||
		validFile(os.ModeSymlink|0644, 0, 0, 1, false) {
		t.Fatal("unsafe mode or ownership")
	}
}
