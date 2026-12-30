package store

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"testing"
)

func TestCheckpointTrafficReopenCommitReset(t *testing.T) {
	dir := t.TempDir()
	open := func() *Store {
		s, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	node := auditItem(t, s, "fixture")
	if err := s.CheckpointProfileTraffic(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(s.checkpointPath()); !os.IsNotExist(err) {
		t.Fatal("idle write", err)
	}
	before, err := os.Stat(s.filePath)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		s.ProjectProfileTraffic(map[int64][2]int64{node.ID: {100, 200}})
		if err := s.CheckpointProfileTraffic(); err != nil {
			t.Fatal(err)
		}
		if !stateUnchanged(s.filePath, before) {
			t.Fatal("periodic config rewrite")
		}
	}
	raw, err := os.ReadFile(s.checkpointPath())
	if err != nil || bytes.Contains(raw, []byte("totals")) {
		t.Fatal("missing or unprotected checkpoint", err)
	}
	check := func(s *Store, n int64) {
		p, ok := s.GetProfile(node.ID)
		if !ok || p.TxBytes != n || p.RxBytes != n*2 {
			t.Fatalf("want %d, got %d/%d", n, p.TxBytes, p.RxBytes)
		}
	}
	// A new process reads the last durable checkpoint, not the last
	// unsaved monitor tick. Reopening twice never applies a delta twice.
	s.ProjectProfileTraffic(map[int64][2]int64{node.ID: {1, 2}})
	s = open()
	check(s, 300)
	check(open(), 300)
	if err := s.FlushProfileTraffic(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(s.checkpointPath()); !os.IsNotExist(err) {
		t.Fatal("final save left checkpoint", err)
	}
	s = open()
	check(s, 300)
	if err := s.ResetAllProfileTraffic(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.checkpointPath(), raw, 0600); err != nil {
		t.Fatal(err)
	}
	check(open(), 0)
	if err := os.WriteFile(s.checkpointPath(), []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	check(open(), 0)
	s.ProjectProfileTraffic(map[int64][2]int64{node.ID: {10, 20}})
	if err := open().Flush(); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckpointProfileTraffic(); !errors.Is(err, errStateBusy) {
		t.Fatal("stale writer", err)
	}
	check(open(), 0)
}

func TestCheckpointTrafficWriteVolume(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := auditItem(t, s, "node")
	for i := 2; i <= 500; i++ {
		p.ID = int64(i)
		p.Name = fmt.Sprintf("node-%d", i)
		s.data.Profiles = append(s.data.Profiles, p)
	}
	s.data.NextProfileID = 501
	if err := s.Flush(); err != nil {
		t.Fatal(err)
	}
	main := s.seal.previous
	var written int64
	for i := 1; i <= 6; i++ {
		s.ProjectProfileTraffic(map[int64][2]int64{int64(i): {10, 20}})
		if err := s.CheckpointProfileTraffic(); err != nil {
			t.Fatal(err)
		}
		st, err := os.Stat(s.checkpointPath())
		if err != nil {
			t.Fatal(err)
		}
		written += st.Size()
	}
	if !stateUnchanged(s.filePath, main) || written >= main.Size() {
		t.Fatal("expected compact checkpoints")
	}
	t.Logf("500 nodes, 6 periods: state=%d bytes, 6 counter files total=%d bytes, periodic state writes=0", main.Size(), written)
}
