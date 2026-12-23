package main

import "testing"

func TestMacStateSingleWriter(t *testing.T) {
	dir := t.TempDir()
	first, err := lockMacState(dir)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := lockMacState(dir); err == nil || err.Error() != "mac_state_busy" {
		if second != nil {
			second()
		}
		t.Fatal("concurrent writer allowed")
	}
	first()
	last, err := lockMacState(dir)
	if err != nil {
		t.Fatal(err)
	}
	last()
}
