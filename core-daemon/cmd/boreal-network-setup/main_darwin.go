//go:build darwin && mac_release

// One-shot helper updater for the unmodified, signed phase 11 core.
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/hacrubin/hacbox/core-daemon/internal/elevate"
	"github.com/hacrubin/hacbox/core-daemon/internal/macnet"
)

func run(args []string, install func() error) (int, error) {
	if len(args) != 1 || args[0] != "install" {
		return 64, errors.New("usage: boreal-network-setup install")
	}
	if err := install(); err != nil {
		if errors.Is(err, macnet.ErrBusy) {
			return 75, err
		}
		return 1, err
	}
	return 0, nil
}

func main() {
	code, err := run(os.Args[1:], elevate.RequestPhase11HelperInstall)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	os.Exit(code)
}
