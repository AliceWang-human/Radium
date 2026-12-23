//go:build darwin && !mac_release

package sysproxy

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

const macLockName = "mac-system-proxy.lock"
const macJournalName = "mac-system-proxy-v1.json"

// The lab binary has no live proxy owner. No exported entry point connects
// the offline transaction code to macOS preferences or probes a listener.
var labProfile struct {
	sync.RWMutex
	dir string
}

func SetDataDir(dir string) {
	labProfile.Lock()
	defer labProfile.Unlock()
	labProfile.dir = dir
}

func Enable(string, int, []string, string) error { return model.ErrLabSystemProxy }
func IsActive() bool                             { return false }

// A previous lab build's record cannot make stopping a local listener fail.
func Disable(string) error { return nil }

func Clear(string) error {
	return RecoverStaleProxy(context.Background(), "", false)
}

func RecoverStaleProxy(_ context.Context, dataDir string, _ bool) error {
	if dataDir == "" {
		labProfile.RLock()
		dataDir = labProfile.dir
		labProfile.RUnlock()
	}
	pending, err := PendingRecovery(dataDir)
	if err != nil || pending {
		return errors.Join(fmt.Errorf("%w: Barium Lab leaves legacy records and system proxy settings untouched", ErrProxyRecoveryDeferred), err)
	}
	return nil
}
