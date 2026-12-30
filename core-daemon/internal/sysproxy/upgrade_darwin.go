//go:build darwin && mac_release

package sysproxy

import (
	"context"
	"encoding/json"
	"os"
	"syscall"
)

// RecoverForUpgrade is called only by the administrator-approved installer,
// after it verifies the previous grant and takes the service lock. The
// ordinary session reader never accepts a different owner.
func RecoverForUpgrade(dir string, uid uint32) error {
	s, err := NewServiceProxy(dir)
	if err != nil {
		return err
	}
	m := &s.owner
	if err := m.acquire(); err != nil {
		return err
	}
	defer m.release()
	return m.finishUpgrade(uid, listenerPresent)
}

func (m *macOwner) finishUpgrade(uid uint32, busy func(context.Context, int) bool) error {
	file, err := os.OpenFile(m.journalPath(), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	st := info.Sys().(*syscall.Stat_t)
	// Old setuid helpers transferred the private temporary file to the
	// granting user before renaming it in the root-only service directory.
	if info.Mode() != 0600 || st.Nlink != 1 || (st.Uid != 0 && st.Uid != uid) {
		return ErrProxyRecoveryDeferred
	}
	j, err := decodeJournal(file)
	if err != nil {
		return err
	}
	if busy(context.Background(), j.Port) {
		return ErrProxyRecoveryDeferred
	}
	if st.Uid != 0 {
		if err := validateProxyRequest(j.Port, j.Bypass); err != nil {
			return err
		}
		// Keep the canonical legacy bytes in the protected directory. Never
		// chown or replay a record from a user's application data directory.
		backup, err := os.CreateTemp(m.dir, macJournalName+".previous-*")
		if err != nil {
			return err
		}
		data, _ := json.Marshal(j) // decodeJournal already checked byte equality
		if _, err = backup.Write(data); err == nil {
			err = backup.Sync()
		}
		if e := backup.Close(); err == nil {
			err = e
		}
		if err != nil {
			_ = os.Remove(backup.Name())
			return err
		}
	}
	return m.restore(j)
}
