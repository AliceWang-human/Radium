//go:build !windows && !darwin

package sysproxy

import "sync"

var (
	mu     sync.Mutex
	active bool
)

func Enable(host string, port int, bypass []string, userSID string) error {
	mu.Lock()
	active = true
	mu.Unlock()
	return nil
}

func Disable(userSID string) error {
	mu.Lock()
	active = false
	mu.Unlock()
	return nil
}

func IsActive() bool {
	mu.Lock()
	defer mu.Unlock()
	return active
}
