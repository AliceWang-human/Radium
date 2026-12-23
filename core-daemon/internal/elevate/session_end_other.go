//go:build !windows

package elevate

type SessionEndWatcher struct{}

func StartSessionEndWatcher(func()) (*SessionEndWatcher, error) {
	return nil, nil
}

func (*SessionEndWatcher) Close() {}
