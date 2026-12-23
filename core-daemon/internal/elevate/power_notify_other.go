//go:build !windows

package elevate

// PowerNotifier is a no-op placeholder on non-Windows platforms.
type PowerNotifier struct{}

func StartPowerNotifier(_ func(event string)) (*PowerNotifier, error) {
	return nil, nil
}

func (n *PowerNotifier) Close() error {
	return nil
}
