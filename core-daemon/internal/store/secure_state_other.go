//go:build !darwin

package store

import "errors"

type stateSeal struct{}

func openDesktopStore(string) (*Store, error)      { return nil, errors.New("macOS only") }
func (*Store) publishProtected([]byte, bool) error { return errors.New("macOS only") }
func StartupCode(error) string                     { return "" }

func (s *Store) CheckpointProfileTraffic() error { return s.FlushProfileTraffic() }
