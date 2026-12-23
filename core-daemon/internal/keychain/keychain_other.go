//go:build !darwin || ios

package keychain

// Unsupported platforms never fall back to a file or an in-memory key.
type Store struct{}

func New(_, _ string) *Store         { return &Store{} }
func (*Store) Load() ([]byte, error) { return nil, ErrUnavailable }
func (*Store) Create([]byte) error   { return ErrUnavailable }
