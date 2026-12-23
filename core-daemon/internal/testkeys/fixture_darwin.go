// Package testkeys is imported exclusively from *_test.go. It models a
// process-local keychain, with no reads from the host or on-disk key material.
package testkeys

import (
	"bytes"
	"github.com/hacrubin/hacbox/core-daemon/internal/keychain"
	"sync"
	"testing"
)

type record struct {
	sync.Mutex
	value []byte
}

func (r *record) Load() ([]byte, error) {
	r.Lock()
	defer r.Unlock()
	if r.value == nil {
		return nil, keychain.ErrNotFound
	}
	return bytes.Clone(r.value), nil
}
func (r *record) Create(key []byte) error {
	r.Lock()
	defer r.Unlock()
	if r.value != nil {
		return keychain.ErrDuplicate
	}
	r.value = bytes.Clone(key)
	return nil
}

func init() {
	if !testing.Testing() {
		panic("test key storage cannot be used outside go test")
	}
	var items sync.Map
	keychain.OpenItem = func(service, account string) keychain.Item {
		item, _ := items.LoadOrStore([2]string{service, account}, new(record))
		return item.(*record)
	}
}
