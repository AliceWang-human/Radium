// Package keychain stores a single binary master key per service and account.
// Callers supply fixed, edition-specific names and generate the key themselves.
package keychain

import "errors"

var (
	ErrNotFound    = errors.New("keychain item not found")
	ErrDuplicate   = errors.New("keychain item already exists")
	ErrUnavailable = errors.New("cannot access the login keychain. Unlock it and allow access, then try again")
)
