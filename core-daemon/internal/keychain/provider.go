package keychain

// Item owns one generic password. Load returns a caller-owned copy.
type Item interface {
	Load() ([]byte, error)
	Create([]byte) error
}

// OpenItem is set by the unit-test packages at initialization only. Shipped
// builds have no flag, environment variable or file-based fallback.
var OpenItem = func(service, account string) Item { return New(service, account) }
