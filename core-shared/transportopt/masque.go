// Package transportopt normalizes wire options shared by imports and dialers.
package transportopt

import "strings"

// Keep an unknown explicit value invalid. Never silently turn it into HTTP/3.
func Masque(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "quic", "http3", "h3":
		return "h3"
	case "http2", "h2":
		return "h2"
	}
	return strings.TrimSpace(raw)
}
