// Package probehttp defines the shared HTTP success policy for delay tests.
package probehttp

import "net/http"

// StatusOK checks the response promised by connectivity-check URLs.
// Other targets are user-defined latency probes and may intentionally redirect.
func StatusOK(path string, status int) bool {
	switch path {
	case "/generate_204", "/gen_204":
		return status == http.StatusNoContent
	default:
		return status >= 200 && status < 400
	}
}
