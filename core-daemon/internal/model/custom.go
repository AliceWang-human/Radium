package model

import (
	"errors"
	"strings"
)

// ValidateCustomJSON uses the same unambiguous JSON object format required by
// desktop backups. The RPC also checks the actual sing-box and network options.
func ValidateCustomJSON(raw string) error {
	if strings.TrimSpace(raw) == "" || ValidateMacJSON([]byte(raw)) != nil {
		return errors.New("invalid CUSTOM profile: enter a sing-box JSON object without duplicate keys")
	}
	return nil
}
