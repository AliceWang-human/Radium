//go:build !windows

package sysproxy

import (
	"context"
	"errors"
)

func SyncUserProxy(context.Context, string, []string, bool) error {
	return errors.New("user session proxy sync is only available on Windows")
}
