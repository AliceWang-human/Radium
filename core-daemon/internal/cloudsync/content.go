package cloudsync

import (
	"errors"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// Independent documents keep a partial upload from replacing an all-device
// snapshot. The scope is also checked inside the encrypted payload.
type Content string

const (
	Full          Content = ""
	Subscriptions Content = "subscriptions"
	Routing       Content = "routing"
)

func (scope Content) File(st model.AppSettings) (model.AppSettings, error) {
	switch scope {
	case Full:
	case Subscriptions, Routing:
		name := strings.TrimSpace(st.SyncFileName)
		if name == "" {
			name = DefaultFileName
		}
		st.SyncFileName = strings.TrimSuffix(name, ".json") + "." + string(scope) + ".json"
	default:
		return st, errors.New("invalid sync scope")
	}
	return st, nil
}
