//go:build !darwin

package rpc

import (
	"encoding/json"
	"errors"

	"github.com/hacrubin/hacbox/core-daemon/internal/appbundle"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func (*Server) localPortRPC(string, json.RawMessage) (any, error) {
	return nil, errors.New("local port diagnostics require Barium Lab")
}

func (*Server) preflightLocalPort(model.AppSettings, model.AppSettings) error { return nil }

func (*Server) verifyLocalToolPort(int, int) error { return nil }

func (s *Server) resyncLocalToolsLocked(port int) error {
	appbundle.ResyncActiveLocalTools(s.dataDir, port)
	return nil
}

func inspectPreviousProxy(string) bool { return false }

func retryManagedTool(string, string, int) error {
	return errors.New("local tool retry requires macOS")
}
