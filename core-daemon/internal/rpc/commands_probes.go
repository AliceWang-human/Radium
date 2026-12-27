package rpc

import (
	"context"
	"encoding/json"
)

func (s *Server) probesCommands(probeCtx context.Context, method string, rawParams json.RawMessage) (any, error) {
	switch method {
	case "urltest/batch":
		return s.queueURLTest(probeCtx, rawParams)()

	case "urltest/cancel":
		return s.cancelURLTest(rawParams)

	}
	return unknownCommand(method)
}
