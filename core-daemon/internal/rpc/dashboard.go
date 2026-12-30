package rpc

import (
	"errors"

	"github.com/hacrubin/hacbox/core-daemon/internal/dashboard"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func (s *Server) openDashboard() (*dashboard.Ticket, error) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	api := s.activeController.Native
	if s.state != model.StateRunning || !api.Enabled || !api.Dashboard || !s.activeNativeDashReady || api.Secret == "" {
		return nil, errors.New("dashboard_unavailable")
	}
	ticket, err := dashboard.Open(api.Port, api.Secret)
	if err != nil {
		return nil, err
	}
	s.dashboardHandoff.Close()
	s.dashboardHandoff = ticket
	return ticket, nil
}
