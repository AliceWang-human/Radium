package rpc

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"syscall"

	"github.com/hacrubin/hacbox/core-daemon/internal/appbundle"
	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/sysproxy"
)

func inspectPreviousProxy(dataDir string) bool {
	pending, err := sysproxy.PendingRecovery(dataDir)
	return pending || err != nil
}

func retryManagedTool(id, dataDir string, port int) error {
	return appbundle.RetryLocalTool(id, dataDir, port)
}

type localPortResult struct {
	Port  int    `json:"port"`
	State string `json:"state"`
}

func localAddress(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func controllerUsesPort(st model.AppSettings, port int) bool {
	api := st.ExternalController
	return (api.Enabled && api.Port == port) || (api.Native.Enabled && api.Native.Port == port)
}

// Check with a temporary IPv4 loopback bind. Do not connect to or identify
// the owner of an occupied port. Port zero asks the kernel for a suggestion.
func bindLocalPort(port int) (localPortResult, error) {
	l, err := net.Listen("tcp4", localAddress(port))
	if err != nil {
		if errors.Is(err, syscall.EADDRINUSE) && port != 0 {
			return localPortResult{port, "busy"}, nil
		}
		return localPortResult{}, err
	}
	actual := l.Addr().(*net.TCPAddr).Port
	return localPortResult{actual, "available"}, l.Close()
}

// Reject a predictable live collision before stopping a working listener or
// publishing a settings change. Bind-time races still use the reload rollback.
func (s *Server) preflightLocalPort(prev, candidate model.AppSettings) error {
	if prev.MixedPort == candidate.MixedPort || !s.engine.IsRunning() {
		return nil
	}
	probe, err := bindLocalPort(candidate.MixedPort)
	if err != nil {
		return err
	}
	if probe.State == "busy" {
		return fmt.Errorf("local_port_busy:%d: address already in use", candidate.MixedPort)
	}
	return nil
}

// Negotiate only the SOCKS5 greeting on our active mixed listener. No
// destination, credentials, DNS lookup or outbound connection is requested.
func checkLocalHandshake(port int) bool {
	return sysproxy.CheckMixedListener(port)
}

func (s *Server) localPortRPC(method string, raw json.RawMessage) (any, error) {
	if method == "localPort/tools" || method == "localPort/forgetTool" {
		s.settingsMu.Lock()
		defer s.settingsMu.Unlock()
		if method == "localPort/tools" {
			return appbundle.LocalToolStatuses(s.dataDir, s.store.Settings().MixedPort), nil
		}
		var request struct {
			ID      string `json:"id"`
			Confirm bool   `json:"confirm"`
		}
		if json.Unmarshal(raw, &request) != nil || !request.Confirm || request.ID == "" {
			return nil, errors.New("forgetting a tool requires confirmation")
		}
		if err := appbundle.ForgetLocalTool(request.ID, s.dataDir); err != nil {
			return nil, err
		}
		return true, nil
	}
	var p struct {
		Port *int `json:"port"`
	}
	if len(raw) != 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, err
		}
	}
	st := s.store.Settings()
	if method == "localPort/suggest" {
		for range 8 {
			r, err := bindLocalPort(0)
			if err != nil {
				return nil, err
			}
			if r.Port != st.MixedPort && !controllerUsesPort(st, r.Port) {
				return r, nil
			}
		}
		return nil, errors.New("could not suggest an available loopback port")
	}
	port := st.MixedPort
	if p.Port != nil {
		port = *p.Port
	}
	if port < 1024 || port > 65535 {
		return nil, errInvalidMixedPort
	}
	if controllerUsesPort(st, port) {
		return localPortResult{port, "reserved"}, nil
	}
	if port != st.MixedPort {
		return bindLocalPort(port)
	}
	// A single probe should never hold up a shutdown or a profile switch.
	if !s.opMu.TryLock() {
		return localPortResult{port, "changing"}, nil
	}
	state, cfg, gen := s.state, s.activeConfigJSON, s.runtimeGen
	s.opMu.Unlock()
	if state == model.StateStopped {
		return bindLocalPort(port)
	}
	if state != model.StateRunning {
		return localPortResult{port, "changing"}, nil
	}
	if s.engine.CheckMixedProxy(cfg, port) != nil {
		return localPortResult{port, "custom"}, nil
	}
	ok := checkLocalHandshake(port)
	if !s.opMu.TryLock() {
		return localPortResult{port, "changing"}, nil
	}
	defer s.opMu.Unlock()
	if s.runtimeGen != gen || s.state != model.StateRunning || s.store.Settings().MixedPort != port {
		return localPortResult{port, "changing"}, nil
	}
	if !ok {
		return localPortResult{port, "unreachable"}, nil
	}
	return localPortResult{port, "ready"}, nil
}

// The caller holds settingsMu then opMu through the file operation. The UI
// probe releases opMu while greeting the listener and cannot authorize a write.
func (s *Server) verifyLocalToolPort(expected, current int) error {
	return s.checkLocalToolPort(expected, current, s.engine.IsRunning, checkLocalHandshake)
}

func (s *Server) checkLocalToolPort(expected, current int, running func() bool, greet func(int) bool) error {
	st := s.store.Settings()
	if expected != current || current != st.MixedPort || current < 1024 || current > 65535 ||
		controllerUsesPort(st, current) || s.state != model.StateRunning || !running() ||
		s.engine.CheckMixedProxy(s.activeConfigJSON, current) != nil || !greet(current) || !running() {
		return errors.New("local_port_not_ready: confirm the active local port again")
	}
	return nil
}

// Called only for committed settings or a successful explicit start. Stopped
// or custom listeners leave old claims stale until the next verified start.
func (s *Server) resyncLocalToolsLocked(port int) error {
	return appbundle.ResyncVerifiedLocalTools(s.dataDir, port, func() error {
		return s.verifyLocalToolPort(port, port)
	})
}
