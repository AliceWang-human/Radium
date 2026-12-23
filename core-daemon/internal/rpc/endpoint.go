package rpc

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

type ServiceEndpointFile struct {
	Addr         string `json:"addr"`
	Token        string `json:"token"`
	PID          int    `json:"pid"`
	StartedAt    int64  `json:"startedAt"`
	BinaryPath   string `json:"binaryPath,omitempty"`
	BinarySHA256 string `json:"binarySha256,omitempty"`
}

func fileSHA256Hex(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("empty executable path")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type rpcEndpoint struct {
	listener net.Listener
	path     string
	raw      []byte
}

func (s *Server) openEndpoint(path string) (net.Listener, error) {
	s.endpointMu.Lock()
	defer s.endpointMu.Unlock()
	select {
	case <-s.stopCh:
		return nil, net.ErrClosed
	default:
	}
	if s.endpoint != nil {
		return nil, errors.New("RPC endpoint already open")
	}
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, err
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	binPath := strings.TrimSpace(s.execPath)
	if binPath == "" {
		binPath, _ = os.Executable()
	}
	binSHA, shaErr := fileSHA256Hex(binPath)
	if shaErr != nil && binPath != "" {
		s.LogDiagnostic(3, fmt.Sprintf("[service] failed to hash core executable %s: %v", binPath, shaErr))
	}

	ep := ServiceEndpointFile{
		Addr:         ln.Addr().String(),
		Token:        hex.EncodeToString(tokenBytes),
		PID:          os.Getpid(),
		StartedAt:    model.NowMs(),
		BinaryPath:   binPath,
		BinarySHA256: binSHA,
	}
	epRaw, err := json.MarshalIndent(ep, "", "  ")
	if err == nil {
		err = publishEndpoint(path, epRaw)
	}
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	s.authToken = ep.Token
	s.endpoint = &rpcEndpoint{ln, path, epRaw}
	return ln, nil
}

// Publish a complete, owner-only record. A setuid core must leave the
// credentials readable by the desktop user who launched it.
func publishEndpoint(path string, raw []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".endpoint-*")
	if err != nil {
		return err
	}
	if _, err = f.Write(raw); err == nil && os.Geteuid() != os.Getuid() {
		err = f.Chown(os.Getuid(), -1)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

// Shutdown may run without the listener's deferred cleanup. A newer core
// may already have replaced the file, even at the same path and PID.
func (s *Server) closeEndpoint() {
	s.endpointMu.Lock()
	defer s.endpointMu.Unlock()
	ep := s.endpoint
	if ep == nil {
		return
	}
	s.endpoint = nil
	_ = ep.listener.Close()
	if raw, err := os.ReadFile(ep.path); err == nil && bytes.Equal(raw, ep.raw) {
		_ = os.Remove(ep.path)
	}
}
