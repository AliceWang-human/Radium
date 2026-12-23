//go:build !windows

package winbridge

import (
	"errors"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	N "github.com/sagernet/sing/common/network"
)

type Config struct {
	CoreExecPath  string
	MixedPort     int
	ProxyDialer   N.Dialer
	BypassMode    bool
	Entries       []model.PerAppEntry
	LogFunc       func(level int, msg string)
	OnFatalError  func(reason string)
	OnStateChange func(active bool, reason string)
}

type Bridge struct{}

func New() *Bridge { return &Bridge{} }

func Available(_ string) bool { return false }

func (b *Bridge) IsActive() bool { return false }

func (b *Bridge) IsStandby() bool { return false }

func (b *Bridge) Start(_ Config) error {
	return errors.New("WinDivert transparent bridge is only supported on Windows")
}

func (b *Bridge) UpdateMatcher(_ bool, _ []model.PerAppEntry) bool { return false }

func (b *Bridge) Stop() {}
