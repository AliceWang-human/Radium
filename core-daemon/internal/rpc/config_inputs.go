package rpc

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/dnsaddress"
	"github.com/hacrubin/hacbox/core-shared/override"
)

// Validate explicit edits before the settings transaction can touch listeners
// or the store, even when no profile is selected. Older full settings snapshots
// may omit DNS fields entirely. Let users repair one broken legacy field at a time.
func validateDNSEdit(prev model.AppSettings, next *model.AppSettings, fields []string, params []byte) error {
	if len(fields) == 0 && (next.DirectDns == "" || next.RemoteDns == "") {
		var doc struct {
			Settings struct {
				Direct json.RawMessage `json:"directDns"`
				Remote json.RawMessage `json:"remoteDns"`
			} `json:"settings"`
		}
		if err := json.Unmarshal(params, &doc); err != nil {
			return errors.New("invalid DNS settings")
		}
		if doc.Settings.Direct == nil {
			next.DirectDns = prev.DirectDns
		}
		if doc.Settings.Remote == nil {
			next.RemoteDns = prev.RemoteDns
		}
	}
	for _, edit := range []struct{ field, prev, next string }{
		{"directDns", prev.DirectDns, next.DirectDns},
		{"remoteDns", prev.RemoteDns, next.RemoteDns},
	} {
		if edit.prev != edit.next || slices.Contains(fields, edit.field) {
			if _, err := dnsaddress.Server(edit.next, "", "", ""); err != nil {
				return err
			}
		}
	}
	if prev.OverrideJson != next.OverrideJson && strings.TrimSpace(next.OverrideJson) != "" {
		var cfg override.Config
		if err := json.Unmarshal([]byte(next.OverrideJson), &cfg); err != nil {
			return errors.New("invalid override config JSON")
		}
		if cfg.Enabled {
			if err := cfg.ValidateMatchers(); err != nil {
				return err
			}
			return dnsaddress.ValidateOptional(cfg.DirectDns, cfg.RemoteDns)
		}
	}
	return nil
}

// Do not echo a parser error from a raw configuration: it can contain secrets.
func (s *Server) validateCustomProfile(p model.ProxyProfile, settings model.AppSettings) error {
	if p.Config.Protocol != model.ProtocolCustom && p.Protocol != model.ProtocolCustom {
		return nil
	}
	if p.Config.Protocol != model.ProtocolCustom || (p.Protocol != "" && p.Protocol != model.ProtocolCustom) {
		return errors.New("inconsistent CUSTOM profile protocol")
	}
	raw := p.Config.RawSingBoxJson
	invalid := errors.New("invalid CUSTOM profile: check the sing-box configuration and current network mode")
	if s.engine == nil || s.validateProxyListener(raw, settings) != nil {
		return invalid
	}
	if err := s.engine.CheckConfigWithNetworkMode(raw, settings.ExternalController, settings.TunEnabled); err != nil {
		if errors.Is(err, model.ErrMacLocalResource) {
			return err
		}
		return invalid
	}
	return nil
}
