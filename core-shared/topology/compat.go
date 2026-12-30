package topology

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-box/transport/sip003"
	"github.com/sagernet/sing-shadowsocks2"

	"github.com/hacrubin/hacbox/core-shared/ssplugin"
	"github.com/hacrubin/hacbox/core-shared/transportopt"
)

// Hysteria2Obfs also normalizes profiles saved before import normalization.
// Hysteria v1 uses this field differently and must keep its original bytes.
func Hysteria2Obfs(raw string) string {
	kind := strings.ToLower(strings.TrimSpace(raw))
	if kind == "none" {
		return ""
	}
	return kind
}

func SSCipher(raw string) string {
	switch name := strings.ToLower(strings.TrimSpace(raw)); name {
	case "":
		return "aes-256-gcm"
	case "dummy":
		return "none"
	case "chacha20-poly1305":
		return "chacha20-ietf-poly1305"
	default:
		return name
	}
}

func SSPlugin(raw string) string {
	switch name := strings.ToLower(strings.TrimSpace(raw)); name {
	case "shadowtls":
		return "shadow-tls"
	case "obfs", "simple-obfs":
		return "obfs-local"
	default:
		return name
	}
}

func SSMuxValue(value string) string {
	switch strings.ToLower(value) {
	case "true", "yes", "on":
		return "8"
	case "false", "no", "off":
		return "0"
	}
	return value
}

// Only rewrite whole SIP003 options. Escaped semicolons belong to the value.
func SSPluginOptions(plugin, raw string) string {
	if plugin != "v2ray-plugin" || !strings.Contains(raw, "mux=") {
		return raw
	}
	var out strings.Builder
	start := 0
	for i := 0; i <= len(raw); i++ {
		if i < len(raw) && raw[i] == '\\' && i+1 < len(raw) {
			i++
			continue
		}
		if i < len(raw) && raw[i] != ';' {
			continue
		}
		opt := raw[start:i]
		if value, ok := strings.CutPrefix(opt, "mux="); ok {
			opt = "mux=" + SSMuxValue(value)
		}
		out.WriteString(opt)
		if i < len(raw) {
			out.WriteByte(';')
		}
		start = i + 1
	}
	return out.String()
}

func hopIntervals(raw string) (string, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", nil
	}
	lo, hi, ranged := strings.Cut(raw, "-")
	lo = normalizeDurationString(lo)
	min, err := time.ParseDuration(lo)
	if err != nil || min < 0 {
		return "", "", errors.New("invalid hop interval")
	}
	if !ranged {
		return lo, "", nil
	}
	hi = normalizeDurationString(hi)
	max, err := time.ParseDuration(hi)
	if err != nil || min <= 0 || max < min {
		return "", "", errors.New("invalid hop interval range")
	}
	return lo, hi, nil
}

// CompatibilityError checks node-local settings only. Never return credentials,
// option values or subscription URLs in an error intended for the UI.
func CompatibilityError(c ProxyConfig) error {
	switch strings.ToUpper(string(c.Protocol)) {
	case "MASQUE":
		if v := transportopt.Masque(c.MasqueNetwork); v != "h2" && v != "h3" {
			return errors.New("unsupported MASQUE transport (use h2 or h3)")
		}
	case "NAIVE":
		if c.NaiveUot && (c.NaiveUotVersion < 0 || c.NaiveUotVersion > 2) {
			return errors.New("unsupported Naive UDP over TCP version (use 1 or 2)")
		}
		if c.NaiveQuic && strings.TrimSpace(c.UtlsFingerprint) != "" {
			return errors.New("Naive QUIC does not support browser fingerprints; clear the fingerprint or use HTTPS")
		}
	case "SHADOWSOCKS":
		plugin := SSPlugin(c.Plugin)
		if plugin != "" {
			if c.Plugin == "obfs" && c.PluginOpts == "" {
				return errors.New("missing obfs options; refresh the subscription")
			}
			opts, err := sip003.ParsePluginOptions(SSPluginOptions(plugin, c.PluginOpts))
			if err != nil {
				return errors.New("invalid Shadowsocks plugin options")
			}
			if plugin != "obfs-local" && plugin != "v2ray-plugin" {
				if err := ssplugin.Validate(plugin, opts); err != nil {
					return err
				}
			}
			if mode, ok := opts.Get("obfs"); plugin == "obfs-local" && ok && mode != "http" && mode != "tls" {
				return errors.New("invalid obfs mode")
			}
			if plugin == "v2ray-plugin" {
				if mode, ok := opts.Get("mode"); ok && mode != "websocket" && mode != "quic" {
					return errors.New("unsupported v2ray-plugin mode")
				}
				if v, ok := opts.Get("mux"); ok {
					if n, err := strconv.Atoi(v); err != nil || n < 0 {
						return errors.New("invalid v2ray-plugin mux")
					}
				}
			}
		}
		_, err := shadowsocks.CreateMethod(context.Background(), SSCipher(c.Method), shadowsocks.MethodOptions{Password: c.Password})
		if err != nil {
			return errors.New("unsupported Shadowsocks cipher or invalid key")
		}
		if c.SsUotVersion < 0 || c.SsUotVersion > 2 {
			return errors.New("unsupported Shadowsocks UDP over TCP version")
		}
	case "HYSTERIA2", "HYSTERIA":
		if c.RealmId == "" && c.RealmUrl == "" {
			if _, _, err := hopIntervals(c.HopInterval); err != nil {
				return err
			}
		}
		if kind := Hysteria2Obfs(c.ObfsType); strings.EqualFold(string(c.Protocol), "HYSTERIA2") && kind != "" {
			if (kind != "salamander" && kind != "gecko") || c.ObfsPassword == "" {
				return errors.New("invalid Hysteria2 obfuscation")
			}
		}
	case "TUIC":
		if _, err := uuid.FromString(c.UUID); err != nil {
			return errors.New("TUIC v5 requires a valid UUID; token-only TUIC v4 is unsupported")
		}
	case "VLESS", "VMESS", "TROJAN":
		// Match the VLESS client's accepted flow values. Link aliases have
		// already been normalized before this shared compatibility check.
		if strings.EqualFold(string(c.Protocol), "VLESS") && c.Flow != "" && c.Flow != "xtls-rprx-vision" {
			return errors.New("unsupported VLESS flow")
		}
		if c.RealityEnabled {
			key, err := base64.RawURLEncoding.DecodeString(c.RealityPublicKey)
			if err != nil || len(key) != 32 {
				return errors.New("invalid Reality public key")
			}
			if _, err := hex.DecodeString(c.RealityShortId); err != nil || len(c.RealityShortId) > 16 {
				return errors.New("invalid Reality short ID")
			}
		}
		switch strings.ToLower(c.Transport) {
		case "", "tcp", "raw", "ws", "grpc", "http", "h2", "httpupgrade", "quic", "xhttp", "splithttp":
		default:
			return errors.New("unsupported transport")
		}
	}
	return nil
}

// IncompatibleField turns the compiler result into a fixed, non-secret label.
// It never evaluates a second set of compatibility rules.
func IncompatibleField(err error) string {
	if err == nil {
		return ""
	}
	message := strings.ToLower(err.Error())
	switch {
	case strings.Contains(message, "udp over tcp"):
		return "udp-over-tcp-version"
	case strings.Contains(message, "fingerprint"):
		return "fingerprint"
	case strings.Contains(message, "plugin") || strings.Contains(message, "obfs"):
		return "plugin / plugin-opts"
	case strings.Contains(message, "cipher"):
		return "cipher / password"
	case strings.Contains(message, "hop interval"):
		return "hop-interval"
	case strings.Contains(message, "reality"):
		return "reality"
	case strings.Contains(message, "transport"):
		return "transport"
	case strings.Contains(message, "shadowsocksr"):
		return "SSR"
	default:
		return "protocol"
	}
}
