// Package dnsaddress parses individual desktop resolver addresses without making
// lookups or guessing a fallback server for malformed input.
package dnsaddress

import (
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

var errAddress = errors.New("invalid DNS resolver protocol, host, path or port")

// Server builds a sing-box server from a required address. Errors never contain
// the input: DoH paths and query parameters may contain account identifiers.
func Server(raw, tag, detour, resolver string) (map[string]any, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.IndexFunc(s, unicode.IsSpace) != -1 || strings.ContainsAny(s, "#\\") {
		return nil, errAddress
	}
	obj := map[string]any{"tag": tag}
	if detour != "" {
		obj["detour"] = detour
	}
	if strings.EqualFold(s, "local") {
		obj["type"] = "local"
		return obj, nil
	}
	if !strings.Contains(s, "://") {
		if ip, err := netip.ParseAddr(s); err == nil && ip.Zone() == "" {
			obj["type"], obj["server"] = "udp", ip.String()
			return obj, nil
		}
		s = "udp://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.User != nil || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return nil, errAddress
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" || ip.Is6() != strings.HasPrefix(u.Host, "[") {
			return nil, errAddress
		}
		host = ip.String()
	} else {
		if strings.ContainsAny(u.Host, "[]") || strings.Contains(host, ":") {
			return nil, errAddress
		}
		host, err = idna.Lookup.ToASCII(host)
		name := strings.TrimSuffix(host, ".")
		if err != nil || len(name) > 253 || strings.Trim(name, "0123456789.") == "" {
			return nil, errAddress
		}
		for _, label := range strings.Split(name, ".") {
			if len(label) == 0 || len(label) > 63 {
				return nil, errAddress
			}
		}
		if resolver != "" {
			obj["domain_resolver"] = resolver
		}
	}
	obj["server"], obj["type"] = host, u.Scheme
	switch u.Scheme {
	case "https", "h3":
		obj["server_port"] = 443
		path := u.EscapedPath()
		if path == "" {
			path = "/dns-query"
		}
		if u.RawQuery != "" || u.ForceQuery {
			if _, err := url.QueryUnescape(u.RawQuery); err != nil {
				return nil, errAddress
			}
			path += "?" + u.RawQuery
		}
		obj["path"] = path
	case "quic", "tls", "tcp", "udp":
		if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery {
			return nil, errAddress
		}
		if u.Scheme == "tls" || u.Scheme == "quic" {
			obj["server_port"] = 853
		}
	default:
		return nil, errAddress
	}
	if port := u.Port(); port != "" {
		v, err := strconv.ParseUint(port, 10, 16)
		if err != nil || v == 0 {
			return nil, errAddress
		}
		obj["server_port"] = int(v)
	}
	return obj, nil
}

// ValidateOptional accepts missing legacy settings and unset overrides.
func ValidateOptional(values ...string) error {
	for _, value := range values {
		if value != "" {
			if _, err := Server(value, "", "", ""); err != nil {
				return err
			}
		}
	}
	return nil
}
