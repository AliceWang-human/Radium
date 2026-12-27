package subscription

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/hacrubin/hacbox/core-shared/topology"
	"gopkg.in/yaml.v3"
)

// DecodeEnvelope unwraps at most one layer before format detection so the
// full-config path sees groups and providers as well as nodes.
func DecodeEnvelope(raw string) string {
	text := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if len(text) == 0 || len(text) > 24<<20 || strings.ContainsAny(text, ":{[") {
		return text
	}
	encoded := strings.TrimRight(text, "=")
	encoding := base64.RawStdEncoding
	if strings.ContainsAny(encoded, "-_") {
		encoding = base64.RawURLEncoding
	}
	decoded, err := encoding.DecodeString(encoded)
	if err != nil || len(decoded) > 16<<20 || !utf8.Valid(decoded) {
		return text
	}
	clean := strings.TrimSpace(strings.TrimPrefix(string(decoded), "\uFEFF"))
	if strings.Contains(clean, ":") || strings.HasPrefix(clean, "{") {
		return clean
	}
	return text
}

// HasPolicies distinguishes a full configuration from a nodes-only response
// without contacting any of its providers.
func HasPolicies(raw string) bool {
	bundle, err := ParseFullConfig(raw)
	return err == nil && bundle.HasFullConfig()
}

// DecodeClash preserves identifiers before YAML can coerce 00123456 into
// an octal integer. Traverse content, never alias links.
func DecodeClash(raw string, dst any) error {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		return err
	}
	var preserve func(*yaml.Node)
	preserve = func(n *yaml.Node) {
		if n.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(n.Content); i += 2 {
				switch n.Content[i].Value {
				case "short-id", "password", "obfs-password":
					v := n.Content[i+1]
					if v.Kind == yaml.ScalarNode && v.Tag != "!!null" {
						v.Tag = "!!str"
					}
				}
			}
		}
		for _, child := range n.Content {
			preserve(child)
		}
	}
	preserve(&doc)
	return doc.Decode(dst)
}

var escapePluginValue = strings.NewReplacer(`\`, `\\`, ";", `\;`, "=", `\=`, ":", `\:`)

// ClashPlugin converts structured options to SIP003. Keep unknown names so
// validation can report them instead of attempting an unwrapped SS connection.
func ClashPlugin(m map[string]any) (string, string) {
	plugin := topology.SSPlugin(strVal(m["plugin"]))
	raw := m["plugin-opts"]
	opts, ok := raw.(map[string]any)
	if !ok {
		return plugin, topology.SSPluginOptions(plugin, strVal(raw))
	}
	var parts []string
	add := func(name, value string) {
		if value != "" {
			parts = append(parts, name+"="+escapePluginValue.Replace(value))
		}
	}
	switch plugin {
	case "shadow-tls", "gost-plugin", "restls":
		// Keep the plugin password distinct from the SS password. Only
		// serialize supported fields, never paths or client private keys.
		add("host", strVal(opts["host"]))
		for _, key := range []string{"skip-cert-verify", "fingerprint", "name-cert-verify"} {
			add(key, strVal(opts[key]))
		}
		for _, key := range []string{"certificate", "private-key", "ech-opts"} {
			if opts[key] != nil {
				add("unsupported-options", "1")
				break
			}
		}
		if plugin == "gost-plugin" {
			for _, key := range []string{"mode", "tls", "path", "mux"} {
				add(key, strVal(opts[key]))
			}
			if raw, exists := opts["headers"]; exists {
				headers := make(map[string]string)
				if fields, ok := raw.(map[string]any); ok {
					for k, v := range fields {
						headers[k] = strVal(v)
					}
					encoded, _ := json.Marshal(headers)
					add("headers", string(encoded))
				} else {
					add("unsupported-options", "1")
				}
			}
			break
		}
		add("password", strVal(opts["password"]))
		add("client-fingerprint", firstNonEmpty(strVal(opts["client-fingerprint"]), strVal(m["client-fingerprint"])))
		if plugin == "shadow-tls" {
			add("version", strVal(opts["version"]))
			if alpn, ok := opts["alpn"]; ok {
				parts = append(parts, "alpn="+escapePluginValue.Replace(strings.Join(anyToStringSlice(alpn), ",")))
			}
		} else {
			for _, key := range []string{"version-hint", "restls-script", "force-tls12"} {
				add(key, strVal(opts[key]))
			}
		}
	case "obfs-local":
		add("obfs", strings.ToLower(firstNonEmpty(strVal(opts["mode"]), strVal(opts["obfs"]))))
		add("obfs-host", firstNonEmpty(strVal(opts["host"]), strVal(opts["obfs-host"])))
	case "v2ray-plugin":
		mode := strings.ToLower(strVal(opts["mode"]))
		if mode == "ws" {
			mode = "websocket"
		}
		add("mode", mode)
		if boolVal(opts["tls"]) {
			parts = append(parts, "tls")
		}
		add("host", strVal(opts["host"]))
		add("path", strVal(opts["path"]))
		if mux, exists := opts["mux"]; exists {
			add("mux", topology.SSMuxValue(strVal(mux)))
		}
	}
	return plugin, strings.Join(parts, ";")
}

// Clash defaults to the legacy UoT wire format. Native sing-box JSON
// defaults to v2, so keep the two decoders separate.
func ClashUOTVersion(enabled, version any) int {
	if !boolVal(enabled) {
		return 0
	}
	if version == nil || strVal(version) == "" || strVal(version) == "0" {
		return 1
	}
	return intVal(version, -1)
}

func UOTVersion(value any) int {
	if opts, ok := value.(map[string]any); ok {
		if !boolVal(opts["enabled"]) {
			return 0
		}
		if version := intVal(opts["version"], 0); version != 0 {
			return version
		}
		return 2
	}
	if boolVal(value) {
		return 2
	}
	return 0
}

// TransportHeaders keeps Host separate for the editor and preserves other
// request headers, including multi-value headers in HTTP transports.
func TransportHeaders(raw any) (string, map[string][]string) {
	values, _ := raw.(map[string]any)
	var host string
	var headers map[string][]string
	for key, value := range values {
		list := anyToStringSlice(value)
		if len(list) == 0 {
			continue
		}
		if strings.EqualFold(key, "host") {
			if key == "Host" || host == "" {
				host = list[0]
			}
			continue
		}
		if headers == nil {
			headers = make(map[string][]string)
		}
		headers[key] = list
	}
	return host, headers
}

// ValidationReason returns only fixed labels. Decoder and topology errors can
// include URL credentials, paths, node names and arbitrary plugin options.
func ValidationReason(message string) string {
	lower := strings.ToLower(message)
	for _, item := range []struct{ key, label string }{
		{"unsupported flow", "VLESS flow"}, {"vless flow", "VLESS flow"},
		{"packet encoding", "packet encoding"},
		{"packet_encoding", "packet encoding"},
		{"plugin", "plugin settings"},
		{"cipher", "cipher or key"},
		{"certificate", "TLS certificate"},
		{"rule-set", "rule set"},
		{"rule_set", "rule set"},
		{"detour", "detour reference"},
		{"cycle", "dependency cycle"},
		{"circular", "dependency cycle"},
		{"policy group", "policy group"},
		{"override", "configuration override"},
		{"controller", "controller settings"},
		{"outbound", "outbound settings"},
		{"inbound", "inbound settings"},
		{"dns", "DNS settings"},
	} {
		if strings.Contains(lower, item.key) {
			return item.label
		}
	}
	return "configuration validation"
}
