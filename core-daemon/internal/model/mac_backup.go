package model

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"reflect"
	"strings"
	"unicode/utf8"
)

// The same opt-in list governs both directions. New settings stay on-device
// unless explicitly marked portable in AppSettings.
var macPortableFields = func() map[string]int {
	fields := make(map[string]int)
	t := reflect.TypeFor[AppSettings]()
	for i := range t.NumField() {
		f := t.Field(i)
		if f.Tag.Get("mac") == "portable" {
			key, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			fields[key] = i
		}
	}
	return fields
}()

// MacPortableSettings excludes even the names of device-only settings from
// exported JSON. Proxy node credentials are still part of the profiles.
func MacPortableSettings(s AppSettings) map[string]any {
	out := make(map[string]any, len(macPortableFields))
	v := reflect.ValueOf(s)
	for key, idx := range macPortableFields {
		if key == "lastProfileByGroup" && len(s.LastProfileByGroup) == 0 {
			continue
		}
		out[key] = v.Field(idx).Interface()
	}
	return out
}

// MergeMacPortableSettings keeps all machine-specific preferences and secrets
// from local, including listener and driver settings on release builds.
func MergeMacPortableSettings(local, incoming AppSettings) AppSettings {
	dst, src := reflect.ValueOf(&local).Elem(), reflect.ValueOf(incoming)
	for _, idx := range macPortableFields {
		dst.Field(idx).Set(src.Field(idx))
	}
	local.LastProfileByGroup = maps.Clone(incoming.LastProfileByGroup)
	return local
}

var errMacJSON = errors.New("invalid or ambiguous backup JSON")

// ValidateMacJSON rejects duplicate keys before decoding any plaintext backup
// or envelope. Go matches struct fields case-insensitively and normally merges
// duplicate objects. Never return parser errors containing user-supplied data.
// Callers bound the input size before passing in the complete document.
func ValidateMacJSON(raw []byte) error {
	if !utf8.Valid(raw) {
		return errMacJSON
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	first, err := dec.Token()
	if err != nil || first != json.Delim('{') || !scanMacContainer(dec, '{', 1) {
		return errMacJSON
	}
	if _, err := dec.Token(); err != io.EOF {
		return errMacJSON
	}
	return nil
}

// Compare decoded names so escape sequences cannot disguise duplicate keys.
func scanMacContainer(dec *json.Decoder, open json.Delim, depth int) bool {
	if depth > 64 {
		return false
	}
	var keys map[string]bool
	if open == '{' {
		keys = make(map[string]bool)
	}
	// A short array of empty objects can expand enormously when decoded
	// into typed profile structs. Bound each collection before that allocation.
	for entries := 0; dec.More(); entries++ {
		if entries >= 100_000 {
			return false
		}
		if keys != nil {
			token, err := dec.Token()
			key, ok := token.(string)
			if err != nil || !ok {
				return false
			}
			key = strings.ToUpper(strings.ToLower(key))
			if keys[key] {
				return false
			}
			keys[key] = true
		}
		value, err := dec.Token()
		if err != nil {
			return false
		}
		if delim, ok := value.(json.Delim); ok && !scanMacContainer(dec, delim, depth+1) {
			return false
		}
	}
	close, err := dec.Token()
	return err == nil && (open == '{' && close == json.Delim('}') || open == '[' && close == json.Delim(']'))
}
