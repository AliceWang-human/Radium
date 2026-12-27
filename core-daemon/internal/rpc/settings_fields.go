package rpc

import (
	"reflect"
	"strings"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

func settingsFieldEqual(a, b reflect.Value) bool {
	if a.Kind() == reflect.Slice && b.Kind() == reflect.Slice && a.Len() == 0 && b.Len() == 0 {
		return true
	}
	if a.Kind() == reflect.Map && b.Kind() == reflect.Map && a.Len() == 0 && b.Len() == 0 {
		return true
	}
	return reflect.DeepEqual(a.Interface(), b.Interface())
}

func cloneReflectValue(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Slice:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		cp := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		reflect.Copy(cp, v)
		return cp
	case reflect.Map:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		cp := reflect.MakeMapWithSize(v.Type(), v.Len())
		iter := v.MapRange()
		for iter.Next() {
			cp.SetMapIndex(iter.Key(), iter.Value())
		}
		return cp
	default:
		return v
	}
}

func isServerOwnedSettingsField(jsonName string) bool {
	return jsonName == "syncLastAtMs" || jsonName == "syncLastDevice"
}

// projectAppSettingsFields builds a candidate AppSettings starting from base and copying ONLY
// the JSON-tagged fields listed in fields from incoming (never touching server-owned metadata
// such as syncLastAtMs/syncLastDevice), so stale full-settings snapshots cannot overwrite
// independent commits made prior to settings/update dispatch.
func projectAppSettingsFields(base, incoming model.AppSettings, fields []string) model.AppSettings {
	out := base
	if len(fields) == 0 {
		return out
	}
	wanted := make(map[string]struct{}, len(fields))
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f != "" && !isServerOwnedSettingsField(f) {
			wanted[f] = struct{}{}
		}
	}
	if len(wanted) == 0 {
		return out
	}
	outVal := reflect.ValueOf(&out).Elem()
	inVal := reflect.ValueOf(incoming)
	t := outVal.Type()
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		tag := sf.Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}
		name := strings.Split(tag, ",")[0]
		if _, ok := wanted[name]; !ok {
			continue
		}
		if outVal.Field(i).CanSet() {
			outVal.Field(i).Set(cloneReflectValue(inVal.Field(i)))
		}
	}
	return out
}

// projectTailscaleFields overlays only the specified JSON sub-fields of TailscaleConfig
// onto base so a settings save that only edited hostname/controlUrl cannot resurrect an
// authKey or exitNode that was cleared concurrently by logout or exit-node switching.
func projectTailscaleFields(base, incoming model.TailscaleConfig, fields []string) model.TailscaleConfig {
	if len(fields) == 0 {
		return incoming
	}
	wanted := make(map[string]struct{}, len(fields))
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			wanted[f] = struct{}{}
		}
	}
	out := base
	outVal := reflect.ValueOf(&out).Elem()
	inVal := reflect.ValueOf(incoming)
	t := outVal.Type()
	for i := 0; i < t.NumField(); i++ {
		tag := t.Field(i).Tag.Get("json")
		if tag == "" || tag == "-" {
			continue
		}
		name := strings.Split(tag, ",")[0]
		if _, ok := wanted[name]; !ok {
			continue
		}
		if outVal.Field(i).CanSet() {
			outVal.Field(i).Set(cloneReflectValue(inVal.Field(i)))
		}
	}
	return out
}

// applyAppSettingsDiff writes only fields where candidate differs from baseline onto current,
// so independent concurrent store commits (e.g. cloud sync metadata, profile selection, or
// Tailscale logout / exit-node switches) landing between snapshot read and store write are
// never overwritten.
func applyAppSettingsDiff(current *model.AppSettings, baseline, candidate model.AppSettings) {
	curVal := reflect.ValueOf(current).Elem()
	baseVal := reflect.ValueOf(baseline)
	candVal := reflect.ValueOf(candidate)
	tailscaleType := reflect.TypeOf(model.TailscaleConfig{})
	for i := 0; i < curVal.NumField(); i++ {
		cf := curVal.Field(i)
		if !cf.CanSet() {
			continue
		}
		bf := baseVal.Field(i)
		nf := candVal.Field(i)
		if settingsFieldEqual(bf, nf) {
			continue
		}
		if cf.Type() == tailscaleType {
			for j := 0; j < cf.NumField(); j++ {
				scf := cf.Field(j)
				if !scf.CanSet() {
					continue
				}
				sbf := bf.Field(j)
				snf := nf.Field(j)
				if settingsFieldEqual(sbf, snf) {
					continue
				}
				scf.Set(cloneReflectValue(snf))
			}
			continue
		}
		cf.Set(cloneReflectValue(nf))
	}
}

// rollbackAppSettingsFields reverts only fields modified by attempted (previous.F != attempted.F)
// whose stored value still equals attempted.F. Any untouched field or independent concurrent
// commit (e.g. SyncLastAtMs / SyncLastDevice / Tailscale logout) is preserved intact.
func rollbackAppSettingsFields(current *model.AppSettings, previous, attempted model.AppSettings) {
	curVal := reflect.ValueOf(current).Elem()
	prevVal := reflect.ValueOf(previous)
	attVal := reflect.ValueOf(attempted)
	tailscaleType := reflect.TypeOf(model.TailscaleConfig{})
	for i := 0; i < curVal.NumField(); i++ {
		cf := curVal.Field(i)
		if !cf.CanSet() {
			continue
		}
		pf := prevVal.Field(i)
		af := attVal.Field(i)
		if settingsFieldEqual(pf, af) {
			continue
		}
		if cf.Type() == tailscaleType {
			t := cf.Type()
			for j := 0; j < cf.NumField(); j++ {
				scf := cf.Field(j)
				if !scf.CanSet() {
					continue
				}
				spf := pf.Field(j)
				saf := af.Field(j)
				if settingsFieldEqual(spf, saf) {
					continue
				}
				fieldName := t.Field(j).Name
				// Never resurrect a cleared authKey or clobber runtime-managed exitNode on reload rollback.
				if fieldName == "ExitNode" {
					continue
				}
				if fieldName == "AuthKey" && strings.TrimSpace(scf.String()) == "" {
					continue
				}
				if settingsFieldEqual(scf, saf) {
					scf.Set(cloneReflectValue(spf))
				}
			}
			continue
		}
		if settingsFieldEqual(cf, af) {
			cf.Set(cloneReflectValue(pf))
		}
	}
}
