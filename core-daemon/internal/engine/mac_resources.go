package engine

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service/filemanager"
)

// Run on decoded options, before constructing even a short-lived probe.
// Device-owned APIs are attached by controller.Settings.Apply afterwards.
func checkMacResources(ctx context.Context, opts *option.Options) error {
	if len(opts.CertificateProviders) > 0 || len(opts.NetworkNamespaces) > 0 ||
		opts.Certificate != nil && (len(opts.Certificate.CertificatePath) > 0 || len(opts.Certificate.CertificateDirectoryPath) > 0) {
		return fmt.Errorf("%w: use inline certificates and the desktop network settings", model.ErrMacLocalResource)
	}
	// Keep locally configured loopback controllers. Embedded dashboards may
	// load files or download archives, so only the device manager adds one.
	for _, svc := range opts.Services {
		api, ok := svc.Options.(*option.APIServiceOptions)
		if !ok || api.Dashboard != nil && (api.Dashboard.Enabled || api.Dashboard.Path != "" || api.Dashboard.DownloadURL != "") {
			return fmt.Errorf("%w: enable services in the desktop settings", model.ErrMacLocalResource)
		}
		if err := checkMacComponent(api); err != nil {
			return err
		}
		addr := netip.AddrFrom4([4]byte{127, 0, 0, 1})
		if api.Listen != nil {
			addr = netip.Addr(*api.Listen)
		}
		api.AccessControlAllowOrigin = []string{"http://" + netip.AddrPortFrom(addr, api.ListenPort).String()}
		api.AccessControlAllowPrivateNetwork = false
	}
	if exp := opts.Experimental; exp != nil {
		if exp.CacheFile != nil && exp.CacheFile.Path != "" && exp.CacheFile.Path != "cache.db" {
			return fmt.Errorf("%w: use the managed cache", model.ErrMacLocalResource)
		}
		if exp.Debug != nil || exp.V2RayAPI != nil && exp.V2RayAPI.Listen != "" {
			return fmt.Errorf("%w: unmanaged diagnostics are unavailable", model.ErrMacLocalResource)
		}
		if api := exp.ClashAPI; api != nil {
			if api.ExternalUI != "" || api.ExternalUIDownloadURL != "" || api.CacheFile != "" {
				return fmt.Errorf("%w: use the managed dashboard", model.ErrMacLocalResource)
			}
			if api.ExternalController != "" {
				api.AccessControlAllowOrigin = []string{"http://" + api.ExternalController}
				api.AccessControlAllowPrivateNetwork = false
			}
		}
	}
	if route := opts.Route; route != nil {
		if route.GeoIP != nil || route.Geosite != nil {
			return fmt.Errorf("%w: use the rule set manager for databases", model.ErrMacLocalResource)
		}
		for _, set := range route.RuleSet {
			if set.Type == "remote" && set.RemoteOptions.InitialPath != "" || set.Type == "local" && !managedRuleSet(ctx, set) {
				return fmt.Errorf("%w: install external rule sets in the rule set manager", model.ErrMacLocalResource)
			}
		}
	}
	for _, v := range opts.Inbounds {
		if err := checkMacComponent(v.Options); err != nil {
			return err
		}
	}
	for _, v := range opts.Outbounds {
		if err := checkMacComponent(v.Options); err != nil {
			return err
		}
	}
	for _, v := range opts.Endpoints {
		if err := checkMacComponent(v.Options); err != nil {
			return err
		}
	}
	for i := range opts.HTTPClients {
		if err := checkMacComponent(&opts.HTTPClients[i]); err != nil {
			return err
		}
	}
	if opts.DNS != nil {
		for _, v := range opts.DNS.Servers {
			if err := checkMacComponent(v.Options); err != nil {
				return err
			}
		}
	}
	return nil
}

func managedRuleSet(ctx context.Context, set option.RuleSet) bool {
	if set.Type != "local" || len(set.Tag) != 1 {
		return false
	}
	tag, err := ValidateRuleSetTag(set.Tag[0])
	if err != nil {
		return false
	}
	path := set.LocalOptions.Path
	ext := filepath.Ext(path)
	dir := filepath.Join(filemanager.BasePath(ctx, "."), "..", "rulesets")
	if (ext != ".srs" && ext != ".json") || path != filepath.Join(dir, tag+ext) {
		return false
	}
	p, e := os.Lstat(dir)
	if e != nil || !p.IsDir() {
		return false
	}
	fi, e := os.Lstat(path)
	return e == nil && fi.Mode().IsRegular()
}

func checkMacComponent(raw any) error {
	if v, ok := raw.(option.DialerOptionsWrapper); ok && v.TakeDialerOptions().ProtectPath != "" {
		return fmt.Errorf("%w: external socket helpers are unavailable", model.ErrMacLocalResource)
	}
	if v, ok := raw.(option.OutboundTLSOptionsWrapper); ok {
		t := v.TakeOutboundTLSOptions()
		if t != nil && (t.CertificatePath != "" || t.ClientCertificatePath != "" || t.ClientKeyPath != "" || t.ECH != nil && t.ECH.ConfigPath != "") {
			return fmt.Errorf("%w: use inline TLS data", model.ErrMacLocalResource)
		}
	}
	if v, ok := raw.(option.InboundTLSOptionsWrapper); ok {
		t := v.TakeInboundTLSOptions()
		if t != nil && (t.CertificatePath != "" || len(t.ClientCertificatePath) != 0 || t.KeyPath != "" || t.ACME != nil || t.ECH != nil && t.ECH.KeyPath != "") {
			return fmt.Errorf("%w: use inline TLS data", model.ErrMacLocalResource)
		}
	}
	var external bool
	switch v := raw.(type) {
	case *option.SSHOutboundOptions:
		external = v.PrivateKeyPath != ""
	case *option.TorOutboundOptions:
		external = true
	case *option.HostsDNSServerOptions:
		external = len(v.Path) > 0
	case *option.Hysteria2InboundOptions:
		external = v.Masquerade != nil && v.Masquerade.Type == "file"
	case *option.TailscaleEndpointOptions:
		external = v.StateDirectory != "" && v.StateDirectory != "tailscale" || v.TaildropDirectory != "" || v.SSHServer != nil && v.SSHServer.Enabled
	case *option.OpenVPNClientEndpointOptions:
		t := v.TLS
		external = v.StaticKeyPath != "" || t != nil && (t.CertificatePath != "" || t.ClientCertificatePath != "" || t.ClientKeyPath != "" || t.CRLPath != "" || t.ControlWrap != nil && t.ControlWrap.KeyPath != "")
	case *option.OpenVPNServerEndpointOptions:
		t := v.TLS
		external = v.StaticKeyPath != "" || t != nil && (t.CertificatePath != "" || t.ClientCertificatePath != "" || t.KeyPath != "" || t.CRLPath != "" || t.ControlWrap != nil && t.ControlWrap.KeyPath != "")
	case *option.OpenConnectEndpointOptions:
		t := v.TLS
		external = v.CSD != nil || v.HIP != nil || v.TNCC != nil || v.Token != nil && v.Token.SecretPath != "" ||
			t.CertificateAuthorityPath != "" || t.ClientCertificatePath != "" || t.ClientKeyPath != "" || t.MCACertificatePath != "" || t.MCAKeyPath != ""
	}
	if external {
		return fmt.Errorf("%w: use inline data instead of local files or helpers (%T)", model.ErrMacLocalResource, raw)
	}
	return nil
}
