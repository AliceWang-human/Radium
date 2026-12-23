package coreruntime

import (
	"context"
	"fmt"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/clashmode"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"
)

const clashModeInitServiceType = "__hacbox_clash_mode_init"

type serviceRegistryWrapper struct {
	adapter.ServiceRegistry
}

// WrapServiceRegistry wraps sing-box's ServiceRegistry so AttachClashModeIfNeeded can register
// an internal lifecycle hook without exposing the synthetic service type to user JSON configs
// (CreateOptions still delegates directly to the underlying registry and rejects unknown types).
func WrapServiceRegistry(inner adapter.ServiceRegistry) adapter.ServiceRegistry {
	if inner == nil {
		return nil
	}
	if _, already := inner.(*serviceRegistryWrapper); already {
		return inner
	}
	return &serviceRegistryWrapper{ServiceRegistry: inner}
}

func (w *serviceRegistryWrapper) Create(
	ctx context.Context,
	logger log.ContextLogger,
	tag string,
	serviceType string,
	options any,
) (adapter.Service, error) {
	if serviceType == clashModeInitServiceType {
		cm, ok := options.(*clashmode.Manager)
		if !ok || cm == nil {
			return nil, E.New("invalid internal clash mode initializer options")
		}
		return &clashModeInitService{tag: tag, manager: cm}, nil
	}
	return w.ServiceRegistry.Create(ctx, logger, tag, serviceType, options)
}

type clashModeInitService struct {
	tag     string
	manager *clashmode.Manager
}

func (s *clashModeInitService) Type() string {
	return clashModeInitServiceType
}

func (s *clashModeInitService) Tag() string {
	return s.tag
}

func (s *clashModeInitService) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	// ServiceManager.Start(StartStateInitialize) runs inside Box.preStart() immediately after
	// cacheFile.Start(StartStateInitialize) has opened cache.db ONCE (preserving exact upstream
	// lock timeout and error propagation) and before router/dns-router/inbound StartStateStart.
	if stage == adapter.StartStateInitialize {
		return s.manager.Start(adapter.StartStateStart, scope)
	}
	return nil
}

// EnsureImplicitCacheFile preserves upstream sing-box's implicit cache_file activation
// when PlatformLogWriter is omitted from box.Options (box.go:154), so custom configs
// without an explicit cache_file block retain remote rule-set caching and selector persistence
// without enabling store_dns or store_fakeip unless explicitly configured.
func EnsureImplicitCacheFile(opts *option.Options) {
	if opts == nil {
		return
	}
	if opts.Experimental == nil {
		opts.Experimental = &option.ExperimentalOptions{}
	}
	if opts.Experimental.CacheFile == nil {
		opts.Experimental.CacheFile = &option.CacheFileOptions{Enabled: true}
	} else {
		opts.Experimental.CacheFile.Enabled = true
	}
}

// AttachClashModeIfNeeded registers a lightweight clashmode.Manager when the config contains
// clash_mode route/DNS rules without experimental.clash_api (while still omitting the heavy
// duplicate upstream trafficcontrol.Manager), scheduling upstream clashmode.Manager.Start on
// the single CacheFile opened during Box.Start().
func AttachClashModeIfNeeded(ctx context.Context, opts option.Options, lf log.Factory) error {
	if service.PtrFromContext[clashmode.Manager](ctx) != nil {
		return nil
	}
	modeList := clashmode.CalculateModeList(opts)
	if len(modeList) == 0 {
		return nil
	}
	var cmLogger log.ContextLogger
	if lf != nil {
		cmLogger = lf.NewLogger("clash-mode")
	}
	cm := clashmode.NewManager(ctx, cmLogger, "", modeList)
	service.MustRegisterPtr(ctx, cm)

	sm := service.FromContext[adapter.ServiceManager](ctx)
	if sm == nil {
		return E.New("missing service manager in box context for clash mode initialization")
	}
	tag := clashModeInitServiceType
	for i := 1; ; i++ {
		if _, exists := sm.Get(tag); !exists {
			break
		}
		tag = fmt.Sprintf("%s_%d", clashModeInitServiceType, i)
	}
	if err := sm.Create(ctx, cmLogger, tag, clashModeInitServiceType, cm); err != nil {
		return E.Cause(err, "register clash mode initializer service")
	}
	return nil
}
