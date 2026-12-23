package engine

import (
 "sync/atomic"
 "testing"
 "github.com/hacrubin/hacbox/core-daemon/internal/model"
 "github.com/sagernet/sing-box/adapter"
 "github.com/sagernet/sing/service"
)

// The desktop cannot publish resolvers. Only a verified device opening in
// release may attach a helper. DNS session tests live in internal/mactun.
func TestMacLabDNSLifecycle(t *testing.T) {
 e:=New(t.TempDir(),t.TempDir())
 ctx:=e.newBaseContext()
 if service.FromContext[adapter.PlatformInterface](ctx)!=nil {t.Fatal("override present before opt-in")}
 var live atomic.Bool
 platform:=service.FromContext[adapter.PlatformInterface](withManagedTun(ctx,&live))
 if live.Load()||e.ManagedTunActive()|| (platform!=nil)!=model.IsMacRelease(){t.Fatal("network capability leak")}
 if platform!=nil && (!platform.UsePlatformInterface()||platform.UsePlatformShell()||platform.UsePlatformBridge()||platform.UsePlatformDefaultInterfaceMonitor()||platform.UsePlatformAutoDetectInterfaceControl()){
  t.Fatal("unexpected delegated capability")
 }
 if err:=e.Stop();err!=nil||e.ManagedTunActive(){t.Fatal("stop",err)}
}
