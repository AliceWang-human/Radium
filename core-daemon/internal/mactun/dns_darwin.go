//go:build darwin && mac_release

package mactun

import (
	"errors"
	"sync"

	"github.com/ebitengine/purego"
	"github.com/hacrubin/hacbox/core-daemon/internal/macnet"
)

// The desktop and network service both build without cgo.
type systemConfiguration struct {
	stringCreate func(uintptr, string, uint32) uintptr
	dataCreate   func(uintptr, string, int) uintptr
	parsePlist   func(uintptr, uintptr, uintptr, uintptr, uintptr) uintptr
	release      func(uintptr)
	createStore  func(uintptr, uintptr, uintptr, uintptr) uintptr
	addTemporary func(uintptr, uintptr, uintptr) bool
}

var loadSystemConfiguration = sync.OnceValues(func() (*systemConfiguration, error) {
	cf, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_NOW)
	if err != nil {
		return nil, err
	}
	sc, err := purego.Dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", purego.RTLD_NOW)
	if err != nil {
		_ = purego.Dlclose(cf)
		return nil, err
	}
	api := new(systemConfiguration)
	for _, entry := range []struct {
		lib  uintptr
		fn   any
		name string
	}{
		{cf, &api.stringCreate, "CFStringCreateWithCString"},
		{cf, &api.dataCreate, "CFDataCreate"},
		{cf, &api.parsePlist, "CFPropertyListCreateWithData"},
		{cf, &api.release, "CFRelease"},
		{sc, &api.createStore, "SCDynamicStoreCreate"},
		{sc, &api.addTemporary, "SCDynamicStoreAddTemporaryValue"},
	} {
		addr, err := purego.Dlsym(entry.lib, entry.name)
		if err != nil || addr == 0 {
			_ = purego.Dlclose(sc)
			_ = purego.Dlclose(cf)
			return nil, errors.New("cannot load TUN DNS function: " + entry.name)
		}
		purego.RegisterFunc(entry.fn, addr)
	}
	return api, nil
})

func publishResolver() (func(), error) {
	api, err := loadSystemConfiguration()
	if err != nil {
		return nil, err
	}
	return api.publish()
}

// An empty match domain supplies the default resolver without changing
// network preferences. The temporary key is tied to this store session.
func (api *systemConfiguration) publish() (func(), error) {
	const utf8 = 0x08000100
	key := api.stringCreate(0, macnet.DNSKey, utf8)
	if key == 0 {
		return nil, errors.New("cannot allocate TUN DNS key")
	}
	defer api.release(key)
	const plist = `<plist version="1.0"><dict>
		<key>ServerAddresses</key><array><string>` + resolverIP + `</string></array>
		<key>SupplementalMatchDomains</key><array><string></string></array>
		<key>SearchOrder</key><integer>100000</integer>
	</dict></plist>`
	data := api.dataCreate(0, plist, len(plist))
	if data == 0 {
		return nil, errors.New("cannot allocate TUN DNS plist")
	}
	defer api.release(data)
	resolver := api.parsePlist(0, data, 0, 0, 0)
	if resolver == 0 {
		return nil, errors.New("invalid TUN resolver properties")
	}
	defer api.release(resolver)
	store := api.createStore(0, key, 0, 0)
	if store == 0 {
		return nil, errors.New("cannot open SystemConfiguration session")
	}
	if !api.addTemporary(store, key, resolver) {
		api.release(store)
		return nil, errors.New("cannot register temporary TUN resolver")
	}
	var releaseOnce sync.Once
	return func() {
		releaseOnce.Do(func() { api.release(store) })
	}, nil
}
