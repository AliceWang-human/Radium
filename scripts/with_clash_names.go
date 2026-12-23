// Run the desktop or Android build with HacBox's Clash API display names.
// Apply the Clash API adapter and the Darwin networking fixes in a private
// build tree, leaving the checkout and Go module cache untouched.
package main

import (
	"embed"
	"fmt"
	"go/format"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const singBox = "github.com/sagernet/sing-box"
const singTun = "github.com/sagernet/sing-tun"
const singQUIC = "github.com/sagernet/sing-quic"

// Preserve the public types of transports (XHTTP, VLESS Encryption, Realm)
// and the upstream fallback for protocols that we do not register.
const displayNames = `	case "mieru":
		clashType = "Mieru"
	case "trusttunnel":
		clashType = "TrustTunnel"
	case "juicity":
		clashType = "Juicity"
	case "masque":
		clashType = "MASQUE"
	case "amneziawg":
		clashType = "AmneziaWG"
	case "fallback":
		clashType = "Fallback"
`

type edit struct {
	before, after string
	count         int
}

// Keep aliases at the HTTP boundary. The core, selector cache and history
// continue to use stable tags, including when clients send an old raw tag.
func patchClashFile(dir, file string, edits ...edit) error {
	for _, e := range edits {
		if strings.Contains(e.after, "controller.") {
			edits = append(edits, edit{"import (", "import (\n\t\"github.com/hacrubin/hacbox/core-shared/controller\"", 1})
			break
		}
	}
	return patchFile(filepath.Join(dir, "experimental", "clashapi", file), edits...)
}

func patchFile(path string, edits ...edit) error {
	source, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	file := filepath.Base(path)
	text := strings.ReplaceAll(string(source), "\r\n", "\n")
	for _, e := range edits {
		if strings.Count(text, e.before) != e.count {
			return fmt.Errorf("%s changed: review build adapter at %q", file, e.before)
		}
		text = strings.ReplaceAll(text, e.before, e.after)
	}
	formatted, err := format.Source([]byte(text))
	if err != nil {
		return fmt.Errorf("format %s: %w", file, err)
	}
	return os.WriteFile(path, formatted, 0644)
}

// sing-tun adc31e26d330 creates an extra StopFD for the gVisor Darwin
// dispatcher. NativeTun.Close only owns the first pipe. Drop this patch once
// upstream closes the dispatcher's pipe and the lifecycle test passes.
func patchDarwinTun(dir string) error {
	return patchFile(filepath.Join(dir, "internal", "fdbased_darwin", "packet_dispatchers.go"),
		edit{"import (", "// Barium modification: release the dispatcher stop pipe on Darwin.\nimport (\n\t\"sync\"\n", 1},
		edit{"\tstopfd.StopFD\n", "\tstopfd.StopFD\n\tstopOnce sync.Once\n", 1},
		edit{"func (d *recvMMsgDispatcher) release() {", `func (d *recvMMsgDispatcher) Stop() {
	d.stopOnce.Do(d.StopFD.Stop)
}

func (d *recvMMsgDispatcher) release() {`, 1},
		edit{"_ = d.poller.Close()\n\td.mgr.close()", `_ = d.poller.Close()
	// An I/O error can end dispatch before the NIC calls Stop. Wait for
	// a concurrent signal or suppress a late write to a recycled FD.
	d.stopOnce.Do(func() {})
	_ = d.StopFD.Close()
	d.mgr.close()`, 1},
	)
}

// sing-quic 6fa4bb84d0bd exposes only Close on its Hysteria2 client.
// A TCP FIN should finish the QUIC send side without cancelling the response
// or releasing the parent stream slot. Leave those to the final Close.
func patchDarwinHysteria2(dir string) error {
	const anchor = "func (c *clientConn) Close() error {\n\tc.Stream.CancelRead(0)"
	return patchFile(filepath.Join(dir, "hysteria2", "client.go"),
		edit{anchor, `func (c *clientConn) CloseWrite() error {
	return c.Stream.Close()
}

` + anchor, 1})
}

//go:embed macos
var darwinFiles embed.FS

func patchDarwinBox(dir string) error {
	extra, err := fs.Sub(darwinFiles, "macos")
	if err != nil {
		return err
	}
	if err = os.CopyFS(dir, extra); err != nil {
		return err
	}
	if err = patchFile(filepath.Join(dir, "common", "process", "searcher_darwin_shared.go"),
		edit{"type darwinSnapshot struct {", "type darwinSnapshot struct {\n ports *bariumPortIndex", 1},
		edit{"type darwinConnectionFinder struct {", "type darwinConnectionFinder struct {\n loads map[string]*bariumSnapshotLoad", 1},
		edit{"clear(f.snapshots)", "clear(f.snapshots);clear(f.loads)", 1},
		edit{"for attempt := range 2 {", "var rejected *bariumPortIndex; for range 2 {", 1},
		edit{"f.loadSnapshot(networkName, attempt > 0)", "f.loadSnapshot(networkName, rejected)", 1},
		edit{"entry, matchKind, err := matchDarwinConnectionEntry(snapshot.entries,", "rejected=snapshot.ports; entry, matchKind, err := matchDarwinConnectionEntry((*snapshot.ports)[source.Port()],", 1},
		edit{`func (f *darwinConnectionFinder) loadSnapshot(network string, forceRefresh bool) (darwinSnapshot, bool, error) {
	f.access.Lock()
	defer f.access.Unlock()
	if !forceRefresh {
		if snapshot, loaded := f.snapshots[network]; loaded && time.Since(snapshot.createdAt) < f.ttl {
			return snapshot, true, nil
		}
	}
	snapshot, err := f.builder(network)
	if err != nil {
		return darwinSnapshot{}, false, err
	}
	f.snapshots[network] = snapshot
	return snapshot, false, nil
}`, "", 1},
	); err != nil {
		return err
	}
	const handshakeFailure = `if !done.Swap(true) {
		if onClose != nil {
			onClose(err)
		}
	}
	common.Close(source, destination)
	if !direction {`
	return patchFile(filepath.Join(dir, "route", "conn.go"),
		edit{"var done atomic.Bool\n\tif closed, _ := m.kickWriteHandshake", "done := newBariumTCP(conn, remoteConn)\n if closed, _ := m.kickWriteHandshake", 1},
		edit{"done *atomic.Bool, onClose N.CloseHandlerFunc) {\n\t_, err := bufio.CopyWithIncreateBuffer(destination,", "done *bariumTCP, onClose N.CloseHandlerFunc) {\n _, err := bufio.CopyWithIncreateBuffer(done.writer(destination, direction),", 1},
		edit{"done *atomic.Bool, onClose N.CloseHandlerFunc) {\n\tif err != nil {", "done *bariumTCP, onClose N.CloseHandlerFunc) {\n if err==nil { done.halfClose() }\n if err != nil {", 1},
		edit{"if done.Swap(true) {\n\t\tif onClose != nil {", "if done.Swap(true) {\n done.stop()\n if onClose != nil {", 1},
		edit{"done *atomic.Bool, onClose N.CloseHandlerFunc) (bool, bool)", "done *bariumTCP, onClose N.CloseHandlerFunc) (bool, bool)", 1},
		edit{"_, err = destinationWriter.Write(payload.Bytes())", "_, err = done.writer(destinationWriter,direction).Write(payload.Bytes())", 1},
		edit{handshakeFailure, "done.stop()\n" + handshakeFailure, 1},
	)
}

func extendProxyInfo(dir string) error {
	const anchor = "\tdefault:\n\t\tclashType = C.ProxyDisplayName(detour.Type())"
	if err := patchClashFile(dir, "proxies.go",
		edit{anchor, displayNames + anchor, 1},
		edit{`info.Put("name", detour.Tag())`, `info.Put("name", controller.DisplayName(server.ctx, detour.Tag()))`, 1},
		edit{`info.Put("now", now)`, `info.Put("now", controller.DisplayName(server.ctx, now))`, 1},
		edit{`info.Put("all", group.All())`, `info.Put("all", controller.DisplayNames(server.ctx, group.All()))`, 1},
		edit{`proxyMap.Put(tag, proxyInfo`, `proxyMap.Put(controller.DisplayName(server.ctx, tag), proxyInfo`, 1},
		edit{`"all":     allProxies`, `"all": controller.DisplayNames(server.ctx, allProxies)`, 1},
		edit{`"now":     defaultTag`, `"now": controller.DisplayName(server.ctx, defaultTag)`, 1},
		edit{`"udp":     true`, `"udp": common.Contains(server.outbound.Default().Network(), N.NetworkUDP)`, 1},
		edit{`server.outbound.Outbound(name)`, `server.outbound.Outbound(controller.OutboundTag(server.ctx, name))`, 1},
		edit{`r.Put("/", updateProxy)`, `r.Put("/", server.updateProxy)`, 1},
		edit{`func updateProxy(`, `func (server *Server) updateProxy(`, 1},
		edit{`selector.SelectOutbound(req.Name)`, `selector.SelectOutbound(controller.OutboundTag(server.ctx, req.Name))`, 1},
	); err != nil {
		return err
	}
	if err := patchClashFile(dir, "api_meta_group.go",
		edit{`render.JSON(w, r, result)`, `render.JSON(w, r, controller.DisplayDelays(server.ctx, result))`, 1},
	); err != nil {
		return err
	}
	if err := patchClashFile(dir, "server.go",
		edit{`ruleRouter(s.router)`, `ruleRouter(s)`, 1},
	); err != nil {
		return err
	}
	if err := patchClashFile(dir, "rules.go",
		edit{`"github.com/sagernet/sing-box/adapter"`, "", 1},
		edit{`router adapter.Router`, `server *Server`, 2},
		edit{`getRules(router)`, `getRules(server)`, 1},
		edit{`router.Rules()`, `server.router.Rules()`, 1},
		edit{`rule.Action().String()`, `controller.DisplayRuleAction(server.ctx, rule.Action().String())`, 1},
	); err != nil {
		return err
	}
	return patchClashFile(dir, "connections.go",
		edit{`func connectionsSnapshot(trafficManager`, `func connectionsSnapshot(ctx context.Context, trafficManager`, 1},
		edit{`connectionsSnapshot(trafficManager)`, `connectionsSnapshot(ctx, trafficManager)`, 2},
		edit{`return connectionObject(*metadata)`, `item := connectionObject(*metadata)
			item.Chain = controller.DisplayNames(ctx, item.Chain)
			return item`, 1},
	)
}

func build() error {
	wd, err := os.Getwd()
	if err != nil {
		return err
	}
	module := filepath.Base(wd)
	if len(os.Args) < 3 || (module != "core-daemon" && module != "libcore") {
		return fmt.Errorf("run with_clash_names.go from core-daemon or libcore with a build command")
	}
	lookup := exec.Command("go", "list", "-mod=readonly", "-f", "{{.Module.Dir}}", singBox+"/constant")
	lookup.Stderr = os.Stderr
	output, err := lookup.Output()
	if err != nil {
		return err
	}
	upstream := strings.TrimSpace(string(output))
	if !filepath.IsAbs(upstream) {
		return fmt.Errorf("cannot locate the pinned sing-box module")
	}

	tmp, err := os.MkdirTemp("", "hacbox-clash-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	// gomobile derives its own go.mod from the binding module. A local
	// replacement in the temporary copy works for both gomobile and go build.
	for name, src := range map[string]string{
		module:        wd,
		"core-shared": filepath.Join(wd, "..", "core-shared"),
		"sing-box":    upstream,
	} {
		if err := os.CopyFS(filepath.Join(tmp, name), os.DirFS(src)); err != nil {
			return err
		}
	}
	if err := extendProxyInfo(filepath.Join(tmp, "sing-box")); err != nil {
		return err
	}
	run := func(cmd *exec.Cmd) error {
		cmd.Dir = filepath.Join(tmp, module)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		cmd.Env = append(cmd.Environ(), "GOWORK=off")
		if module == "core-daemon" {
			for _, name := range []string{"OS", "ARCH"} {
				if target := os.Getenv("HACBOX_TARGET_" + name); target != "" {
					cmd.Env = append(cmd.Env, "GO"+name+"="+target)
				}
			}
		}
		return cmd.Run()
	}
	if err := run(exec.Command("go", "mod", "edit", "-replace="+singBox+"=../sing-box")); err != nil {
		return err
	}
	target := os.Getenv("HACBOX_TARGET_OS")
	if target == "" {
		target = runtime.GOOS
	}
	if module == "core-daemon" && target == "darwin" {
		if err := patchDarwinBox(filepath.Join(tmp, "sing-box")); err != nil {
			return err
		}
		for _, dep := range []struct {
			path  string
			patch func(string) error
		}{{singTun, patchDarwinTun}, {singQUIC, patchDarwinHysteria2}} {
			lookup := exec.Command("go", "list", "-mod=readonly", "-m", "-f", "{{.Dir}}", dep.path)
			lookup.Stderr = os.Stderr
			output, err := lookup.Output()
			if err != nil {
				return err
			}
			src := strings.TrimSpace(string(output))
			if !filepath.IsAbs(src) {
				return fmt.Errorf("cannot locate the pinned %s module", dep.path)
			}
			name := filepath.Base(dep.path)
			dst := filepath.Join(tmp, name)
			if err := os.CopyFS(dst, os.DirFS(src)); err != nil {
				return err
			}
			if err := dep.patch(dst); err != nil {
				return err
			}
			if err := run(exec.Command("go", "mod", "edit", "-replace="+dep.path+"=../"+name)); err != nil {
				return err
			}
		}
	}
	return run(exec.Command(os.Args[1], os.Args[2:]...))
}

func main() {
	if err := build(); err != nil {
		fmt.Fprintln(os.Stderr, "HacBox Clash API build:", err)
		os.Exit(1)
	}
}
