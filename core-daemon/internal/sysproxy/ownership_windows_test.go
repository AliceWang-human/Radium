//go:build windows

package sysproxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type mockProxyEnv struct {
	rec         *OwnershipRecord
	runOnceCmd  string
	lan         lanProxy
	user        userProxyState
	applyCalls  int
	lastFlags   uintptr
	lastServer  string
	lastBypass  string
	applyErr    error
	coreActive  bool
	coreReach   bool
	portOpen    bool
	nowMs       int64
	exePath     string
	prevDriver  ownershipDriver
	prevActive  string
	prevDataDir string
}

func newMockProxyEnv(t *testing.T) *mockProxyEnv {
	t.Helper()
	env := &mockProxyEnv{
		nowMs:   1700000000000,
		exePath: `C:\Program Files\HacBox\hacbox-core.exe`,
	}
	env.prevDriver = activeOwnDriver
	env.prevActive = activeServer
	env.prevDataDir = currentDataDir()
	activeServer = ""
	SetDataDir(`C:\Users\Example\AppData\Roaming\HacBox`)

	activeOwnDriver = ownershipDriver{
		loadRecord: func() (*OwnershipRecord, error) {
			if env.rec == nil {
				return nil, nil
			}
			cp := *env.rec
			return &cp, nil
		},
		saveRecord: func(rec *OwnershipRecord) error {
			cp := *rec
			env.rec = &cp
			return nil
		},
		deleteRecord: func() error {
			env.rec = nil
			return nil
		},
		setRunOnce: func(cmd string) error {
			env.runOnceCmd = cmd
			return nil
		},
		deleteRunOnce: func() error {
			env.runOnceCmd = ""
			return nil
		},
		executablePath: func() (string, error) {
			return env.exePath, nil
		},
		readLAN: func() (lanProxy, error) {
			return env.lan, nil
		},
		readUser: func() (userProxyState, error) {
			u := env.user
			u.lan = env.lan
			return u, nil
		},
		applyWinINet: func(flags uintptr, server, bypass string) error {
			env.applyCalls++
			env.lastFlags = flags
			env.lastServer = server
			env.lastBypass = bypass
			if env.applyErr != nil {
				return env.applyErr
			}
			env.lan.flags = flags
			if flags&proxyTypeProxy != 0 {
				env.lan.server = server
				env.lan.bypass = bypass
				env.user.enabled = true
				env.user.server = server
				env.user.current = server
				env.user.bypass = bypass
			} else {
				env.user.enabled = false
				env.user.current = ""
			}
			return nil
		},
		notifyWinINet: func() {},
		probeLiveCore: func(context.Context, string) (bool, bool) {
			return env.coreActive, env.coreReach
		},
		probePortOpen: func(context.Context, string) bool {
			return env.portOpen
		},
		lockCrossProc: func(context.Context) (func(), error) {
			return func() {}, nil
		},
		nowUnixMs: func() int64 {
			return env.nowMs
		},
	}

	t.Cleanup(func() {
		activeOwnDriver = env.prevDriver
		activeServer = env.prevActive
		SetDataDir(env.prevDataDir)
	})
	return env
}

func TestOwnershipPreservesCorporateProxyAcrossPortChangesAndRestores(t *testing.T) {
	env := newMockProxyEnv(t)
	env.lan = lanProxy{
		flags:  proxyTypeDirect | proxyTypeProxy | proxyTypeAutoDetect,
		server: "corp-proxy.local:8080",
		bypass: "*.corp.local",
	}

	if err := Enable("127.0.0.1", 7890, []string{"localhost"}, ""); err != nil {
		t.Fatalf("Enable 7890: %v", err)
	}
	if env.rec == nil || env.rec.Target != "127.0.0.1:7890" || !env.rec.PrevProxyEnable || env.rec.PrevProxyServer != "corp-proxy.local:8080" || env.rec.PrevProxyOverride != "*.corp.local" {
		t.Fatalf("unexpected ownership record after first enable: %+v", env.rec)
	}
	if !strings.Contains(env.runOnceCmd, "--recover-sysproxy") || !strings.Contains(env.runOnceCmd, "--from-runonce") {
		t.Fatalf("expected RunOnce recovery command, got %q", env.runOnceCmd)
	}

	// Port change while HacBox owns proxy must preserve original corporate proxy, not 127.0.0.1:7890.
	if err := Enable("127.0.0.1", 7891, []string{"localhost"}, ""); err != nil {
		t.Fatalf("Enable 7891: %v", err)
	}
	if env.rec == nil || env.rec.Target != "127.0.0.1:7891" || env.rec.PrevProxyServer != "corp-proxy.local:8080" {
		t.Fatalf("port change overwrote original corporate proxy snapshot: %+v", env.rec)
	}

	// Disabling must restore corporate proxy + autoDetect and delete ownership + RunOnce.
	if err := Disable(""); err != nil {
		t.Fatalf("Disable: %v", err)
	}
	if env.lastServer != "corp-proxy.local:8080" || env.lastBypass != "*.corp.local" || env.lastFlags&proxyTypeAutoDetect == 0 || env.lastFlags&proxyTypeProxy == 0 {
		t.Fatalf("failed to restore prior corporate proxy: flags=%x server=%q bypass=%q", env.lastFlags, env.lastServer, env.lastBypass)
	}
	if env.rec != nil || env.runOnceCmd != "" {
		t.Fatalf("expected ownership and RunOnce cleared after Disable, rec=%+v runOnce=%q", env.rec, env.runOnceCmd)
	}
}

func TestDisableRetainsOwnershipRecordWhenWinINetFails(t *testing.T) {
	env := newMockProxyEnv(t)
	env.lan = lanProxy{flags: proxyTypeDirect}
	if err := Enable("127.0.0.1", 7890, []string{"localhost"}, ""); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	env.applyErr = errors.New("wininet busy")
	if err := Disable(""); err == nil {
		t.Fatal("expected Disable error when WinINet write fails")
	}
	if env.rec == nil || env.runOnceCmd == "" {
		t.Fatalf("failed cleanup must keep ownership record and RunOnce armed: rec=%+v runOnce=%q", env.rec, env.runOnceCmd)
	}
}

func TestRecoverStaleProxyMatrix(t *testing.T) {
	t.Run("no record clears stray RunOnce without touching WinINet", func(t *testing.T) {
		env := newMockProxyEnv(t)
		env.runOnceCmd = "stale"
		if err := RecoverStaleProxy(context.Background(), "", true); err != nil {
			t.Fatal(err)
		}
		if env.applyCalls != 0 || env.runOnceCmd != "" {
			t.Fatalf("applyCalls=%d runOnce=%q", env.applyCalls, env.runOnceCmd)
		}
	})

	t.Run("other proxy takeover leaves WinINet untouched and clears stale record", func(t *testing.T) {
		env := newMockProxyEnv(t)
		env.rec = &OwnershipRecord{Target: "127.0.0.1:7890"}
		env.runOnceCmd = "armed"
		env.lan = lanProxy{flags: proxyTypeDirect | proxyTypeProxy, server: "127.0.0.1:8080"}
		if err := RecoverStaleProxy(context.Background(), "", true); err != nil {
			t.Fatal(err)
		}
		if env.applyCalls != 0 || env.rec != nil || env.runOnceCmd != "" {
			t.Fatalf("other app proxy was touched or record remained: calls=%d rec=%+v runOnce=%q", env.applyCalls, env.rec, env.runOnceCmd)
		}
	})

	t.Run("live port listening skips clear without error while transitioning core defers recovery", func(t *testing.T) {
		envPort := newMockProxyEnv(t)
		envPort.rec = &OwnershipRecord{Target: "127.0.0.1:7890", DataDir: `C:\Users\Example\AppData\Roaming\HacBox`}
		envPort.lan = lanProxy{flags: proxyTypeDirect | proxyTypeProxy, server: "127.0.0.1:7890"}
		envPort.portOpen = true
		if err := RecoverStaleProxy(context.Background(), "", true); err != nil {
			t.Fatalf("expected nil when target port is listening, got %v", err)
		}
		if envPort.applyCalls != 0 || envPort.rec == nil {
			t.Fatalf("must not clear active listening proxy: calls=%d rec=%+v", envPort.applyCalls, envPort.rec)
		}

		envDefer := newMockProxyEnv(t)
		envDefer.rec = &OwnershipRecord{Target: "127.0.0.1:7890", DataDir: `C:\Users\Example\AppData\Roaming\HacBox`}
		envDefer.lan = lanProxy{flags: proxyTypeDirect | proxyTypeProxy, server: "127.0.0.1:7890"}
		envDefer.coreActive = true
		envDefer.coreReach = true
		envDefer.portOpen = false
		if err := RecoverStaleProxy(context.Background(), "", true); !errors.Is(err, ErrProxyRecoveryDeferred) {
			t.Fatalf("expected ErrProxyRecoveryDeferred for transitioning core, got %v", err)
		}
		if envDefer.applyCalls != 0 || envDefer.rec == nil {
			t.Fatalf("deferred recovery must not clear proxy or record: calls=%d rec=%+v", envDefer.applyCalls, envDefer.rec)
		}

		// Unrelated stably running core with dead old port must clear the dead proxy.
		envOther := newMockProxyEnv(t)
		envOther.rec = &OwnershipRecord{Target: "127.0.0.1:7890"}
		envOther.lan = lanProxy{flags: proxyTypeDirect | proxyTypeProxy, server: "127.0.0.1:7890"}
		envOther.coreActive = false
		envOther.coreReach = true
		envOther.portOpen = false
		if err := RecoverStaleProxy(context.Background(), "", true); err != nil {
			t.Fatalf("expected dead port cleared when unrelated core is running, got %v", err)
		}
		if envOther.applyCalls != 1 || envOther.lan.flags&proxyTypeProxy != 0 || envOther.rec != nil {
			t.Fatalf("expected stale dead proxy cleared, calls=%d flags=%x rec=%+v", envOther.applyCalls, envOther.lan.flags, envOther.rec)
		}
	})

	t.Run("dead port clears HacBox proxy while preserving WPAD and PAC", func(t *testing.T) {
		env := newMockProxyEnv(t)
		env.rec = &OwnershipRecord{
			Target:          "127.0.0.1:7890",
			PrevProxyEnable: true,
			PrevProxyServer: "corp-proxy:8080",
		}
		env.runOnceCmd = "armed"
		env.lan = lanProxy{
			flags:  proxyTypeDirect | proxyTypeProxy | proxyTypeAutoDetect | proxyTypeAutoURL,
			server: "127.0.0.1:7890",
		}
		if err := RecoverStaleProxy(context.Background(), "", true); err != nil {
			t.Fatal(err)
		}
		if env.applyCalls != 1 {
			t.Fatalf("expected 1 WinINet clear call, got %d", env.applyCalls)
		}
		// Because live PAC is present, only strip proxyTypeProxy without restoring old manual proxy.
		if env.lastFlags != (proxyTypeDirect | proxyTypeAutoDetect | proxyTypeAutoURL) {
			t.Fatalf("unexpected flags after recovery with PAC: %x", env.lastFlags)
		}
		if env.rec != nil || env.runOnceCmd != "" {
			t.Fatalf("expected record and RunOnce cleared, rec=%+v runOnce=%q", env.rec, env.runOnceCmd)
		}
	})

	t.Run("dead port restores prior corporate proxy when no live PAC", func(t *testing.T) {
		env := newMockProxyEnv(t)
		env.rec = &OwnershipRecord{
			Target:            "127.0.0.1:7890",
			PrevProxyEnable:   true,
			PrevProxyServer:   "corp-proxy:8080",
			PrevProxyOverride: "intranet.local",
		}
		env.lan = lanProxy{flags: proxyTypeDirect | proxyTypeProxy, server: "127.0.0.1:7890"}
		if err := RecoverStaleProxy(context.Background(), "", false); err != nil {
			t.Fatal(err)
		}
		if env.applyCalls != 1 || env.lastServer != "corp-proxy:8080" || env.lastBypass != "intranet.local" {
			t.Fatalf("expected corporate proxy restoration, got calls=%d server=%q bypass=%q", env.applyCalls, env.lastServer, env.lastBypass)
		}
		if env.rec != nil {
			t.Fatalf("expected ownership record removed, got %+v", env.rec)
		}
	})

	t.Run("WinINet failure during recovery preserves ownership record", func(t *testing.T) {
		env := newMockProxyEnv(t)
		env.rec = &OwnershipRecord{Target: "127.0.0.1:7890"}
		env.lan = lanProxy{flags: proxyTypeDirect | proxyTypeProxy, server: "127.0.0.1:7890"}
		env.applyErr = errors.New("wininet failed")
		if err := RecoverStaleProxy(context.Background(), "", true); err == nil {
			t.Fatal("expected recovery error")
		}
		if env.rec == nil {
			t.Fatal("failed recovery must retain ownership record")
		}
	})
}

func TestWriteAheadPersistenceRestoresAutoConfigAndBlocksUnownedClear(t *testing.T) {
	t.Run("Enable writes ownership and RunOnce before WinINet and restores prior PAC+WPAD", func(t *testing.T) {
		env := newMockProxyEnv(t)
		before := uintptr(proxyTypeDirect | proxyTypeAutoURL | proxyTypeAutoDetect)
		env.lan = lanProxy{flags: before}
		origApply := activeOwnDriver.applyWinINet
		activeOwnDriver.applyWinINet = func(flags uintptr, server, bypass string) error {
			if flags&proxyTypeProxy != 0 && (env.rec == nil || env.runOnceCmd == "") {
				t.Fatalf("expected ownership and RunOnce persisted BEFORE WinINet write: rec=%v runOnce=%q", env.rec != nil, env.runOnceCmd)
			}
			return origApply(flags, server, bypass)
		}
		if err := Enable("127.0.0.1", 7890, []string{"localhost"}, ""); err != nil {
			t.Fatalf("Enable: %v", err)
		}
		if err := Disable(""); err != nil {
			t.Fatalf("Disable: %v", err)
		}
		if env.lan.flags != before {
			t.Fatalf("expected PAC+WPAD flags %#x restored, got %#x", before, env.lan.flags)
		}
	})

	t.Run("manual disable resets baseline so next Enable does not resurrect older manual proxy", func(t *testing.T) {
		env := newMockProxyEnv(t)
		env.lan = lanProxy{flags: proxyTypeDirect | proxyTypeProxy, server: "old.corp:3128"}
		if err := Enable("127.0.0.1", 7890, nil, ""); err != nil {
			t.Fatal(err)
		}
		// User manually disables proxy in Windows Settings.
		env.lan.flags = proxyTypeDirect
		activeServer = ""
		if err := Enable("127.0.0.1", 7890, nil, ""); err != nil {
			t.Fatal(err)
		}
		if err := Disable(""); err != nil {
			t.Fatal(err)
		}
		if env.lan.flags&proxyTypeProxy != 0 {
			t.Fatalf("must not resurrect older manual proxy after explicit user disable: %+v", env.lan)
		}
	})

	t.Run("guarded clear without ownership proof never removes another apps same-port proxy", func(t *testing.T) {
		env := newMockProxyEnv(t)
		env.lan = lanProxy{flags: proxyTypeDirect | proxyTypeProxy | proxyTypeAutoURL, server: "127.0.0.1:7890"}
		if err := SyncUserProxy(context.Background(), "127.0.0.1:7890", nil, true); err != nil {
			t.Fatalf("SyncUserProxy clear: %v", err)
		}
		if env.applyCalls != 0 {
			t.Fatalf("unowned same-port proxy must never be modified, applyCalls=%d", env.applyCalls)
		}
	})

	t.Run("RunOnce command stays within 259 UTF-16 units including multi-byte Chinese paths", func(t *testing.T) {
		longDir := `C:\Users\` + strings.Repeat("LongProfileSegment\\", 12) + `HacBox`
		cmd := buildRunOnceCommand(`C:\Program Files\HacBox\hacbox-core.exe`, longDir)
		if cmd == "" || utf16Len(cmd) > maxRunOnceUTF16Units {
			t.Fatalf("RunOnce command exceeded UTF-16 limit: units=%d cmd=%q", utf16Len(cmd), cmd)
		}
		if strings.Contains(cmd, "--data-dir") {
			t.Fatalf("expected long --data-dir omitted to stay within 259 UTF-16 cap: %q", cmd)
		}
		// Multi-byte path (>260 UTF-8 bytes, <=259 UTF-16 units) must succeed.
		cnExe := `C:\` + strings.Repeat("客户端", 25) + `\hacbox-core.exe`
		cnCmd := buildRunOnceCommand(cnExe, "")
		if cnCmd == "" || len(cnCmd) <= maxRunOnceUTF16Units || utf16Len(cnCmd) > maxRunOnceUTF16Units {
			t.Fatalf("expected legal UTF-16 Chinese command accepted: bytes=%d utf16=%d cmd=%q", len(cnCmd), utf16Len(cnCmd), cnCmd)
		}
	})

	t.Run("interrupted port switch keeps old target recoverable on logon and desktop quit", func(t *testing.T) {
		for _, mode := range []string{"logon", "desktopQuit"} {
			t.Run(mode, func(t *testing.T) {
				env := newMockProxyEnv(t)
				env.lan = lanProxy{flags: proxyTypeDirect | proxyTypeProxy, server: "corp.example:3128", bypass: "*.corp"}
				if err := Enable("127.0.0.1", 7890, []string{"local.example"}, ""); err != nil {
					t.Fatal(err)
				}
				activeServer = ""
				origApply := activeOwnDriver.applyWinINet
				var snap mockProxyEnv
				activeOwnDriver.applyWinINet = func(flags uintptr, server, bypass string) error {
					snap = *env
					if env.rec != nil {
						cp := *env.rec
						snap.rec = &cp
					}
					return origApply(flags, server, bypass)
				}
				if err := Enable("127.0.0.1", 7891, []string{"local.example"}, ""); err != nil {
					t.Fatal(err)
				}
				activeOwnDriver.applyWinINet = origApply
				// Simulate process termination right BEFORE WinINet committed 7891.
				*env = snap
				activeServer = ""
				if mode == "desktopQuit" {
					for _, addr := range []string{"127.0.0.1:7891", "127.0.0.1:7890"} {
						if err := SyncUserProxy(context.Background(), addr, nil, true); err != nil {
							t.Fatal(err)
						}
						activeServer = ""
					}
				} else {
					env.runOnceCmd = ""
					if err := RecoverStaleProxy(context.Background(), "", true); err != nil {
						t.Fatal(err)
					}
				}
				if env.lan.server != "corp.example:3128" || env.lan.bypass != "*.corp" || env.rec != nil {
					t.Fatalf("mode=%s failed to restore prior proxy after mid-switch interruption: lan=%+v rec=%+v", mode, env.lan, env.rec)
				}
			})
		}
	})

	t.Run("passive sync does not adopt unowned pre-existing manual proxy on same port", func(t *testing.T) {
		env := newMockProxyEnv(t)
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		target := ln.Addr().String()
		env.lan = lanProxy{flags: proxyTypeDirect | proxyTypeProxy, server: target, bypass: "local.example"}
		env.user = userProxyState{enabled: true, server: target, current: target, bypass: "local.example"}
		if err := SyncUserProxy(context.Background(), target, []string{"local.example"}, false); !errors.Is(err, ErrProxyChanged) {
			t.Fatalf("expected ErrProxyChanged for unowned pre-existing manual proxy, got %v", err)
		}
		if env.rec != nil {
			t.Fatalf("passive sync must not record ownership without takeover, got %+v", env.rec)
		}
		if err := SyncUserProxy(context.Background(), target, nil, true); err != nil {
			t.Fatal(err)
		}
		if env.lan.flags&proxyTypeProxy == 0 || env.applyCalls != 0 {
			t.Fatalf("pre-existing manual proxy must remain untouched: flags=%#x calls=%d", env.lan.flags, env.applyCalls)
		}
	})

	t.Run("recovery re-verifies listener after RPC so newly ready port is not cleared", func(t *testing.T) {
		env := newMockProxyEnv(t)
		if err := Enable("127.0.0.1", 7890, nil, ""); err != nil {
			t.Fatal(err)
		}
		activeServer = ""
		portChecks := 0
		activeOwnDriver.probePortOpen = func(context.Context, string) bool {
			portChecks++
			return portChecks >= 2
		}
		activeOwnDriver.probeLiveCore = func(context.Context, string) (bool, bool) {
			return false, true
		}
		if err := RecoverStaleProxy(context.Background(), "", true); err != nil {
			t.Fatalf("expected nil when port became live before clear, got %v", err)
		}
		if portChecks < 2 || env.lan.flags&proxyTypeProxy == 0 || env.rec == nil {
			t.Fatalf("expected second port check to preserve live proxy: checks=%d flags=%#x rec=%+v", portChecks, env.lan.flags, env.rec)
		}
	})

	t.Run("guarded sync migrates dead HacBox-owned previous target while protecting live third-party PAC and VPN", func(t *testing.T) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		targetB := ln.Addr().String()

		setupOwnedA := func(t *testing.T) *mockProxyEnv {
			t.Helper()
			env := newMockProxyEnv(t)
			env.lan = lanProxy{flags: proxyTypeDirect | proxyTypeProxy, server: "corp.example:3128", bypass: "*.corp"}
			env.user = userProxyState{enabled: true, server: "corp.example:3128", current: "corp.example:3128", bypass: "*.corp"}
			if err := Enable("127.0.0.1", 7890, []string{"*.local"}, ""); err != nil {
				t.Fatal(err)
			}
			activeServer = ""
			return env
		}

		// Dead owned A -> migrates cleanly to live B and preserves prior corp.example:3128.
		env := setupOwnedA(t)
		activeOwnDriver.probePortOpen = func(_ context.Context, addr string) bool { return addr == targetB }
		if err := SyncUserProxy(context.Background(), targetB, []string{"*.local"}, false); err != nil {
			t.Fatalf("expected dead owned previous target to migrate to %s, got %v", targetB, err)
		}
		if env.lan.server != targetB || env.rec == nil || env.rec.Target != targetB || env.rec.PendingTarget != "" || env.rec.PrevProxyServer != "corp.example:3128" {
			t.Fatalf("unexpected post-migration state: lan=%+v rec=%+v", env.lan, env.rec)
		}
		if err := SyncUserProxy(context.Background(), targetB, nil, true); err != nil {
			t.Fatal(err)
		}
		if env.lan.server != "corp.example:3128" || env.rec != nil {
			t.Fatalf("expected prior manual proxy restored after clear, got lan=%+v rec=%+v", env.lan, env.rec)
		}

		// Live A must NOT be migrated away.
		env = setupOwnedA(t)
		activeOwnDriver.probePortOpen = func(context.Context, string) bool { return true }
		if err := SyncUserProxy(context.Background(), targetB, []string{"*.local"}, false); !errors.Is(err, ErrProxyChanged) {
			t.Fatalf("expected ErrProxyChanged when previous owned port is still listening, got %v", err)
		}
		if env.lan.server != "127.0.0.1:7890" {
			t.Fatalf("live previous port must remain untouched, got %+v", env.lan)
		}

		// Third-party proxy must NOT be migrated away.
		env = setupOwnedA(t)
		env.lan.server = "other.example:8888"
		env.user.server = "other.example:8888"
		env.user.current = "other.example:8888"
		activeOwnDriver.probePortOpen = func(_ context.Context, addr string) bool { return addr == targetB }
		if err := SyncUserProxy(context.Background(), targetB, []string{"*.local"}, false); !errors.Is(err, ErrProxyChanged) {
			t.Fatalf("expected ErrProxyChanged for third-party proxy, got %v", err)
		}

		// PAC active alongside dead owned A must NOT be migrated away.
		env = setupOwnedA(t)
		env.user.pac = true
		activeOwnDriver.probePortOpen = func(_ context.Context, addr string) bool { return addr == targetB }
		if err := SyncUserProxy(context.Background(), targetB, []string{"*.local"}, false); !errors.Is(err, ErrProxyChanged) {
			t.Fatalf("expected ErrProxyChanged when PAC is active, got %v", err)
		}

		// Active VPN proxy differing from dead LAN A must NOT be migrated away.
		env = setupOwnedA(t)
		env.user.current = "vpn.example:9090"
		activeOwnDriver.probePortOpen = func(_ context.Context, addr string) bool { return addr == targetB }
		if err := SyncUserProxy(context.Background(), targetB, []string{"*.local"}, false); !errors.Is(err, ErrProxyChanged) {
			t.Fatalf("expected ErrProxyChanged when active connection proxy differs, got %v", err)
		}

		// External takeover, PAC enable, VPN, manual disable, or bypass-only edit
		// DURING the dead-port probe must be detected on re-read before any WinINet write occurs.
		for _, mutation := range []string{"external", "pac", "vpn", "manualDisable", "bypass"} {
			t.Run("duringProbe_"+mutation, func(t *testing.T) {
				env := setupOwnedA(t)
				writesBefore := env.applyCalls
				activeOwnDriver.probePortOpen = func(_ context.Context, addr string) bool {
					if addr == "127.0.0.1:7890" {
						switch mutation {
						case "external":
							env.lan = lanProxy{flags: proxyTypeDirect | proxyTypeProxy, server: "other.example:8888"}
							env.user = userProxyState{enabled: true, server: "other.example:8888", current: "other.example:8888"}
						case "pac":
							env.lan.flags |= proxyTypeAutoURL
							env.user.pac = true
						case "vpn":
							env.user.current = "vpn.example:8080"
						case "manualDisable":
							env.lan.flags &^= proxyTypeProxy
							env.user.enabled = false
							env.user.current = ""
						case "bypass":
							env.lan.bypass = "*.custom;localhost"
							env.user.bypass = "*.custom;localhost"
						}
						return false
					}
					return addr == targetB
				}
				if err := SyncUserProxy(context.Background(), targetB, []string{"*.local"}, false); !errors.Is(err, ErrProxyChanged) {
					t.Fatalf("mutation=%s expected ErrProxyChanged, got %v", mutation, err)
				}
				if env.applyCalls != writesBefore {
					t.Fatalf("mutation=%s must not write WinINet after external change during probe: before=%d after=%d", mutation, writesBefore, env.applyCalls)
				}
			})
		}

		// Re-read error after dead-port probe must also abort with zero WinINet writes.
		t.Run("duringProbe_readErr", func(t *testing.T) {
			env := setupOwnedA(t)
			writesBefore := env.applyCalls
			origReadUser := activeOwnDriver.readUser
			reads := 0
			activeOwnDriver.readUser = func() (userProxyState, error) {
				reads++
				if reads >= 2 {
					return userProxyState{}, errors.New("injected post-probe read failure")
				}
				return origReadUser()
			}
			activeOwnDriver.probePortOpen = func(_ context.Context, addr string) bool { return addr == targetB }
			if err := SyncUserProxy(context.Background(), targetB, []string{"*.local"}, false); err == nil {
				t.Fatal("expected post-probe read error to abort sync")
			}
			if env.applyCalls != writesBefore {
				t.Fatalf("expected zero writes on post-probe read error: before=%d after=%d", writesBefore, env.applyCalls)
			}
		})
	})
}

func TestProbeLiveCoreStatusOverLoopbackRPC(t *testing.T) {
	cases := []struct {
		name       string
		resp       map[string]any
		wantActive bool
		wantReach  bool
	}{
		{"running", map[string]any{"state": "RUNNING", "systemProxyWaiting": false, "opInProgress": false}, false, true},
		{"starting", map[string]any{"state": "STARTING", "systemProxyWaiting": false, "opInProgress": false}, true, true},
		{"waiting", map[string]any{"state": "STOPPED", "systemProxyWaiting": true, "opInProgress": false}, true, true},
		{"opInProgress", map[string]any{"state": "STOPPED", "systemProxyWaiting": false, "opInProgress": true}, true, true},
		{"stopped", map[string]any{"state": "STOPPED", "systemProxyWaiting": false, "opInProgress": false}, false, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			const token = "probe-secret-token"
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				line, err := bufio.NewReader(conn).ReadBytes('\n')
				if err != nil {
					return
				}
				var req struct {
					ID     any               `json:"id"`
					Method string            `json:"method"`
					Params map[string]string `json:"params"`
				}
				_ = json.Unmarshal(line, &req)
				if req.Method == "core/probeStatus" && req.Params["token"] == token {
					out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": tc.resp})
					_, _ = conn.Write(append(out, '\n'))
				}
			}()

			dir := t.TempDir()
			epRaw, _ := json.Marshal(map[string]any{"addr": ln.Addr().String(), "token": token})
			if err := os.WriteFile(filepath.Join(dir, "service-endpoint.json"), epRaw, 0o600); err != nil {
				t.Fatal(err)
			}

			gotActive, gotReach := probeLiveCoreStatus(context.Background(), dir)
			if gotActive != tc.wantActive || gotReach != tc.wantReach {
				t.Fatalf("got active=%v reach=%v, want active=%v reach=%v", gotActive, gotReach, tc.wantActive, tc.wantReach)
			}
		})
	}
}

func TestBuildRunOnceCommandQuoting(t *testing.T) {
	cmd := buildRunOnceCommand(`C:\Program Files\HacBox\hacbox-core.exe`, `C:\Users\Test User\AppData\Roaming\HacBox`)
	if !strings.Contains(cmd, `"C:\Program Files\HacBox\hacbox-core.exe"`) ||
		!strings.Contains(cmd, "--recover-sysproxy") ||
		!strings.Contains(cmd, "--from-runonce") ||
		!strings.Contains(cmd, `"C:\Users\Test User\AppData\Roaming\HacBox"`) {
		t.Fatalf("unexpected RunOnce command: %s", cmd)
	}
}
