package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
)

// Desktop v1 predates policy groups, routing profiles and some ID counters.
const macV1Fixture = `{
	"version":1,
	"settings":{"themeMode":"DARK","outboundMode":"RULE","selectedGroupId":2,"selectedProfileId":4,"lastProfileByGroup":{"2":4}},
	"groups":[{"id":2,"name":"Test","type":"MANUAL"}],
	"profiles":[{"id":4,"name":"Offline","groupId":2,"protocol":"SOCKS5","config":{"protocol":"SOCKS5","server":"example.invalid","serverPort":1080,"password":"fake-node-secret"}}],
	"rules":[{"id":8,"name":"Example","domains":"example.invalid","outbound":"node:4"}]
}`

func openMacStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestMacBackupLegacyAndPortableRoundTrip(t *testing.T) {
	s := openMacStore(t)
	if err := s.ImportBackupJSON(macV1Fixture); err != nil {
		t.Fatal(err)
	}
	if s.Settings().ThemeMode != "DARK" || s.Settings().SelectedProfileId != 4 ||
		s.Rules()[0].ProfileID != model.DefaultRoutingProfileID || s.data.NextProfileID != 5 {
		t.Fatal("legacy schema migration lost settings, selection or IDs")
	}
	if _, err := s.UpdateSettings(func(st *model.AppSettings) {
		st.MixedPort = 21900
		st.TunEnabled = true
		st.LaunchAtLogin = true
		st.TunStack = "system"
		st.TunMtu = 1700
		st.SyncProvider = "WEBDAV"
		st.WebdavUsername = "private-local-user"
		st.WebdavPassword = "private-dav"
		st.SyncEncryptionPassword = "private-sync"
		st.Tailscale.AuthKey = "private-tail"
		st.ExternalController.Secret = "private-clash"
		st.ExternalController.Native.Secret = "private-native"
		st.TunAppBundles = []string{"private-app"}
		st.PerAppEntries = []model.PerAppEntry{{ExecPath: "/private-app.app"}}
		st.RemoteDns = "https://dns.invalid/query"
		st.ProxyGridColumns = 2
		st.OverrideJson = `{"enabled":false,"appendNodeGroups":[{"targetGroupTag":"*","memberRefs":["node:4"]}]}`
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SaveCustomRuleSet(model.RuleSetEntry{
		Tag: "sample", SourceType: "CATALOG", LastError: "private-message", Ready: true, FileSizeBytes: 99, LastUpdatedMs: 44,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SavePolicyGroup(model.PolicyGroup{Tag: "Example", SourceGroupIds: []int64{-1}, Selected: "node:4", MemberRefs: []string{"node:4"}}); err != nil {
		t.Fatal(err)
	}
	before := s.BackupFullState()
	raw, err := s.ExportBackupJSON()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, s.BackupFullState()) {
		t.Fatal("export mutated live data")
	}
	var exported struct {
		Settings map[string]json.RawMessage `json:"settings"`
	}
	if json.Unmarshal([]byte(raw), &exported) != nil || strings.Contains(raw, "private-") || !strings.Contains(raw, "fake-node-secret") {
		t.Fatal("export leaked device-only values or lost portable profile credentials")
	}
	for _, key := range strings.Fields("systemProxyEnabled tunEnabled tunStack tunMtu strictRoute winBridgeEnabled mixedPort allowLan perAppEnabled tunAppBundles perAppEntries winBridgeEntries launchAtLogin autoConnect autoCheckUpdate closeToTray startMinimized autoLightweight lightweightMode syncProvider syncFileName syncEncryptionPassword syncLastAtMs syncLastDevice webdavUrl webdavUsername webdavPassword externalController tailscale") {
		if _, ok := exported.Settings[key]; ok {
			t.Errorf("export contains device-only key %q", key)
		}
	}
	target := openMacStore(t)
	if err := target.ImportBackupJSON(raw); err != nil {
		t.Fatal(err)
	}
	if got := target.Settings(); got.ProxyGridColumns != 2 || got.RemoteDns != "https://dns.invalid/query" ||
		got.OverrideJson != s.Settings().OverrideJson || got.LastProfileByGroup[2] != 4 || got.TunEnabled || got.MixedPort == 21900 {
		t.Fatal("portable settings did not round-trip independently of device settings")
	}
	if len(target.PolicyGroups()) != 1 || len(target.CustomRuleSets()) != 1 || target.CustomRuleSets()[0].Ready || target.CustomRuleSets()[0].FileSizeBytes != 0 {
		t.Fatal("lost rule-set metadata or restored a stale local file status")
	}
	if again, err := target.ExportBackupJSON(); err != nil || again != raw {
		t.Fatal("portable backup changed after a round trip")
	}
}

func TestMacBackupPreservesCurrentDevice(t *testing.T) {
	for _, mode := range []string{"off", "tun", "proxy", "dual"} {
		t.Run(mode, func(t *testing.T) {
			s := openMacStore(t)
			local, err := s.UpdateSettings(func(st *model.AppSettings) {
				st.SystemProxyEnabled, st.TunEnabled = mode == "proxy" || mode == "dual", mode == "tun" || mode == "dual"
				st.LowOverheadMode = true
				st.MixedPort, st.TunMtu, st.TunStack, st.StrictRoute = 21901, 1730, "system", true
				st.PerAppEntries = []model.PerAppEntry{{ExecPath: "/fake.app"}}
				st.LaunchAtLogin, st.StartMinimized, st.AutoConnect = true, true, true
				st.LightweightMode, st.LightweightDelaySec = "CORE", 70
				st.ExternalController.Secret, st.Tailscale.AuthKey = "local-controller", "local-tail"
				st.WebdavUrl, st.WebdavUsername, st.WebdavPassword = "https://dav.invalid", "local-user", "local-dav"
				st.SyncEncryptionPassword, st.SyncFileName, st.SyncProvider = "local-sync", "local.json", "WEBDAV"
				st.SyncLastDevice, st.SyncLastAtMs = "local-device", 123
			})
			if err != nil {
				t.Fatal(err)
			}
			legacy := strings.Replace(macV1Fixture, `"themeMode":"DARK"`, `"themeMode":"DARK","mixedPort":2080,
				"lowOverheadMode":false,"campusBootstrapEnabled":true,
				"allowLan":true,"systemProxyEnabled":true,"tunEnabled":true,"tunStack":"mixed","tunMtu":1400,"strictRoute":false,
				"perAppEnabled":true,"perAppEntries":[{"execPath":"/other.app"}],"launchAtLogin":false,"autoConnect":false,
				"startMinimized":false,"lightweightMode":"TRAY","lightweightDelaySec":1,"tailscale":{"authKey":"other"},
				"externalController":{"enabled":true,"secret":"other"},"syncFileName":"other","syncProvider":"NONE",
				"webdavUrl":"https://other.invalid","webdavUsername":"other","webdavPassword":"other",
				"syncLastDevice":"other","syncLastAtMs":99,"syncEncryptionPassword":"other"`, 1)
			if err := s.ImportBackupJSON(legacy); err != nil {
				t.Fatal(err)
			}
			want := local
			want.ThemeMode, want.SelectedGroupId, want.SelectedProfileId = "DARK", 2, 4
			want.LastProfileByGroup = map[int64]int64{2: 4}
			if !reflect.DeepEqual(s.Settings(), want) {
				t.Fatal("import changed device settings or dropped session credentials")
			}
		})
	}
}

func TestMacBackupRejectsInvalidWithoutMutation(t *testing.T) {
	s := openMacStore(t)
	before, err := os.ReadFile(s.filePath)
	if err != nil {
		t.Fatal(err)
	}
	original := s.BackupFullState()
	rev := s.configRevision
	mutated := false
	s.SetOnMutate(func() { mutated = true })
	reject := func(label, input string) {
		t.Helper()
		err := s.ImportBackupJSON(input)
		if err == nil || strings.Contains(err.Error(), "fake-") || strings.Contains(err.Error(), "example.invalid") {
			t.Fatalf("%s accepted or exposed private content", label)
		}
		if mutated || rev != s.configRevision || !reflect.DeepEqual(original, s.BackupFullState()) {
			t.Fatalf("%s changed store state", label)
		}
	}
	for _, input := range []string{"", "null", "[]", "{}", `{"version":1}`, `{"version":1,"settings":{"themeMode":"DARK"}}`, macV1Fixture + "{}", strings.Repeat(" ", maxMacBackupBytes+1)} {
		reject("invalid document", input)
	}
	for i, c := range [][2]string{
		{`"version":1`, `"version":2`},
		{`"version":1`, `"version":null`},
		{`"version":1`, `"version":1,"Version":1`},
		{`"version":1`, `"version":1,"policyGroups":null`},
		{`"settings":`, `"settings":{},"fake-other":`},
		{`"settings":`, `"settings":null,"fake-other":`},
		{`"settings":`, `"settings":{"fake-key":123},"fake-other":`},
		{`"themeMode":"DARK"`, `"themeMode":null`},
		{`"selectedProfileId":4`, `"selectedProfileId":99`},
		{`"selectedGroupId":2`, `"selectedGroupId":3`},
		{`"selectedGroupId":2`, `"activeRoutingProfileId":"fake-missing"`},
		{`"2":4`, `"2":4,"02":4`},
		{`"groups":`, `"groups":[],"fake-other":`},
		{`"groups":`, `"groups":[null],"fake-other":`},
		{`"groups":[`, `"groups":[{"id":2,"name":"other","type":"MANUAL"},`},
		{`"profiles":`, `"profiles":null,"fake-other":`},
		{`"profiles":`, `"profiles":{},"fake-other":`},
		{`"profiles":`, `"fake-profiles":`},
		{`"profiles":[`, `"profiles":[{"id":4,"groupId":2,"name":"Fake","config":{"protocol":"HTTP","server":"foo.invalid","serverPort":80}},`},
		{`"groupId":2`, `"groupId":42`},
		{`"serverPort":1080`, `"serverPort":65536`},
		{`"serverPort":1080`, `"serverPort":1080,"server\u0050ort":9090`},
		{`"serverPort":1080`, `"serverPort":"fake-secret"`},
		{`"serverPort":1080`, `"serverPort":1080,"detourRef":"node:4"`},
		{`"config":`, `"config":null,"fake-other":`},
		{`"rules":`, `"rules":null,"fake-other":`},
		{`"rules":[`, `"rules":[{"id":8,"outbound":"proxy"},`},
		{`"id":8`, `"id":9223372036854775807`},
		{`"id":8`, `"id":8,"originGroupId":99`},
		{`"node:4"`, `"node:6"`},
		{`"node:4"`, `"pg:missing"`},
		{`"version":1`, `"version":1,"policyGroups":[{"id":8,"tag":"A","memberRefs":["node:6"]}]`},
		{`"version":1`, `"version":1,"policyGroups":[{"id":8,"tag":"A"},{"id":9,"tag":"A"}]`},
		{`"version":1`, `"version":1,"routingProfiles":[{"id":"A"},{"id":"A"}]`},
		{`"version":1`, `"version":1,"customRuleSets":[{"tag":"../fake-secret"}]`},
	} {
		input := strings.Replace(macV1Fixture, c[0], c[1], 1)
		if input == macV1Fixture {
			t.Fatalf("fixture mismatch at case %d", i)
		}
		reject("malformed field "+strconv.Itoa(i), input)
	}
	after, err := os.ReadFile(s.filePath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("rejected input modified persisted state")
	}
}

func TestMacBackupStagingAndFailedPublish(t *testing.T) {
	s := openMacStore(t)
	view, commit := s.PrepareSubscription()
	if err := view.ImportBackupJSON(macV1Fixture); err != nil {
		t.Fatal(err)
	}
	if len(s.Profiles()) != 0 || len(view.Profiles()) != 1 {
		t.Fatal("preview touched live state")
	}
	if _, err := s.UpdateSettings(func(st *model.AppSettings) { st.WebdavPassword = "fake-session" }); err != nil {
		t.Fatal(err)
	}
	if err := commit(); !errors.Is(err, ErrStagedRevisionConflict) {
		t.Fatal("stale preview committed")
	}
	fresh, commit := s.PrepareSubscription()
	if fresh.StageRevision() == view.StageRevision() {
		t.Fatal("stale preview revision reused")
	}
	if err := fresh.ImportBackupJSON(macV1Fixture); err != nil {
		t.Fatal(err)
	}
	before, rev := s.BackupFullState(), s.configRevision
	dir := filepath.Dir(s.filePath)
	if err := os.Rename(s.filePath, s.filePath+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(s.filePath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := commit(); err == nil || !reflect.DeepEqual(s.BackupFullState(), before) || s.configRevision != rev {
		t.Fatal("failed publication leaked staged data or lost credentials")
	}
	if files, err := filepath.Glob(filepath.Join(dir, ".hacbox-state-*")); err != nil || len(files) != 0 {
		t.Fatal("failed publication left private files behind")
	}
}

func TestMacCloudRestoreSelectionAndOwnership(t *testing.T) {
	for _, scenario := range []string{"same endpoint", "reused ID", "empty"} {
		t.Run(scenario, func(t *testing.T) {
			s := openMacStore(t)
			if err := s.ImportBackupJSON(macV1Fixture); err != nil {
				t.Fatal(err)
			}
			if _, err := s.SavePolicyGroup(model.PolicyGroup{Tag: "Prior policy"}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.SaveRoutingProfile(model.RoutingProfile{ID: "prior", Name: "Prior"}, false); err != nil {
				t.Fatal(err)
			}
			local, err := s.UpdateSettings(func(st *model.AppSettings) {
				st.MixedPort = 21888
				st.CampusBootstrapEnabled = true
				st.WebdavPassword, st.SyncEncryptionPassword = "local-dav", "local-encryption"
				// Exercise both the legacy TUN-only and combined local modes.
				st.SystemProxyEnabled, st.TunEnabled = scenario == "same endpoint", true
				st.ActiveRoutingProfileID = "prior"
			})
			if err != nil {
				t.Fatal(err)
			}
			incoming := model.DefaultAppSettings()
			incoming.SystemProxyEnabled = !local.SystemProxyEnabled
			incoming.LowOverheadMode = true
			incoming.WebdavPassword = "foreign"
			incoming.SyncLastAtMs, incoming.SyncLastDevice = 100, "remote"
			incoming.ThemeMode = "LIGHT"
			incoming.SelectedProfileId = 9
			incoming.LastProfileByGroup = map[int64]int64{2: 9, 3: 9}
			groups := append(s.Groups(), model.ProxyGroup{ID: 3, Name: "New", Type: model.GroupManual})
			prior := s.Profiles()[0]
			fallback := prior
			fallback.ID, fallback.GroupID, fallback.Name = 9, 3, "New"
			fallback.Config.Server, fallback.LatencyMs = "other.invalid", 15
			profiles := []model.ProxyProfile{fallback, prior}
			wantGroup, wantID := int64(2), int64(4)
			switch scenario {
			case "reused ID":
				profiles[1].Config.Server = "replacement.invalid"
				wantGroup, wantID = 3, 9
			case "empty":
				profiles = nil
				wantID = -1
			}
			if err := ValidateMacCollections(model.AppSettings{}, groups, profiles, nil, nil, nil); err != nil {
				t.Fatal(err)
			}
			view, commit := s.PrepareSubscription()
			if err := view.ReplaceSyncedDataWithRoutingProfiles(incoming, groups, profiles, nil, nil, nil); err != nil {
				t.Fatal(err)
			}
			if err := commit(); err != nil {
				t.Fatal(err)
			}
			got := s.Settings()
			if got.SelectedGroupId != wantGroup || got.SelectedProfileId != wantID ||
				(wantID > 0 && (len(got.LastProfileByGroup) != 1 || got.LastProfileByGroup[wantGroup] != wantID)) ||
				(wantID < 0 && len(got.LastProfileByGroup) != 0) {
				t.Fatal("retained an unrelated local or remote endpoint selection")
			}
			if got.MixedPort != local.MixedPort || got.TunEnabled != local.TunEnabled || got.SystemProxyEnabled != local.SystemProxyEnabled ||
				got.LowOverheadMode != local.LowOverheadMode || got.CampusBootstrapEnabled != local.CampusBootstrapEnabled ||
				got.WebdavPassword != local.WebdavPassword || got.SyncEncryptionPassword != local.SyncEncryptionPassword ||
				got.ThemeMode != "LIGHT" || got.SyncLastAtMs != 100 || got.SyncLastDevice != "remote" {
				t.Fatal("cloud restore replaced local controls or lost portable fields")
			}
			if len(s.PolicyGroups()) != 0 || len(s.RoutingProfiles()) != 1 || got.ActiveRoutingProfileID != model.DefaultRoutingProfileID {
				t.Fatal("empty cloud collections retained unrelated local routes")
			}
		})
	}
}

func TestMacCloudCollectionScopes(t *testing.T) {
	groups := []model.ProxyGroup{
		{ID: 1, Name: "A", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG"},
		{ID: 2, Name: "B", Type: model.GroupSubscription, ImportMode: "FULL_CONFIG"},
	}
	policies := []model.PolicyGroup{
		{ID: 1, OriginGroupId: 1, Tag: "Example", SourceGroupIds: []int64{-1}},
		{ID: 2, OriginGroupId: 2, Tag: "Example", SourceGroupIds: []int64{2}},
		{ID: 3, OriginGroupId: 2, Tag: "Private", MemberRefs: []string{"pg:Example"}},
	}
	rules := []model.RoutingRule{{ID: 1, ProfileID: "__user__", OriginGroupId: 1, Outbound: "pg:Example"}}
	if err := ValidateMacCollections(model.AppSettings{}, groups, nil, rules, nil, policies); err != nil {
		t.Fatal(err)
	}
	rules[0].Outbound = "pg:Private"
	if err := ValidateMacCollections(model.AppSettings{}, groups, nil, rules, nil, policies); err == nil {
		t.Fatal("accepted a private tag from a different subscription")
	}
	policies[1].ID = 1
	if err := ValidateMacCollections(model.AppSettings{}, groups, nil, nil, nil, policies); err == nil {
		t.Fatal("accepted duplicate policy IDs")
	}
}

func TestMacRestoreInvalidatesProbeOwnership(t *testing.T) {
	for _, source := range []string{"file", "cloud"} {
		t.Run(source, func(t *testing.T) {
			s := openMacStore(t)
			if err := s.ImportBackupJSON(macV1Fixture); err != nil {
				t.Fatal(err)
			}
			p := s.Profiles()[0]
			s.BeginProbe([]int64{p.ID}, "before")
			if _, ok := s.RecordProbe(p, 0, "before", "timeout"); !ok {
				t.Fatal("probe not registered")
			}
			view, commit := s.PrepareSubscription()
			if source == "file" {
				raw, err := s.ExportBackupJSON()
				if err != nil {
					t.Fatal(err)
				}
				if err := view.ImportBackupJSON(raw); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := view.ReplaceSyncedData(view.Settings(), view.Groups(), view.Profiles(), view.Rules()); err != nil {
					t.Fatal(err)
				}
			}
			if err := commit(); err != nil {
				t.Fatal(err)
			}
			staged, _ := s.PrepareSubscription()
			if _, err := staged.DeleteTimedOutProfiles(p.GroupID, []int64{p.ID}, "before"); err == nil {
				t.Error("restored profile still eligible for a previous cleanup")
			}
			if _, ok := s.RecordProbe(p, 12, "before", ""); ok {
				t.Error("old probe rewrote restored state")
			}
		})
	}
}
