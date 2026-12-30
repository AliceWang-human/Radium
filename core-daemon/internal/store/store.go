package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-shared/controller"
	"github.com/hacrubin/hacbox/core-shared/override"
	"github.com/hacrubin/hacbox/core-shared/topology"
)

type persistedData struct {
	SyncBases map[string]string `json:"syncBases,omitempty"`
	// Resolves an interrupted two-file restore. Never copied from a backup.
	TrafficRestoreID string `json:"trafficRestoreId,omitempty"`
	// Local consent is deliberately absent from snapshots, sync and backups.
	AcceptedSubscriptions map[int64]string       `json:"acceptedSubscriptions,omitempty"`
	Version               int                    `json:"version"`
	NextGroupID           int64                  `json:"nextGroupId"`
	NextProfileID         int64                  `json:"nextProfileId"`
	NextRuleID            int64                  `json:"nextRuleId"`
	NextPolicyGroupID     int64                  `json:"nextPolicyGroupId"`
	Settings              model.AppSettings      `json:"settings"`
	Groups                []model.ProxyGroup     `json:"groups"`
	Profiles              []model.ProxyProfile   `json:"profiles"`
	Rules                 []model.RoutingRule    `json:"rules"`
	RoutingProfiles       []model.RoutingProfile `json:"routingProfiles,omitempty"`
	PolicyGroups          []model.PolicyGroup    `json:"policyGroups,omitempty"`
	CustomRuleSets        []model.RuleSetEntry   `json:"customRuleSets,omitempty"`
}

type Store struct {
	probeRuns           map[int64]string
	cleanup             map[int64]string
	seal                *stateSeal
	mu                  sync.RWMutex
	staged              bool
	probeIndex          map[int64]int
	probeRevision       uint64
	profileTrafficDirty bool
	profileCheckpointed bool
	configRevision      uint64
	stageRevision       uint64 // immutable parent revision captured by PrepareSubscription
	stageBase           *persistedData
	replacing           bool            // full backup or cloud replacement, staged until commit
	measurementSources  map[int64]int64 // new profile ID -> prior local ID
	mergedProfiles      map[int64]int64 // staged many-to-one deduplication only
	checkRemovals       bool
	filePath            string
	data                persistedData
	onMutate            func()
}

type StoreSnapshot struct {
	ConfigRevision  uint64
	Settings        model.AppSettings
	Groups          []model.ProxyGroup
	Profiles        []model.ProxyProfile
	Rules           []model.RoutingRule
	RoutingProfiles []model.RoutingProfile
	PolicyGroups    []model.PolicyGroup
}

// SetOnMutate registers a lock-free callback (e.g. atomic revision counter bump)
// invoked whenever persisted or in-memory store state mutates.
func (s *Store) SetOnMutate(fn func()) {
	s.mu.Lock()
	s.onMutate = fn
	s.mu.Unlock()
}

// Snapshot returns a mutually consistent point-in-time copy of all persisted collections.
func (s *Store) Snapshot() StoreSnapshot {
	ss, _ := s.SnapshotWithRev(nil)
	return ss
}

// SnapshotWithRev reads a mutually consistent copy of all persisted collections AND invokes
// readRev while holding the store's read lock, ensuring no concurrent store write can advance
// the external revision counter between copying data and reading its corresponding revision.
func (s *Store) SnapshotWithRev(readRev func() uint64) (StoreSnapshot, uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var rev uint64
	if readRev != nil {
		rev = readRev()
	}

	groups := append([]model.ProxyGroup(nil), s.data.Groups...)
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].OrderIndex != groups[j].OrderIndex {
			return groups[i].OrderIndex < groups[j].OrderIndex
		}
		return groups[i].ID < groups[j].ID
	})

	profiles := cloneProxyProfiles(s.data.Profiles)
	sort.Slice(profiles, func(i, j int) bool {
		if profiles[i].GroupID != profiles[j].GroupID {
			return profiles[i].GroupID < profiles[j].GroupID
		}
		if profiles[i].OrderIndex != profiles[j].OrderIndex {
			return profiles[i].OrderIndex < profiles[j].OrderIndex
		}
		return profiles[i].ID < profiles[j].ID
	})

	rules := append([]model.RoutingRule{}, s.data.Rules...)
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].OrderIndex != rules[j].OrderIndex {
			return rules[i].OrderIndex < rules[j].OrderIndex
		}
		return rules[i].ID < rules[j].ID
	})

	policyGroups := make([]model.PolicyGroup, len(s.data.PolicyGroups))
	for i, g := range s.data.PolicyGroups {
		cp := g
		cp.MemberRefs = append([]string(nil), g.MemberRefs...)
		cp.SourceGroupIds = append([]int64(nil), g.SourceGroupIds...)
		policyGroups[i] = cp
	}
	sort.Slice(policyGroups, func(i, j int) bool {
		if policyGroups[i].OrderIndex != policyGroups[j].OrderIndex {
			return policyGroups[i].OrderIndex < policyGroups[j].OrderIndex
		}
		return policyGroups[i].ID < policyGroups[j].ID
	})

	routingProfiles := append([]model.RoutingProfile(nil), s.data.RoutingProfiles...)
	sort.Slice(routingProfiles, func(i, j int) bool {
		if routingProfiles[i].OrderIndex != routingProfiles[j].OrderIndex {
			return routingProfiles[i].OrderIndex < routingProfiles[j].OrderIndex
		}
		return routingProfiles[i].ID < routingProfiles[j].ID
	})

	return StoreSnapshot{
		ConfigRevision:  s.configRevision,
		Settings:        cloneSettings(s.data.Settings),
		Groups:          groups,
		Profiles:        profiles,
		Rules:           rules,
		RoutingProfiles: routingProfiles,
		PolicyGroups:    policyGroups,
	}, rev
}

func Open(dataDir string) (*Store, error) {
	if runtime.GOOS == "darwin" {
		return openDesktopStore(dataDir)
	}
	return openJSONStore(dataDir)
}

func openJSONStore(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, err
	}
	fp := filepath.Join(dataDir, "hacbox-state.json")
	s := &Store{filePath: fp}
	// A read error after dropping privileges must never reset an existing store.
	raw, err := os.ReadFile(fp)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if err == nil {
		d := persistedData{
			Settings: model.AppSettings{
				AutoCheckUpdate: true,
			},
		}
		if err := decodePersistedData(raw, &d); err != nil || d.Version <= 0 {
			return nil, errors.New("invalid saved state; original file was preserved")
		}
		s.data = d
		s.normalizeLocked()
		return s, nil
	}
	s.data = defaultPersistedData()
	s.normalizeLocked()
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	return s, nil
}

// Only a legacy document without a rules field needs initial rules. Older
// snapshots could encode a deliberately empty collection as null.
func decodePersistedData(raw []byte, d *persistedData) error {
	if err := json.Unmarshal(raw, d); err != nil {
		return err
	}
	if d.Rules == nil {
		var fields struct {
			Rules json.RawMessage `json:"rules"`
		}
		if err := json.Unmarshal(raw, &fields); err != nil {
			return err
		}
		if fields.Rules == nil {
			d.Rules = DefaultRoutingRules()
		}
	}
	return nil
}

func defaultPersistedData() persistedData {
	rules := DefaultRoutingRules()
	var maxRuleID int64
	for i := range rules {
		rules[i].ID = int64(i + 1)
		rules[i].ProfileID = model.DefaultRoutingProfileID
		maxRuleID = rules[i].ID
	}
	return persistedData{
		Version:           1,
		NextGroupID:       2,
		NextProfileID:     1,
		NextRuleID:        maxRuleID + 1,
		NextPolicyGroupID: 1,
		Settings:          model.DefaultAppSettings(),
		Groups: []model.ProxyGroup{
			{
				ID:         1,
				Name:       "Default",
				Type:       model.GroupManual,
				OrderIndex: 0,
			},
		},
		Profiles: []model.ProxyProfile{},
		Rules:    rules,
		RoutingProfiles: []model.RoutingProfile{
			{
				ID:              model.DefaultRoutingProfileID,
				Name:            "Default",
				DefaultOutbound: "proxy",
				OrderIndex:      0,
			},
		},
		PolicyGroups: []model.PolicyGroup{},
	}
}

func (s *Store) normalizeLocked() {
	if policy := model.DesktopNetwork(); policy != nil {
		// This also covers older lab profiles, staged imports and cloud restores.
		s.data.Settings.AutoCheckUpdate = false
		policy.Normalize(&s.data.Settings)
	}
	if s.data.NextGroupID < 2 {
		s.data.NextGroupID = 2
	}
	if s.data.NextProfileID < 1 {
		s.data.NextProfileID = 1
	}
	if s.data.NextRuleID < 1 {
		s.data.NextRuleID = 1
	}
	if s.data.NextPolicyGroupID < 1 {
		s.data.NextPolicyGroupID = 1
	}
	if s.data.Groups == nil {
		s.data.Groups = []model.ProxyGroup{}
	}
	if s.data.Profiles == nil {
		s.data.Profiles = []model.ProxyProfile{}
	}
	if s.data.PolicyGroups == nil {
		s.data.PolicyGroups = []model.PolicyGroup{}
	}
	if !strings.EqualFold(strings.TrimSpace(s.data.Settings.Tailscale.DetourMode), "PROXY") {
		s.data.Settings.Tailscale.DetourMode = "DIRECT"
	} else {
		s.data.Settings.Tailscale.DetourMode = "PROXY"
	}
	for i := range s.data.PolicyGroups {
		if s.data.PolicyGroups[i].ID >= s.data.NextPolicyGroupID {
			s.data.NextPolicyGroupID = s.data.PolicyGroups[i].ID + 1
		}
		if s.data.PolicyGroups[i].MemberRefs == nil {
			s.data.PolicyGroups[i].MemberRefs = []string{}
		}
		if s.data.PolicyGroups[i].SourceGroupIds == nil {
			s.data.PolicyGroups[i].SourceGroupIds = []int64{}
		}
	}
	for i, g := range s.data.Groups {
		s.data.Groups[i].EditRevision = ""
		if g.ID >= s.data.NextGroupID {
			s.data.NextGroupID = g.ID + 1
		}
	}
	if len(s.data.Groups) > 0 {
		foundSel := false
		for _, g := range s.data.Groups {
			if g.ID == s.data.Settings.SelectedGroupId {
				foundSel = true
				break
			}
		}
		if !foundSel {
			s.data.Settings.SelectedGroupId = s.data.Groups[0].ID
		}
	} else {
		s.data.Settings.SelectedGroupId = 0
	}
	for _, p := range s.data.Profiles {
		if p.ID >= s.data.NextProfileID {
			s.data.NextProfileID = p.ID + 1
		}
	}
	for _, r := range s.data.Rules {
		if r.ID >= s.data.NextRuleID {
			s.data.NextRuleID = r.ID + 1
		}
	}
	// Guarantee unique positive rule IDs (e.g. after cross-platform sync or legacy backup import)
	// so DeleteRule(id) and SaveRule(id) can never affect unrelated rules.
	seenRuleIDs := make(map[int64]bool, len(s.data.Rules))
	for i := range s.data.Rules {
		id := s.data.Rules[i].ID
		if id <= 0 || seenRuleIDs[id] {
			s.data.Rules[i].ID = s.data.NextRuleID
			s.data.NextRuleID++
		}
		seenRuleIDs[s.data.Rules[i].ID] = true
	}
	if s.data.Rules == nil {
		s.data.Rules = []model.RoutingRule{}
	}
	if s.data.Settings.LightweightMode != "CORE" {
		s.data.Settings.LightweightMode = "TRAY"
	}
	if delay := s.data.Settings.LightweightDelaySec; delay < 1 || delay > 3600 {
		s.data.Settings.LightweightDelaySec = 60
	}
	if s.data.Settings.MixedPort < 1024 || s.data.Settings.MixedPort > 65535 {
		s.data.Settings.MixedPort = model.DefaultMixedPort()
	}
	// Older stores do not have controller settings. Never recover an
	// invalid or conflicting listener by enabling defaults or wiping saved secrets.
	external := &s.data.Settings.ExternalController
	// Keep ownership of a custom listener when normalization has to disable
	// the managed one. Otherwise a migrated LAN address or invalid secret
	// would silently switch credentials and reopen the overridden API.
	managedClash := external.Enabled || external.SuppressCustom
	managedNative := external.Native.Enabled || external.Native.SuppressCustom
	nativePort := external.Native.Port
	defaults := controller.Defaults()
	if normHost, err := controller.NormalizeHost(external.Host); err == nil {
		external.Host = normHost
	} else {
		external.Host = defaults.Host
		external.Enabled = false
	}
	if model.CheckLabController(*external) != nil {
		// Keep saved credentials and the independently configured native API.
		external.Enabled = false
	}
	if external.Port == 0 && external.Secret == "" && external.PanelURL == "" {
		external.Port = defaults.Port
		external.PanelURL = defaults.PanelURL
	} else if external.Port < 1024 || external.Port > 65535 {
		external.Port = defaults.Port
		external.Enabled = false
	}
	if external.Native.Port == 0 && external.Native.Secret == "" && !external.Native.Enabled {
		external.Native = defaults.Native
	} else if external.Native.Port < 1024 || external.Native.Port > 65535 {
		external.Native.Port = defaults.Native.Port
		external.Native.Enabled = false
	}
	clashOnly := *external
	clashOnly.Native = controller.NativeSettings{Port: defaults.Native.Port, Dashboard: true}
	if external.Enabled && clashOnly.Validate(s.data.Settings.MixedPort) != nil {
		external.Enabled = false
	}
	if external.Native.Enabled && external.Validate(s.data.Settings.MixedPort) != nil {
		external.Native.Enabled = false
	}
	external.SuppressCustom = managedClash && !external.Enabled
	// Native takeover only applies to the exact port originally configured.
	external.Native.SuppressCustom = managedNative && !external.Native.Enabled && external.Native.Port == nativePort
	if s.data.Settings.TunMtu < 1280 || s.data.Settings.TunMtu > 9000 {
		s.data.Settings.TunMtu = model.DefaultTunMTU()
	}
	if s.data.Settings.TunStack == "" {
		s.data.Settings.TunStack = "gvisor"
	}
	if s.data.Settings.RemoteDns == "" {
		s.data.Settings.RemoteDns = "https://1.1.1.1/dns-query"
	}
	if s.data.Settings.DirectDns == "" {
		s.data.Settings.DirectDns = "https://223.5.5.5/dns-query"
	}
	if s.data.Settings.UrlTestUrl == "" {
		s.data.Settings.UrlTestUrl = "https://www.google.com/generate_204"
	}
	if s.data.Settings.UrlTestConcurrency <= 0 {
		s.data.Settings.UrlTestConcurrency = 20
	}
	if s.data.Settings.PerAppEntries == nil {
		s.data.Settings.PerAppEntries = []model.PerAppEntry{}
	}
	if s.data.Settings.TunAppBundles == nil {
		s.data.Settings.TunAppBundles = []string{}
	}
	if !s.data.Settings.PerAppDualInit {
		if len(s.data.Settings.PerAppBypassEntries) == 0 && len(s.data.Settings.PerAppProxyEntries) == 0 && len(s.data.Settings.PerAppEntries) > 0 {
			if s.data.Settings.PerAppBypassMode {
				s.data.Settings.PerAppBypassEntries = append([]model.PerAppEntry(nil), s.data.Settings.PerAppEntries...)
			} else {
				s.data.Settings.PerAppProxyEntries = append([]model.PerAppEntry(nil), s.data.Settings.PerAppEntries...)
			}
		}
		if len(s.data.Settings.TunBypassBundles) == 0 && len(s.data.Settings.TunProxyBundles) == 0 && len(s.data.Settings.TunAppBundles) > 0 {
			if s.data.Settings.PerAppBypassMode {
				s.data.Settings.TunBypassBundles = append([]string(nil), s.data.Settings.TunAppBundles...)
			} else {
				s.data.Settings.TunProxyBundles = append([]string(nil), s.data.Settings.TunAppBundles...)
			}
		}
		s.data.Settings.PerAppDualInit = true
	}
	if s.data.Settings.PerAppBypassEntries == nil {
		s.data.Settings.PerAppBypassEntries = []model.PerAppEntry{}
	}
	if s.data.Settings.PerAppProxyEntries == nil {
		s.data.Settings.PerAppProxyEntries = []model.PerAppEntry{}
	}
	if s.data.Settings.TunBypassBundles == nil {
		s.data.Settings.TunBypassBundles = []string{}
	}
	if s.data.Settings.TunProxyBundles == nil {
		s.data.Settings.TunProxyBundles = []string{}
	}
	if s.data.Settings.WinBridgeBundles == nil {
		s.data.Settings.WinBridgeBundles = []string{}
	}
	if s.data.Settings.WinBridgeEntries == nil {
		s.data.Settings.WinBridgeEntries = []model.PerAppEntry{}
	}
	if s.data.Settings.OutboundMode == "" {
		s.data.Settings.OutboundMode = "RULE"
	}
	if s.data.Settings.Ipv6Mode == "" {
		s.data.Settings.Ipv6Mode = "ENABLE"
	}
	if s.data.Settings.RuleSetSource == "" {
		s.data.Settings.RuleSetSource = "JSDELIVR_FIRST"
	}
	if s.data.Settings.ProxyGridColumns < 1 || s.data.Settings.ProxyGridColumns > 4 {
		s.data.Settings.ProxyGridColumns = 3
	}
	if s.data.Settings.SyncProvider == "" {
		s.data.Settings.SyncProvider = "NONE"
	}
	if strings.TrimSpace(s.data.Settings.SyncFileName) == "" {
		s.data.Settings.SyncFileName = model.DefaultSyncFileName()
	}
	if s.data.Settings.ProxyViewMode != "POLICY" && s.data.Settings.ProxyViewMode != "NODES" {
		s.data.Settings.ProxyViewMode = "NODES"
		s.data.Settings.ProxyViewModeChosen = false
	}
	if s.data.Version < 1 {
		s.data.Version = 1
	}
	// Ensure built-in "default" RoutingProfile always exists and backfill legacy rules.
	hasDefaultRP := false
	rpIDs := make(map[string]struct{}, len(s.data.RoutingProfiles)+1)
	for i := range s.data.RoutingProfiles {
		s.data.RoutingProfiles[i].ID = strings.TrimSpace(s.data.RoutingProfiles[i].ID)
		if s.data.RoutingProfiles[i].ID == "" {
			continue
		}
		if !strings.EqualFold(s.data.RoutingProfiles[i].DefaultOutbound, "direct") {
			s.data.RoutingProfiles[i].DefaultOutbound = "proxy"
		} else {
			s.data.RoutingProfiles[i].DefaultOutbound = "direct"
		}
		if s.data.RoutingProfiles[i].ID == model.DefaultRoutingProfileID {
			hasDefaultRP = true
		}
		rpIDs[s.data.RoutingProfiles[i].ID] = struct{}{}
	}
	if !hasDefaultRP {
		s.data.RoutingProfiles = append([]model.RoutingProfile{{
			ID:              model.DefaultRoutingProfileID,
			Name:            "Default",
			DefaultOutbound: "proxy",
			OrderIndex:      0,
		}}, s.data.RoutingProfiles...)
		rpIDs[model.DefaultRoutingProfileID] = struct{}{}
	}
	for i := range s.data.Rules {
		if s.data.Rules[i].OriginGroupId == 0 && strings.TrimSpace(s.data.Rules[i].ProfileID) == "" {
			s.data.Rules[i].ProfileID = model.DefaultRoutingProfileID
		}
	}
	activeRP := strings.TrimSpace(s.data.Settings.ActiveRoutingProfileID)
	if activeRP == "" {
		s.data.Settings.ActiveRoutingProfileID = model.DefaultRoutingProfileID
	} else if _, ok := rpIDs[activeRP]; !ok {
		s.data.Settings.ActiveRoutingProfileID = model.DefaultRoutingProfileID
	}
}

// ErrStagedRevisionConflict is returned when a staged store view tries to commit after
// another concurrent configuration change has already committed to the live store.
var ErrStagedRevisionConflict = errors.New("configuration changed during staged validation; retry")

func sameProfileEndpoint(a, b model.ProxyProfile) bool {
	return a.GroupID == b.GroupID &&
		a.Protocol == b.Protocol &&
		strings.EqualFold(strings.TrimSpace(a.Config.Server), strings.TrimSpace(b.Config.Server)) &&
		a.Config.ServerPort == b.Config.ServerPort &&
		reflect.DeepEqual(a.Config, b.Config)
}

func profilesByID(profiles []model.ProxyProfile) map[int64]*model.ProxyProfile {
	index := make(map[int64]*model.ProxyProfile, len(profiles))
	for i := range profiles {
		index[profiles[i].ID] = &profiles[i]
	}
	return index
}

func copyLocalMeasurements(dst, src *model.ProxyProfile) {
	dst.TxBytes, dst.RxBytes = src.TxBytes, src.RxBytes
	dst.LatencyMs, dst.Measurement = src.LatencyMs, src.Measurement
}

// PrepareSubscription stages node replacement, reference remapping, groups
// and rules in one isolated view. No file is written until validation succeeds.
func (s *Store) PrepareSubscription() (*Store, func() error) {
	s.mu.RLock()
	revision := s.configRevision
	baseSnapshot := clonePersistedData(s.data)
	view := &Store{data: clonePersistedData(s.data), staged: true, stageRevision: revision, stageBase: &baseSnapshot}
	view.probeRuns = maps.Clone(s.probeRuns)
	s.mu.RUnlock()
	baseByID := profilesByID(baseSnapshot.Profiles)
	return view, func() error {
		next := clonePersistedData(view.data)
		s.mu.Lock()
		defer s.mu.Unlock()
		if revision != s.configRevision {
			return ErrStagedRevisionConflict
		}
		if err := view.ValidateRemovals(); err != nil {
			return err
		}
		// Measurements can change concurrently (live traffic or URLTest while CheckConfig/start runs).
		// Carry forward only concurrent deltas on matching surviving endpoints, never overwriting
		// synced metrics on a replaced endpoint reusing an ID or unmodified live counters.
		live := profilesByID(s.data.Profiles)
		for id, run := range view.cleanup {
			p := live[id]
			if p == nil || s.probeRuns[id] != run || p.Measurement.Run != run || p.Measurement.Reason != "timeout" || p.LatencyMs != 0 {
				return ErrStagedRevisionConflict
			}
		}
		var changed []int64
		for i := range next.Profiles {
			profile := &next.Profiles[i]
			source, moved := view.measurementSources[profile.ID]
			if moved || (view.replacing && view.measurementSources != nil) {
				// Accounting may have settled after validation. Copy the final
				// local values exactly once; leave unmatched remote rows intact.
				if prior := live[source]; moved && prior != nil {
					copyLocalMeasurements(profile, prior)
				}
				continue
			}
			base, hadBase := baseByID[profile.ID]
			current := live[profile.ID]
			if !hadBase || current == nil || !sameProfileEndpoint(*base, *profile) {
				if _, measured := s.probeRuns[profile.ID]; measured {
					changed = append(changed, profile.ID)
				}
				continue
			}
			if (current.LatencyMs != base.LatencyMs || current.Measurement != base.Measurement) && profile.LatencyMs == base.LatencyMs && profile.Measurement == base.Measurement {
				profile.LatencyMs, profile.Measurement = current.LatencyMs, current.Measurement
			}
			if txDelta := current.TxBytes - base.TxBytes; txDelta > 0 {
				profile.TxBytes += txDelta
			} else if current.TxBytes != base.TxBytes && profile.TxBytes == base.TxBytes {
				profile.TxBytes = current.TxBytes
			}
			if rxDelta := current.RxBytes - base.RxBytes; rxDelta > 0 {
				profile.RxBytes += rxDelta
			} else if current.RxBytes != base.RxBytes && profile.RxBytes == base.RxBytes {
				profile.RxBytes = current.RxBytes
			}
		}
		if err := view.reconcileMergedTraffic(&next, baseByID, live); err != nil {
			return err
		}
		before := s.data
		s.data = next
		if view.replacing {
			return s.commitReplacementLocked(before, view.measurementSources)
		}
		commit := s.commitLocked
		if view.checkRemovals {
			commit = s.commitPrunedLocked
		}
		if err := commit(before); err != nil {
			return err
		}
		for _, id := range changed {
			delete(s.probeRuns, id)
		}
		return nil
	}
}

// StageRevision is the immutable parent revision at PrepareSubscription time.
// A preview and a later commit must be staged against the same live revision.
func (s *Store) StageRevision() uint64 { return s.stageRevision }

// StageCurrent avoids disrupting a live core for a candidate already known
// to be stale. The commit closure still rechecks under the write lock.
func (s *Store) StageCurrent(view *Store) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return view != nil && view.staged && view.stageRevision == s.configRevision
}

func (s *Store) saveLocked() error {
	if err := s.writeStateLocked(); err != nil {
		return err
	}
	s.profileTrafficDirty = false
	s.profileCheckpointed = false
	return nil
}

func (s *Store) writeStateLocked() error {
	if s.staged {
		return nil
	}
	if runtime.GOOS == "darwin" {
		raw, err := json.Marshal(s.data)
		if err != nil {
			return err
		}
		defer clear(raw)
		return s.publishProtected(raw, false)
	}
	raw, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	var f *os.File
	setuid := os.Getuid() != os.Geteuid()
	if setuid {
		// Never truncate a preexisting temporary file or follow a symlink.
		// Transfer ownership only on a new private file. A macOS setuid
		// core writes on behalf of the desktop user who will reopen it.
		f, err = os.CreateTemp(filepath.Dir(s.filePath), ".hacbox-state-*")
	} else {
		f, err = os.OpenFile(s.filePath+".tmp", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	}
	if err != nil {
		return err
	}
	if _, err = f.Write(raw); err == nil && setuid {
		err = f.Chown(os.Getuid(), -1)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), s.filePath)
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return err
	}
	if s.onMutate != nil {
		s.onMutate()
	}
	return nil
}

func (s *Store) Settings() model.AppSettings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneSettings(s.data.Settings)
}

func cloneProxyProfile(in model.ProxyProfile) model.ProxyProfile {
	cp := in
	if in.Config.TransportHeaders != nil {
		cp.Config.TransportHeaders = make(map[string][]string, len(in.Config.TransportHeaders))
		for key, values := range in.Config.TransportHeaders {
			cp.Config.TransportHeaders[key] = append([]string(nil), values...)
		}
	}
	cp.Config.ServerDnsFallbacks = append([]string(nil), in.Config.ServerDnsFallbacks...)
	cp.Config.Alpn = append([]string(nil), in.Config.Alpn...)
	cp.Config.ServerPorts = append([]string(nil), in.Config.ServerPorts...)
	cp.Config.SshHostKey = append([]string(nil), in.Config.SshHostKey...)
	cp.Config.WgLocalAddresses = append([]string(nil), in.Config.WgLocalAddresses...)
	cp.Config.WgReserved = append([]int(nil), in.Config.WgReserved...)
	cp.Config.WgAllowedIPs = append([]string(nil), in.Config.WgAllowedIPs...)
	cp.Config.WgAdditionalPeers = append([]model.WireGuardPeer(nil), in.Config.WgAdditionalPeers...)
	for i, peer := range cp.Config.WgAdditionalPeers {
		cp.Config.WgAdditionalPeers[i].AllowedIPs = append([]string(nil), peer.AllowedIPs...)
		cp.Config.WgAdditionalPeers[i].Reserved = append([]int(nil), peer.Reserved...)
	}
	cp.Config.MasqueLocalAddresses = append([]string(nil), in.Config.MasqueLocalAddresses...)
	cp.Config.OvpnPeerFingerprints = append([]string(nil), in.Config.OvpnPeerFingerprints...)
	cp.Config.OvpnDataCiphers = append([]string(nil), in.Config.OvpnDataCiphers...)
	cp.Config.OvpnLocalAddresses = append([]string(nil), in.Config.OvpnLocalAddresses...)
	cp.Config.ChainHops = append([]string(nil), in.Config.ChainHops...)
	return cp
}

func cloneProxyProfiles(in []model.ProxyProfile) []model.ProxyProfile {
	if in == nil {
		return nil
	}
	out := make([]model.ProxyProfile, len(in))
	for i, p := range in {
		out[i] = cloneProxyProfile(p)
	}
	return out
}

func clonePolicyGroups(in []model.PolicyGroup) []model.PolicyGroup {
	out := slices.Clone(in)
	for i, g := range in {
		out[i].MemberRefs = slices.Clone(g.MemberRefs)
		out[i].SourceGroupIds = slices.Clone(g.SourceGroupIds)
	}
	return out
}

func clonePersistedData(in persistedData) persistedData {
	cp := in
	cp.SyncBases = maps.Clone(in.SyncBases)
	cp.AcceptedSubscriptions = maps.Clone(in.AcceptedSubscriptions)
	cp.Settings = cloneSettings(in.Settings)
	cp.Groups = append([]model.ProxyGroup(nil), in.Groups...)
	cp.Profiles = cloneProxyProfiles(in.Profiles)
	cp.Rules = append([]model.RoutingRule{}, in.Rules...)
	cp.PolicyGroups = clonePolicyGroups(in.PolicyGroups)
	if in.CustomRuleSets != nil {
		cp.CustomRuleSets = append([]model.RuleSetEntry(nil), in.CustomRuleSets...)
	}
	if in.RoutingProfiles != nil {
		cp.RoutingProfiles = append([]model.RoutingProfile(nil), in.RoutingProfiles...)
	}
	return cp
}

// commitLocked persists s.data and rolls back to prev atomically if disk write fails,
// preserving memory/disk/revision consistency across all store mutations.
func (s *Store) commitLocked(prev persistedData) error {
	if err := s.saveOrRollbackLocked(prev); err != nil {
		return err
	}
	// Flush, traffic counters and latency measurements do not edit configuration.
	s.configRevision++
	return nil
}

// Invalidate pre-restore probes only after the replacement is durable.
// A failed import must leave the current session usable.
func (s *Store) commitReplacementLocked(prev persistedData, sources map[int64]int64) error {
	if err := s.commitLocked(prev); err != nil {
		return err
	}
	s.probeRuns = nil
	if s.staged {
		s.replacing = true
		s.measurementSources = sources
	}
	return nil
}

func (s *Store) saveOrRollbackLocked(prev persistedData) error {
	if err := s.saveLocked(); err != nil {
		s.data = prev
		return err
	}
	return nil
}

func (s *Store) UpdateSettings(fn func(*model.AppSettings)) (model.AppSettings, error) {
	return s.updateSettings(nil, fn)
}

// A remote logout may finish after a new configuration was applied.
func (s *Store) ClearTailscaleCredentials(revision uint64) error {
	_, err := s.updateSettings(&revision, func(st *model.AppSettings) {
		st.Tailscale.AuthKey = ""
		st.Tailscale.ExitNode = ""
	})
	return err
}

func (s *Store) updateSettings(revision *uint64, fn func(*model.AppSettings)) (model.AppSettings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if revision != nil && *revision != s.configRevision {
		return model.AppSettings{}, ErrStagedRevisionConflict
	}
	prev := clonePersistedData(s.data)
	fn(&s.data.Settings)
	s.normalizeLocked()
	if err := s.commitLocked(prev); err != nil {
		return cloneSettings(s.data.Settings), err
	}
	return cloneSettings(s.data.Settings), nil
}

func cloneSettings(in model.AppSettings) model.AppSettings {
	cp := in
	cp.PerAppEntries = append([]model.PerAppEntry(nil), in.PerAppEntries...)
	cp.PerAppBypassEntries = append([]model.PerAppEntry(nil), in.PerAppBypassEntries...)
	cp.PerAppProxyEntries = append([]model.PerAppEntry(nil), in.PerAppProxyEntries...)
	cp.TunAppBundles = append([]string(nil), in.TunAppBundles...)
	cp.TunBypassBundles = append([]string(nil), in.TunBypassBundles...)
	cp.TunProxyBundles = append([]string(nil), in.TunProxyBundles...)
	cp.WinBridgeBundles = append([]string(nil), in.WinBridgeBundles...)
	cp.WinBridgeEntries = append([]model.PerAppEntry(nil), in.WinBridgeEntries...)
	if in.LastProfileByGroup != nil {
		cp.LastProfileByGroup = make(map[int64]int64, len(in.LastProfileByGroup))
		for k, v := range in.LastProfileByGroup {
			cp.LastProfileByGroup[k] = v
		}
	}
	return cp
}

func (s *Store) Groups() []model.ProxyGroup {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := append([]model.ProxyGroup(nil), s.data.Groups...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].OrderIndex != out[j].OrderIndex {
			return out[i].OrderIndex < out[j].OrderIndex
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (s *Store) GetGroup(id int64) (model.ProxyGroup, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, g := range s.data.Groups {
		if g.ID == id {
			return g, true
		}
	}
	return model.ProxyGroup{}, false
}

func (s *Store) CreateGroup(g model.ProxyGroup) (model.ProxyGroup, error) {
	g.EditRevision = ""
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	g.ID = s.data.NextGroupID
	s.data.NextGroupID++
	g.OrderIndex = len(s.data.Groups)
	s.data.Groups = append(s.data.Groups, g)
	if err := s.commitLocked(prev); err != nil {
		return model.ProxyGroup{}, err
	}
	return g, nil
}

func (s *Store) AcceptedSubscription(id int64) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data.AcceptedSubscriptions[id]
}

// StageSubscriptionApproval publishes consent only with the validated data.
func (s *Store) StageSubscriptionApproval(id int64, digest string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.staged {
		return errors.New("subscription approval requires a staged store")
	}
	if digest == "" {
		delete(s.data.AcceptedSubscriptions, id)
		return nil
	}
	if s.data.AcceptedSubscriptions == nil {
		s.data.AcceptedSubscriptions = make(map[int64]string)
	}
	s.data.AcceptedSubscriptions[id] = digest
	return nil
}

func (s *Store) updateGroup(g model.ProxyGroup, discard bool) (model.ProxyGroup, error) {
	g.EditRevision = ""
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Groups {
		if s.data.Groups[i].ID == g.ID {
			prevData := clonePersistedData(s.data)
			prev := s.data.Groups[i]
			if g.Type != prev.Type || g.SubscriptionUrl != prev.SubscriptionUrl || g.UserAgent != prev.UserAgent || g.ImportMode != prev.ImportMode {
				delete(s.data.AcceptedSubscriptions, g.ID)
			}
			if g.SubscriptionUrl != prev.SubscriptionUrl && g.Type == model.GroupSubscription {
				resetSourceMetadata(&g)
			}
			// Only a successful full import may replace the subscription's final target.
			g.DefaultOutbound = prev.DefaultOutbound
			downgradedFromFull := strings.EqualFold(prev.ImportMode, "FULL_CONFIG") &&
				!strings.EqualFold(g.ImportMode, "FULL_CONFIG")
			if downgradedFromFull {
				g.ImportMode = "NODES_ONLY"
				g.HostsJson = ""
				g.DefaultOutbound = ""
				s.suspendSubscriptionLocked(g.ID, discard)
			}
			s.data.Groups[i] = g
			if err := s.commitLocked(prevData); err != nil {
				return prev, err
			}
			return g, nil
		}
	}
	return model.ProxyGroup{}, errors.New("group not found")
}

func (s *Store) DeleteGroup(id int64) error {
	if id <= 0 {
		return errors.New("group not found")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	nextGroups := make([]model.ProxyGroup, 0, len(s.data.Groups))
	for _, g := range s.data.Groups {
		if g.ID != id {
			nextGroups = append(nextGroups, g)
		}
	}
	s.data.Groups = nextGroups
	delete(s.data.AcceptedSubscriptions, id)
	if len(nextGroups) == 0 {
		// A valid backup must contain at least one group.
		s.ensureTargetGroupLocked(0)
	}

	nextProfiles := make([]model.ProxyProfile, 0, len(s.data.Profiles))
	for _, p := range s.data.Profiles {
		if p.GroupID != id {
			nextProfiles = append(nextProfiles, p)
		}
	}
	s.data.Profiles = nextProfiles

	// Remove any FULL_CONFIG policy groups & routing rules owned by this deleted subscription.
	nextPGs := make([]model.PolicyGroup, 0, len(s.data.PolicyGroups))
	for _, pg := range s.data.PolicyGroups {
		if pg.OriginGroupId != id {
			nextPGs = append(nextPGs, pg)
		}
	}
	s.data.PolicyGroups = nextPGs

	nextRules := make([]model.RoutingRule, 0, len(s.data.Rules))
	for _, r := range s.data.Rules {
		if r.OriginGroupId != id {
			nextRules = append(nextRules, r)
		}
	}
	s.data.Rules = nextRules

	if s.data.Settings.LastProfileByGroup != nil {
		delete(s.data.Settings.LastProfileByGroup, id)
	}

	if !s.profileExistsLocked(s.data.Settings.SelectedProfileId) {
		s.data.Settings.SelectedProfileId = s.firstProfileIDLocked()
	}
	s.syncSelectedGroupToProfileLocked()
	return s.commitRemovalLocked(prev)
}

func (s *Store) ensureTargetGroupLocked(groupID int64) int64 {
	if groupID > 0 {
		for _, g := range s.data.Groups {
			if g.ID == groupID {
				return groupID
			}
		}
	}
	if len(s.data.Groups) > 0 {
		return s.data.Groups[0].ID
	}
	g := model.ProxyGroup{
		ID:         s.data.NextGroupID,
		Name:       "Default",
		Type:       model.GroupManual,
		OrderIndex: 0,
	}
	s.data.NextGroupID++
	s.data.Groups = append(s.data.Groups, g)
	return g.ID
}

// PruneEmptyDefaultGroup removes the initial empty manual "Default" placeholder once real groups exist.
func (s *Store) PruneEmptyDefaultGroup() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.data.Groups) <= 1 {
		return nil
	}
	changed := false
	nextGroups := make([]model.ProxyGroup, 0, len(s.data.Groups))
	for _, g := range s.data.Groups {
		if g.ID == 1 && g.Type == model.GroupManual && strings.EqualFold(g.Name, "Default") && s.countProfilesInGroupLocked(g.ID) == 0 {
			changed = true
			continue
		}
		nextGroups = append(nextGroups, g)
	}
	if !changed {
		return nil
	}
	prev := clonePersistedData(s.data)
	s.data.Groups = nextGroups
	if s.data.Settings.SelectedGroupId == 1 && len(s.data.Groups) > 0 {
		s.data.Settings.SelectedGroupId = s.data.Groups[0].ID
	}
	return s.commitRemovalLocked(prev)
}

func (s *Store) Profiles() []model.ProxyProfile {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := cloneProxyProfiles(s.data.Profiles)
	sort.Slice(out, func(i, j int) bool {
		if out[i].GroupID != out[j].GroupID {
			return out[i].GroupID < out[j].GroupID
		}
		if out[i].OrderIndex != out[j].OrderIndex {
			return out[i].OrderIndex < out[j].OrderIndex
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (s *Store) GetProfile(id int64) (model.ProxyProfile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.data.Profiles {
		if p.ID == id {
			return cloneProxyProfile(p), true
		}
	}
	return model.ProxyProfile{}, false
}

func (s *Store) SaveProfile(p model.ProxyProfile) (model.ProxyProfile, error) {
	if p.Config.Protocol == model.ProtocolCustom {
		if err := model.ValidateCustomJSON(p.Config.RawSingBoxJson); err != nil {
			return model.ProxyProfile{}, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	p.GroupID = s.ensureTargetGroupLocked(p.GroupID)
	changedEndpoint := false
	if p.ID <= 0 {
		p.TxBytes, p.RxBytes, p.Measurement = 0, 0, model.Measurement{}
		p.ID = s.data.NextProfileID
		s.data.NextProfileID++
		p.CreatedAt = model.NowMs()
		p.LatencyMs = -1
		p.OrderIndex = s.countProfilesInGroupLocked(p.GroupID)
		s.data.Profiles = append(s.data.Profiles, cloneProxyProfile(p))
		if s.data.Settings.SelectedProfileId <= 0 {
			s.data.Settings.SelectedProfileId = p.ID
			s.data.Settings.SelectedGroupId = p.GroupID
		}
	} else {
		updated := false
		for i := range s.data.Profiles {
			if s.data.Profiles[i].ID == p.ID {
				old := s.data.Profiles[i]
				p.CreatedAt, p.TxBytes, p.RxBytes, p.OrderIndex = old.CreatedAt, old.TxBytes, old.RxBytes, old.OrderIndex
				p.LatencyMs, p.Measurement = old.LatencyMs, old.Measurement
				if !sameProfileEndpoint(old, p) {
					changedEndpoint = true
					p.LatencyMs, p.Measurement = -1, model.Measurement{}
				}
				s.data.Profiles[i] = cloneProxyProfile(p)
				updated = true
				break
			}
		}
		if !updated {
			s.data = prev
			return model.ProxyProfile{}, errors.New("profile not found")
		}
	}
	if err := s.commitLocked(prev); err != nil {
		return model.ProxyProfile{}, err
	}
	if changedEndpoint {
		delete(s.probeRuns, p.ID)
	}
	return p, nil
}

func (s *Store) ReplaceGroupProfiles(groupID int64, profiles []model.ProxyProfile) ([]model.ProxyProfile, error) {
	added, _, err := s.ReplaceGroupProfilesWithRemap(groupID, profiles)
	return added, err
}

// ReplaceGroupProfilesWithRemap returns the verified old-to-new IDs for accounting.
// Policy references may follow a renamed or rotated node, but its measurements
// and history may only follow an unchanged endpoint and account.
func (s *Store) ReplaceGroupProfilesWithRemap(groupID int64, profiles []model.ProxyProfile) ([]model.ProxyProfile, map[int64]int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	var oldSelectedID int64
	oldSelectedWasInGroup := false
	for _, p := range s.data.Profiles {
		if p.ID == s.data.Settings.SelectedProfileId && p.GroupID == groupID {
			oldSelectedID = p.ID
			oldSelectedWasInGroup = true
			break
		}
	}

	kept := make([]model.ProxyProfile, 0, len(s.data.Profiles)+len(profiles))
	oldGroup := make([]model.ProxyProfile, 0)
	for _, p := range s.data.Profiles {
		if p.GroupID != groupID {
			kept = append(kept, p)
		} else {
			oldGroup = append(oldGroup, p)
		}
	}
	added := make([]model.ProxyProfile, 0, len(profiles))
	now := model.NowMs()
	for i, p := range profiles {
		p.ID = s.data.NextProfileID
		s.data.NextProfileID++
		p.GroupID = groupID
		p.OrderIndex = i
		p.CreatedAt = now
		p.LatencyMs = -1
		added = append(added, p)
		kept = append(kept, cloneProxyProfile(p))
	}
	s.data.Profiles = kept
	remap := BuildProfileIDRemap(oldGroup, added)
	moves := make(map[int64]int64, len(remap))
	if len(remap) > 0 {
		s.remapNodeRefsLocked(remap)
		previous := profilesByID(oldGroup)
		for old, next := range remap {
			i := int(next - added[0].ID)
			p, prior := &added[i], previous[old]
			if !sameSubscriptionEndpoint(*prior, *p) {
				continue
			}
			moves[old] = next
			copyLocalMeasurements(p, prior)
			copyLocalMeasurements(&s.data.Profiles[len(kept)-len(added)+i], prior)
		}
	}
	// A policy may follow a provider's rotating display name. A dormant
	// last-used node must not silently pin an unrelated new endpoint.
	// syncSelectedGroupToProfileLocked records the actual active choice below.
	remembered := s.data.Settings.LastProfileByGroup
	if oldID, ok := remembered[groupID]; ok {
		delete(remembered, groupID)
		if next := remap[oldID]; !oldSelectedWasInGroup && next > 0 && rememberedEndpointMatches(oldGroup, added, oldID, next) {
			remembered[groupID] = next
		}
	}
	if oldSelectedWasInGroup {
		if matchedNewID := remap[oldSelectedID]; matchedNewID > 0 {
			s.data.Settings.SelectedProfileId = matchedNewID
		} else if len(added) > 0 {
			chosen, _ := PickDefaultProfile(added, 0)
			s.data.Settings.SelectedProfileId = chosen.ID
		} else {
			s.data.Settings.SelectedProfileId = s.firstProfileIDLocked()
		}
	} else if s.data.Settings.SelectedProfileId <= 0 && len(added) > 0 {
		chosen, _ := PickDefaultProfile(added, 0)
		s.data.Settings.SelectedProfileId = chosen.ID
		s.data.Settings.SelectedGroupId = groupID
	}
	s.syncSelectedGroupToProfileLocked()
	if err := s.commitRemovalLocked(prev); err != nil {
		return nil, nil, err
	}
	if s.staged && len(moves) > 0 {
		if s.measurementSources == nil {
			s.measurementSources = make(map[int64]int64, len(moves))
		}
		for old, next := range moves {
			s.measurementSources[next] = old
		}
	}
	return added, moves, nil
}

func sameSubscriptionEndpoint(old, next model.ProxyProfile) bool {
	a, b := old.Config, next.Config
	if old.Protocol != next.Protocol || strings.TrimSpace(a.Server) == "" || a.ServerPort <= 0 ||
		!compatibleProvenance(a.SourceProvider, b.SourceProvider) ||
		len(a.ChainHops) != 0 || a.DetourRef != "" || len(b.ChainHops) != 0 || b.DetourRef != "" {
		return false
	}
	// The feed's display labels can change independently of the endpoint.
	a.SourceName, b.SourceName = "", ""
	a.SourceProvider, b.SourceProvider = "", ""
	return reflect.DeepEqual(a, b)
}

func profileCredFingerprint(c model.ProxyConfig) string {
	parts := []string{
		strings.TrimSpace(c.UUID),
		strings.TrimSpace(c.Password),
		strings.TrimSpace(c.Username),
		strings.TrimSpace(c.WgPeerPublicKey),
		strings.TrimSpace(c.RealmId),
		strings.TrimSpace(c.Sni),
		strings.TrimSpace(c.TransportHost),
		strings.TrimSpace(c.TransportPath),
		strings.TrimSpace(c.Method),
		strings.TrimSpace(c.VlessEncryption),
		strings.TrimSpace(c.OcAuthGroup),
	}
	return strings.Join(parts, "\x00")
}

func compatibleProvenance(a, b string) bool {
	return a == "" || b == "" || a == b
}

// BuildProfileIDRemap matches deleted subscription profile IDs to their newly inserted
// replacements so active selection, CHAIN hops, per-node detourRef, policy-group selections,
// and routing rules survive refreshes without shifting across providers or accounts.
func BuildProfileIDRemap(oldList, newList []model.ProxyProfile) map[int64]int64 {
	return remapProfiles(oldList, newList, matchFull, matchSourceEndpoint, matchProviderAccount, matchSource, matchAccount, matchName, matchAddress)
}

func remapProfiles(oldList, newList []model.ProxyProfile, tiers ...matchTier) map[int64]int64 {
	if len(oldList) == 0 || len(newList) == 0 {
		return nil
	}
	previous, incoming := matchProfiles(oldList), matchProfiles(newList)
	remap := make(map[int64]int64, len(previous))

	// Lock exact identities before falling back to provenance, display name
	// or a rotated endpoint. Rebuild the index from unmatched rows each pass.
	for _, tier := range tiers {
		if len(remap) == len(previous) || len(remap) == len(incoming) {
			break
		}
		type bucket struct {
			prior int
			next  []*matchProfile
		}
		index := make(map[profileKey]*bucket, len(previous)-len(remap))
		for i := range previous {
			p := &previous[i]
			if k, ok := p.key(tier); ok {
				if index[k] == nil {
					index[k] = &bucket{}
				}
				index[k].prior++
			}
		}
		for i := range incoming {
			p := &incoming[i]
			if k, ok := p.key(tier); ok {
				if b := index[k]; b != nil {
					b.next = append(b.next, p)
				}
			}
		}
		for i := range previous {
			old := &previous[i]
			k, ok := old.key(tier)
			if !ok {
				continue
			}
			b := index[k]
			if len(b.next) == 0 {
				continue
			}
			var hit *matchProfile
			if tier == matchFull || tier == matchSourceEndpoint {
				// Exact duplicates retain subscription order, one to one.
				hit, b.next = b.next[0], b.next[1:]
			} else {
				hit = old.unique(tier, b.next, b.prior)
			}
			if hit != nil {
				remap[old.id] = hit.id
				old.used, hit.used = true, true
			}
		}
	}
	return remap
}

// Index only fields used by selection remapping. A full ProxyProfile can
// include large protocol settings, chains and transport headers.
type profileKey struct {
	provider, source, name, protocol, host, account string
	port                                            int
}

type matchProfile struct {
	id   int64
	used bool
	profileKey
}

type matchTier uint8

const (
	matchFull matchTier = iota
	matchSourceEndpoint
	matchProviderAccount
	matchSource
	matchAccount
	matchName
	matchAddress
)

func matchProfiles(profiles []model.ProxyProfile) []matchProfile {
	out := make([]matchProfile, len(profiles))
	for i := range profiles {
		p := &profiles[i]
		proto := strings.TrimSpace(string(p.Protocol))
		if proto == "" {
			proto = strings.TrimSpace(string(p.Config.Protocol))
		}
		out[i] = matchProfile{id: p.ID, profileKey: profileKey{
			provider: strings.TrimSpace(p.Config.SourceProvider), source: strings.TrimSpace(p.Config.SourceName),
			name: strings.TrimSpace(p.Name), protocol: strings.ToUpper(proto),
			host: strings.ToLower(strings.TrimSpace(p.Config.Server)), port: p.Config.ServerPort,
			account: profileCredFingerprint(p.Config),
		}}
	}
	return out
}

func (p *matchProfile) key(tier matchTier) (profileKey, bool) {
	k := p.profileKey
	if p.used {
		return profileKey{}, false
	}
	switch tier {
	case matchFull:
		return k, true
	case matchSource:
		return profileKey{provider: k.provider, source: k.source}, k.provider != "" && k.source != ""
	case matchName:
		return profileKey{provider: k.provider, name: k.name}, k.name != ""
	case matchSourceEndpoint:
		if k.provider == "" && k.source == "" {
			return profileKey{}, false
		}
		k.name = ""
	case matchProviderAccount:
		k.source, k.name = "", ""
	case matchAccount, matchAddress:
		k.source, k.name, k.provider = "", "", ""
		if tier == matchAddress {
			k.account = ""
		}
	}
	return k, k.host != "" && k.port > 0
}

// Legacy profiles can lack provider metadata. Never cross two named providers.
// On a shared account, a matching name may resolve an otherwise ambiguous set.
func (p *matchProfile) unique(tier matchTier, options []*matchProfile, prior int) *matchProfile {
	var only, named *matchProfile
	matches := 0
	for _, c := range options {
		if c.used || !compatibleProvenance(p.provider, c.provider) {
			continue
		}
		only = c
		matches++
		if named == nil && (p.name == c.name || p.source != "" && p.source == c.source) {
			named = c
		}
		if matches > 1 {
			if tier != matchProviderAccount && tier != matchAccount {
				return nil
			}
			if named != nil {
				return named
			}
		}
	}
	if matches == 1 && prior == 1 {
		return only
	}
	return nil
}

func (s *Store) remapNodeRefsLocked(remap map[int64]int64) {
	visitTargets(&s.data, func(_ int64, _ string, _ int64, ref string) string {
		next, _ := remapNodeRefString(ref, remap)
		return next
	})
}

func rememberedEndpointMatches(old, added []model.ProxyProfile, id, next int64) bool {
	for _, before := range old {
		if before.ID != id {
			continue
		}
		for _, after := range added {
			if after.ID != next {
				continue
			}
			if strings.TrimSpace(before.Config.Server) == "" || before.Config.ServerPort <= 0 {
				return sameProfileEndpoint(before, after)
			}
			return before.Protocol == after.Protocol &&
				strings.EqualFold(strings.TrimSpace(before.Config.Server), strings.TrimSpace(after.Config.Server)) &&
				before.Config.ServerPort == after.Config.ServerPort &&
				compatibleProvenance(before.Config.SourceProvider, after.Config.SourceProvider) &&
				profileCredFingerprint(before.Config) == profileCredFingerprint(after.Config)
		}
	}
	return false
}

func (s *Store) AddProfiles(groupID int64, profiles []model.ProxyProfile) ([]model.ProxyProfile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	groupID = s.ensureTargetGroupLocked(groupID)
	baseOrder := s.countProfilesInGroupLocked(groupID)
	now := model.NowMs()
	added := make([]model.ProxyProfile, 0, len(profiles))
	for i, p := range profiles {
		p.ID = s.data.NextProfileID
		s.data.NextProfileID++
		p.GroupID = groupID
		p.OrderIndex = baseOrder + i
		p.CreatedAt = now
		p.LatencyMs = -1
		s.data.Profiles = append(s.data.Profiles, cloneProxyProfile(p))
		added = append(added, p)
	}
	if s.data.Settings.SelectedProfileId <= 0 && len(added) > 0 {
		chosen, _ := PickDefaultProfile(added, 0)
		s.data.Settings.SelectedProfileId = chosen.ID
		s.data.Settings.SelectedGroupId = groupID
	}
	s.syncSelectedGroupToProfileLocked()
	if err := s.commitLocked(prev); err != nil {
		return nil, err
	}
	return added, nil
}

func (s *Store) DeleteProfile(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	next := s.data.Profiles[:0]
	for _, p := range s.data.Profiles {
		if p.ID != id {
			next = append(next, p)
		}
	}
	s.data.Profiles = next
	if s.data.Settings.SelectedProfileId == id {
		s.data.Settings.SelectedProfileId = s.firstProfileIDLocked()
	}
	s.syncSelectedGroupToProfileLocked()
	return s.commitRemovalLocked(prev)
}

func (s *Store) UpdateProfileLatency(id int64, latencyMs int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Profiles {
		if s.data.Profiles[i].ID == id {
			s.data.Profiles[i].LatencyMs = latencyMs
			s.data.Profiles[i].Measurement = model.Measurement{}
			delete(s.probeRuns, id)
			return s.saveLocked()
		}
	}
	return nil
}

// SetProfileLatencyMemory updates a profile's latency in memory without triggering
// an immediate synchronous disk fsync; callers running batch/group tests call Flush() once at the end.
func (s *Store) SetProfileLatencyMemory(id int64, latencyMs int) {
	s.mu.Lock()
	changed := false
	for i := range s.data.Profiles {
		if s.data.Profiles[i].ID == id {
			s.data.Profiles[i].LatencyMs = latencyMs
			s.data.Profiles[i].Measurement = model.Measurement{}
			delete(s.probeRuns, id)
			changed = true
			break
		}
	}
	if changed && s.onMutate != nil {
		s.onMutate()
	}
	s.mu.Unlock()
}

// Flush persists the current in-memory store state to disk atomically once.
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

func (s *Store) ClearGroupLatencies(groupID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	var cleared []int64
	for i := range s.data.Profiles {
		if groupID <= 0 || s.data.Profiles[i].GroupID == groupID {
			s.data.Profiles[i].LatencyMs = -1
			s.data.Profiles[i].Measurement = model.Measurement{}
			cleared = append(cleared, s.data.Profiles[i].ID)
		}
	}
	if err := s.saveOrRollbackLocked(prev); err != nil {
		return err
	}
	// The same lock guards RecordProbe. A failed save leaves both the old
	// results and the previous run owners intact.
	for _, id := range cleared {
		delete(s.probeRuns, id)
	}
	return nil
}

func (s *Store) DeleteTimedOutProfiles(groupID int64, ids []int64, run string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// A zero scope is allowed only for a staged, explicitly scoped all-groups preview.
	if groupID < 0 || (groupID == 0 && !s.staged) || len(ids) == 0 || run == "" {
		return 0, errors.New("profile_no_timeouts")
	}
	selected := make(map[int64]string, len(ids))
	for _, id := range ids {
		selected[id] = run
	}
	kept := make([]model.ProxyProfile, 0, len(s.data.Profiles))
	removed := 0
	for _, p := range s.data.Profiles {
		if _, ok := selected[p.ID]; !ok {
			kept = append(kept, p)
			continue
		}
		if (groupID > 0 && p.GroupID != groupID) || p.LatencyMs != 0 || p.Measurement.Reason != "timeout" || p.Measurement.Run != run || s.probeRuns[p.ID] != run {
			return 0, ErrStagedRevisionConflict
		}
		removed++
	}
	if removed != len(ids) {
		return 0, ErrStagedRevisionConflict
	}
	prev := clonePersistedData(s.data)
	if s.staged {
		s.cleanup = selected
	}
	s.data.Profiles = kept

	if !s.profileExistsLocked(s.data.Settings.SelectedProfileId) {
		s.data.Settings.SelectedProfileId = s.firstProfileIDLocked()
	}
	s.syncSelectedGroupToProfileLocked()
	if err := s.commitRemovalLocked(prev); err != nil {
		return 0, err
	}
	return removed, nil
}

// ProfileConfigFingerprint returns a canonical string representing a node's effective
// connection configuration, ignoring display name, latency, traffic, and subscription provenance.
func ProfileConfigFingerprint(c model.ProxyConfig) string {
	norm := c
	norm.SourceProvider = ""
	norm.SourceName = ""
	server := strings.TrimSpace(norm.Server)
	if strings.HasPrefix(server, "[") && strings.HasSuffix(server, "]") && len(server) > 2 {
		server = server[1 : len(server)-1]
	}
	norm.Server = strings.ToLower(server)
	norm.Method = strings.ToLower(strings.TrimSpace(norm.Method))
	norm.Security = strings.ToLower(strings.TrimSpace(norm.Security))
	norm.PacketEncoding = strings.ToLower(strings.TrimSpace(norm.PacketEncoding))
	norm.Transport = strings.ToLower(strings.TrimSpace(norm.Transport))
	if norm.Transport == "" {
		norm.Transport = "tcp"
	}
	norm.Sni = strings.ToLower(strings.TrimSpace(norm.Sni))
	norm.TransportHost = strings.ToLower(strings.TrimSpace(norm.TransportHost))
	norm.UtlsFingerprint = strings.ToLower(strings.TrimSpace(norm.UtlsFingerprint))
	norm.CongestionControl = strings.ToLower(strings.TrimSpace(norm.CongestionControl))
	norm.UdpRelayMode = strings.ToLower(strings.TrimSpace(norm.UdpRelayMode))
	if len(norm.TransportHeaders) == 0 {
		norm.TransportHeaders = nil
	}
	if len(norm.WgAmnezia) == 0 {
		norm.WgAmnezia = nil
	}
	if len(norm.RealmStun) == 0 {
		norm.RealmStun = nil
	}
	if len(norm.Alpn) == 0 {
		norm.Alpn = nil
	}
	if len(norm.ServerPorts) == 0 {
		norm.ServerPorts = nil
	}
	if len(norm.SshHostKey) == 0 {
		norm.SshHostKey = nil
	}
	if len(norm.WgLocalAddresses) == 0 {
		norm.WgLocalAddresses = nil
	}
	if len(norm.WgReserved) == 0 {
		norm.WgReserved = nil
	}
	if len(norm.MasqueLocalAddresses) == 0 {
		norm.MasqueLocalAddresses = nil
	}
	if len(norm.OvpnPeerFingerprints) == 0 {
		norm.OvpnPeerFingerprints = nil
	}
	if len(norm.OvpnDataCiphers) == 0 {
		norm.OvpnDataCiphers = nil
	}
	if len(norm.OvpnLocalAddresses) == 0 {
		norm.OvpnLocalAddresses = nil
	}
	if len(norm.ServerDnsFallbacks) == 0 {
		norm.ServerDnsFallbacks = nil
	}
	if len(norm.ChainHops) == 0 {
		norm.ChainHops = nil
	}
	if raw := strings.TrimSpace(norm.RawSingBoxJson); raw != "" {
		var parsed any
		if err := json.Unmarshal([]byte(raw), &parsed); err == nil {
			if canonical, err := json.Marshal(parsed); err == nil {
				norm.RawSingBoxJson = string(canonical)
			} else {
				norm.RawSingBoxJson = raw
			}
		} else {
			norm.RawSingBoxJson = raw
		}
	}
	raw, _ := json.Marshal(norm)
	return string(raw)
}

func dedupCandidateBetter(a, b model.ProxyProfile, selectedID int64) bool {
	aSel := a.ID == selectedID
	bSel := b.ID == selectedID
	if aSel != bSel {
		return aSel
	}
	aPos := a.LatencyMs > 0
	bPos := b.LatencyMs > 0
	if aPos != bPos {
		return aPos
	}
	if aPos && bPos && a.LatencyMs != b.LatencyMs {
		return a.LatencyMs < b.LatencyMs
	}
	aTimedOut := a.LatencyMs == 0
	bTimedOut := b.LatencyMs == 0
	if aTimedOut != bTimedOut {
		return !aTimedOut
	}
	if a.OrderIndex != b.OrderIndex {
		return a.OrderIndex < b.OrderIndex
	}
	return a.ID < b.ID
}

func portableNodeID(raw string) (int64, bool) {
	v := strings.TrimSpace(raw)
	if !(strings.HasPrefix(v, "node:") || strings.HasPrefix(v, "node_")) {
		return 0, false
	}
	n, err := strconv.ParseInt(v[5:], 10, 64)
	return n, err == nil && n > 0
}

func remapNodeRefString(raw string, remapped map[int64]int64) (string, bool) {
	id, ok := portableNodeID(raw)
	if !ok {
		return raw, false
	}
	nextID, ok := remapped[id]
	if !ok || nextID == id {
		return raw, false
	}
	return fmt.Sprintf("node:%d", nextID), true
}

func evaluateDynamicFilterSignatures(
	profiles []model.ProxyProfile,
	policyGroups []model.PolicyGroup,
	overrideJSON string,
) map[int64]string {
	pgInputs := make([]topology.PolicyGroupInput, 0, len(policyGroups))
	for _, pg := range policyGroups {
		pgInputs = append(pgInputs, topology.PolicyGroupInput{
			Tag:             pg.Tag,
			Type:            pg.Type,
			MemberRefs:      append([]string(nil), pg.MemberRefs...),
			SourceGroupIds:  append([]int64(nil), pg.SourceGroupIds...),
			IncludeAllNodes: pg.IncludeAllNodes,
			IncludeRegex:    pg.IncludeRegex,
			ExcludeRegex:    pg.ExcludeRegex,
			OriginGroupID:   pg.OriginGroupId,
		})
	}
	if strings.TrimSpace(overrideJSON) != "" {
		var ov override.Config
		if json.Unmarshal([]byte(overrideJSON), &ov) == nil && ov.Enabled {
			pgInputs = override.ApplyToPolicyGroups(pgInputs, ov)
		}
	}
	profInputs := make([]topology.DynamicFilterProfileInput, 0, len(profiles))
	for _, p := range profiles {
		profInputs = append(profInputs, topology.DynamicFilterProfileInput{
			ID:         p.ID,
			GroupID:    p.GroupID,
			Name:       p.Name,
			SourceName: p.Config.SourceName,
		})
	}
	return topology.EvaluateDynamicFilterSignatures(topology.DynamicFilterSignatureRequest{
		Profiles:     profInputs,
		PolicyGroups: pgInputs,
	}).Signatures
}

// DeduplicateProfiles removes profiles with identical effective connection configuration
// within groupID (or within each group independently when groupID <= 0), preserving the
// best representative (active selection > fastest positive latency > untested > earliest),
// keeping candidates whose names evaluate differently under regex-filtered dynamic policy
// groups, and remapping references in settings, overrideJson.appendNodeGroups, policy groups,
// routing rules, and chained nodes.
func (s *Store) DeduplicateProfiles(groupID int64) (int, map[int64]int64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	protectedIDs := override.UnparseableOverrideProtectedNodeIDs(s.data.Settings.OverrideJson)
	dynSigs := evaluateDynamicFilterSignatures(s.data.Profiles, s.data.PolicyGroups, s.data.Settings.OverrideJson)

	type bucketKey struct {
		groupID int64
		fp      string
		dynSig  string
	}
	buckets := make(map[bucketKey][]int)
	for i, p := range s.data.Profiles {
		if groupID > 0 && p.GroupID != groupID {
			continue
		}
		if protectedIDs[p.ID] {
			continue
		}
		k := bucketKey{
			groupID: p.GroupID,
			fp:      ProfileConfigFingerprint(p.Config),
			dynSig:  dynSigs[p.ID],
		}
		buckets[k] = append(buckets[k], i)
	}

	selectedID := s.data.Settings.SelectedProfileId
	remapped := make(map[int64]int64)
	removedSet := make(map[int64]bool)

	for _, indices := range buckets {
		if len(indices) <= 1 {
			continue
		}
		bestIdx := indices[0]
		for _, idx := range indices[1:] {
			if dedupCandidateBetter(s.data.Profiles[idx], s.data.Profiles[bestIdx], selectedID) {
				bestIdx = idx
			}
		}
		keepID := s.data.Profiles[bestIdx].ID
		for _, idx := range indices {
			if idx == bestIdx {
				continue
			}
			dup := s.data.Profiles[idx]
			remapped[dup.ID] = keepID
			removedSet[dup.ID] = true
			s.data.Profiles[bestIdx].TxBytes += dup.TxBytes
			s.data.Profiles[bestIdx].RxBytes += dup.RxBytes
		}
	}

	if len(removedSet) == 0 {
		return 0, nil, false, nil
	}

	kept := make([]model.ProxyProfile, 0, len(s.data.Profiles)-len(removedSet))
	for _, p := range s.data.Profiles {
		if removedSet[p.ID] {
			continue
		}
		kept = append(kept, p)
	}
	s.data.Profiles = kept

	changedRuntime := false
	if nextID, ok := remapped[s.data.Settings.SelectedProfileId]; ok {
		s.data.Settings.SelectedProfileId = nextID
		changedRuntime = true
	}
	for gid, pid := range s.data.Settings.LastProfileByGroup {
		if nextID, ok := remapped[pid]; ok {
			s.data.Settings.LastProfileByGroup[gid] = nextID
		}
	}
	for i := range s.data.PolicyGroups {
		pg := &s.data.PolicyGroups[i]
		if nextSel, changed := remapNodeRefString(pg.Selected, remapped); changed {
			pg.Selected = nextSel
			changedRuntime = true
		}
		if len(pg.MemberRefs) > 0 {
			seen := make(map[string]bool, len(pg.MemberRefs))
			nextRefs := make([]string, 0, len(pg.MemberRefs))
			refsChanged := false
			for _, ref := range pg.MemberRefs {
				if nextRef, changed := remapNodeRefString(ref, remapped); changed {
					ref = nextRef
					refsChanged = true
				}
				if !seen[ref] {
					seen[ref] = true
					nextRefs = append(nextRefs, ref)
				} else {
					refsChanged = true
				}
			}
			if refsChanged {
				pg.MemberRefs = nextRefs
				changedRuntime = true
			}
		}
	}
	for i := range s.data.Groups {
		if ref, changed := remapNodeRefString(s.data.Groups[i].DefaultOutbound, remapped); changed {
			s.data.Groups[i].DefaultOutbound = ref
			changedRuntime = true
		}
	}
	for i := range s.data.Rules {
		if nextOb, changed := remapNodeRefString(s.data.Rules[i].Outbound, remapped); changed {
			s.data.Rules[i].Outbound = nextOb
			changedRuntime = true
		}
	}
	for i := range s.data.Profiles {
		p := &s.data.Profiles[i]
		if nextDetour, changed := remapNodeRefString(p.Config.DetourRef, remapped); changed {
			p.Config.DetourRef = nextDetour
			changedRuntime = true
		}
		if len(p.Config.ChainHops) > 0 {
			for j, hop := range p.Config.ChainHops {
				if nextHop, changed := remapNodeRefString(hop, remapped); changed {
					p.Config.ChainHops[j] = nextHop
					changedRuntime = true
				}
			}
		}
	}

	if nextOverride, ovChanged := override.RemapAppendNodeGroupRefs(s.data.Settings.OverrideJson, remapped); ovChanged {
		s.data.Settings.OverrideJson = nextOverride
		changedRuntime = true
	}

	if !s.profileExistsLocked(s.data.Settings.SelectedProfileId) {
		s.data.Settings.SelectedProfileId = s.firstProfileIDLocked()
		changedRuntime = true
	}
	s.syncSelectedGroupToProfileLocked()
	if err := s.commitRemovalLocked(prev); err != nil {
		return 0, nil, false, err
	}
	if s.staged {
		s.mergedProfiles = maps.Clone(remapped)
	}
	return len(removedSet), remapped, changedRuntime, nil
}

func isLikelyInfoNode(p model.ProxyProfile) bool {
	lower := strings.ToLower(strings.TrimSpace(p.Name))
	for _, kw := range []string{
		"剩余流量", "过期时间", "套餐到期", "到期时间", "距离下次重置",
		"官网", "最新地址", "备用地址", "防失联", "客服", "续费", "公告",
		"traffic", "expire", "remaining", "reset day", "official",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// PickDefaultProfile mirrors Android HacBoxRepository.pickDefaultProfile 1:1:
// 1. Remembered last-selected node in this group (if still present)
// 2. Fastest tested healthy (non-info) node (latencyMs > 0)
// 3. First non-info, non-timed-out (latencyMs != 0) node
// 4. First non-info node, falling back to profiles[0]
func PickDefaultProfile(profiles []model.ProxyProfile, preferredID int64) (model.ProxyProfile, bool) {
	if len(profiles) == 0 {
		return model.ProxyProfile{}, false
	}
	if preferredID > 0 {
		for _, p := range profiles {
			if p.ID == preferredID {
				return p, true
			}
		}
	}
	// Keep incompatible rows available for inspection without automatically
	// selecting one on first import. An explicit remembered choice wins above.
	selectable := make([]model.ProxyProfile, 0, len(profiles))
	for _, p := range profiles {
		if topology.CompatibilityError(p.Config) == nil {
			selectable = append(selectable, p)
		}
	}
	if len(selectable) > 0 {
		profiles = selectable
	}
	realNodes := make([]model.ProxyProfile, 0, len(profiles))
	for _, p := range profiles {
		if !isLikelyInfoNode(p) {
			realNodes = append(realNodes, p)
		}
	}
	if len(realNodes) == 0 {
		realNodes = profiles
	}

	var fastest *model.ProxyProfile
	for i := range realNodes {
		p := &realNodes[i]
		if p.LatencyMs > 0 && (fastest == nil || p.LatencyMs < fastest.LatencyMs) {
			fastest = p
		}
	}
	if fastest != nil {
		return *fastest, true
	}
	for _, p := range realNodes {
		if p.LatencyMs != 0 {
			return p, true
		}
	}
	return realNodes[0], true
}

func (s *Store) syncSelectedGroupToProfileLocked() {
	if s.data.Settings.SelectedProfileId > 0 {
		for _, p := range s.data.Profiles {
			if p.ID == s.data.Settings.SelectedProfileId {
				s.data.Settings.SelectedGroupId = p.GroupID
				if s.data.Settings.LastProfileByGroup == nil {
					s.data.Settings.LastProfileByGroup = map[int64]int64{}
				}
				s.data.Settings.LastProfileByGroup[p.GroupID] = p.ID
				return
			}
		}
	}
	if len(s.data.Groups) > 0 {
		found := false
		for _, g := range s.data.Groups {
			if g.ID == s.data.Settings.SelectedGroupId {
				found = true
				break
			}
		}
		if !found {
			s.data.Settings.SelectedGroupId = s.data.Groups[0].ID
		}
	} else {
		s.data.Settings.SelectedGroupId = 0
	}
}

// ActivateGroup mirrors Android CoreController.activateGroup 1:1.
func (s *Store) ActivateGroup(groupID int64) (chosen model.ProxyProfile, outboundChanged bool, found bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inGroup := make([]model.ProxyProfile, 0)
	for _, p := range s.data.Profiles {
		if p.GroupID == groupID {
			inGroup = append(inGroup, p)
		}
	}
	if len(inGroup) == 0 {
		return model.ProxyProfile{}, false, false, nil
	}
	var preferred int64
	if s.data.Settings.LastProfileByGroup != nil {
		preferred = s.data.Settings.LastProfileByGroup[groupID]
	}
	chosen, ok := PickDefaultProfile(inGroup, preferred)
	if !ok {
		return model.ProxyProfile{}, false, false, nil
	}
	prev := clonePersistedData(s.data)
	outboundChanged = s.data.Settings.SelectedProfileId != chosen.ID || s.data.Settings.SelectedGroupId != groupID
	s.data.Settings.SelectedProfileId = chosen.ID
	s.data.Settings.SelectedGroupId = groupID
	if s.data.Settings.LastProfileByGroup == nil {
		s.data.Settings.LastProfileByGroup = map[int64]int64{}
	}
	s.data.Settings.LastProfileByGroup[groupID] = chosen.ID
	if err = s.commitLocked(prev); err != nil {
		return chosen, false, true, err
	}
	return chosen, outboundChanged, true, nil
}

func (s *Store) AddProfileTraffic(id int64, txDelta, rxDelta int64) error {
	if id <= 0 || (txDelta <= 0 && rxDelta <= 0) {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.data.Profiles {
		if s.data.Profiles[i].ID == id {
			oldTx := s.data.Profiles[i].TxBytes
			oldRx := s.data.Profiles[i].RxBytes
			s.data.Profiles[i].TxBytes += txDelta
			s.data.Profiles[i].RxBytes += rxDelta
			if err := s.saveLocked(); err != nil {
				s.data.Profiles[i].TxBytes = oldTx
				s.data.Profiles[i].RxBytes = oldRx
				return err
			}
			return nil
		}
	}
	return nil
}

func (s *Store) SnapshotProfileTraffic() map[int64][2]int64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.profileTrafficLocked()
}

func (s *Store) profileTrafficLocked() map[int64][2]int64 {
	snap := make(map[int64][2]int64, len(s.data.Profiles))
	for i := range s.data.Profiles {
		p := &s.data.Profiles[i]
		if p.TxBytes != 0 || p.RxBytes != 0 {
			snap[p.ID] = [2]int64{p.TxBytes, p.RxBytes}
		}
	}
	return snap
}

func (s *Store) RestoreProfileTraffic(snap map[int64][2]int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	for i := range s.data.Profiles {
		pair := snap[s.data.Profiles[i].ID]
		s.data.Profiles[i].TxBytes = pair[0]
		s.data.Profiles[i].RxBytes = pair[1]
	}
	return s.commitLocked(prev)
}

func (s *Store) ResetAllProfileTraffic() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	changed := false
	for i := range s.data.Profiles {
		if s.data.Profiles[i].TxBytes != 0 || s.data.Profiles[i].RxBytes != 0 {
			s.data.Profiles[i].TxBytes = 0
			s.data.Profiles[i].RxBytes = 0
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return s.commitLocked(prev)
}

func (s *Store) Rules() []model.RoutingRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := append([]model.RoutingRule{}, s.data.Rules...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].OrderIndex != out[j].OrderIndex {
			return out[i].OrderIndex < out[j].OrderIndex
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (s *Store) SaveRule(r model.RoutingRule) (model.RoutingRule, error) {
	if err := r.ValidateMatchers(); err != nil {
		return model.RoutingRule{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	if r.OriginGroupId == 0 && strings.TrimSpace(r.ProfileID) == "" {
		r.ProfileID = model.DefaultRoutingProfileID
	}
	if r.OriginGroupId > 0 && r.ID <= 0 {
		r.UserManaged = true
	}
	if r.ID <= 0 {
		r.ID = s.data.NextRuleID
		s.data.NextRuleID++
		if r.OrderIndex <= 0 && len(s.data.Rules) > 0 {
			// Insert new custom rules at the top so user overrides take precedence over built-in presets.
			r.OrderIndex = 0
			for i := range s.data.Rules {
				sameScope := s.data.Rules[i].OriginGroupId == r.OriginGroupId &&
					(r.OriginGroupId > 0 || effectiveRuleProfileID(s.data.Rules[i]) == effectiveRuleProfileID(r))
				if sameScope {
					s.data.Rules[i].OrderIndex++
				}
			}
		}
		s.data.Rules = append(s.data.Rules, r)
	} else {
		found := false
		for i := range s.data.Rules {
			if s.data.Rules[i].ID == r.ID {
				s.data.Rules[i] = r
				found = true
				break
			}
		}
		if !found {
			return model.RoutingRule{}, errors.New("rule not found")
		}
	}
	if err := s.commitLocked(prev); err != nil {
		return model.RoutingRule{}, err
	}
	return r, nil
}

func (s *Store) DeleteRule(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	next := s.data.Rules[:0]
	for _, r := range s.data.Rules {
		if r.ID != id {
			next = append(next, r)
		}
	}
	s.data.Rules = next
	return s.commitLocked(prev)
}

func effectiveRuleProfileID(r model.RoutingRule) string {
	if p := strings.TrimSpace(r.ProfileID); p != "" {
		return p
	}
	return model.DefaultRoutingProfileID
}

// RoutingStateBackup captures only routing-scoped fields (rules, routing profiles,
// activeRoutingProfileId, and per-group routingProfileId bindings) so failed live-reload
// rollbacks never clobber concurrent latency, traffic, or sync metadata updates.
type RoutingStateBackup struct {
	Rules                  []model.RoutingRule
	RoutingProfiles        []model.RoutingProfile
	GroupRoutingProfileIDs map[int64]string
	ActiveRoutingProfileID string
	NextRuleID             int64
}

func (s *Store) BackupRoutingState() RoutingStateBackup {
	s.mu.RLock()
	defer s.mu.RUnlock()
	grpBindings := make(map[int64]string, len(s.data.Groups))
	for _, g := range s.data.Groups {
		grpBindings[g.ID] = g.RoutingProfileID
	}
	return RoutingStateBackup{
		Rules:                  append([]model.RoutingRule{}, s.data.Rules...),
		RoutingProfiles:        append([]model.RoutingProfile(nil), s.data.RoutingProfiles...),
		GroupRoutingProfileIDs: grpBindings,
		ActiveRoutingProfileID: s.data.Settings.ActiveRoutingProfileID,
		NextRuleID:             s.data.NextRuleID,
	}
}

func (s *Store) RestoreRoutingState(bk RoutingStateBackup) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	s.data.Rules = append([]model.RoutingRule{}, bk.Rules...)
	s.data.RoutingProfiles = append([]model.RoutingProfile(nil), bk.RoutingProfiles...)
	s.data.Settings.ActiveRoutingProfileID = bk.ActiveRoutingProfileID
	s.data.NextRuleID = bk.NextRuleID
	for i := range s.data.Groups {
		if bound, ok := bk.GroupRoutingProfileIDs[s.data.Groups[i].ID]; ok {
			s.data.Groups[i].RoutingProfileID = bound
		}
	}
	return s.commitLocked(prev)
}

type FullStateBackup struct {
	data persistedData
}

func (s *Store) BackupFullState() FullStateBackup {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return FullStateBackup{data: clonePersistedData(s.data)}
}

func (s *Store) RestoreFullState(bk FullStateBackup) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	s.data = clonePersistedData(bk.data)
	return s.commitLocked(prev)
}

func (s *Store) ResetDefaultRules(profileID ...string) ([]model.RoutingRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	targetProfile := model.DefaultRoutingProfileID
	if len(profileID) > 0 {
		trimmed := strings.TrimSpace(profileID[0])
		if trimmed == "" {
			return nil, fmt.Errorf("routing profile id is required")
		}
		targetProfile = trimmed
	}
	profileExists := targetProfile == model.DefaultRoutingProfileID
	if !profileExists {
		for _, p := range s.data.RoutingProfiles {
			if p.ID == targetProfile {
				profileExists = true
				break
			}
		}
	}
	if !profileExists {
		return nil, fmt.Errorf("routing profile %q not found", targetProfile)
	}
	rules := DefaultRoutingRules()
	for i := range rules {
		rules[i].ID = s.data.NextRuleID
		s.data.NextRuleID++
		rules[i].ProfileID = targetProfile
		rules[i].OriginGroupId = 0
	}
	// Preserve FULL_CONFIG subscription-owned rules (OriginGroupId > 0) and rules belonging to other profiles.
	kept := make([]model.RoutingRule, 0, len(rules)+len(s.data.Rules))
	kept = append(kept, rules...)
	for _, r := range s.data.Rules {
		if r.OriginGroupId > 0 || effectiveRuleProfileID(r) != targetProfile {
			kept = append(kept, r)
		}
	}
	s.data.Rules = kept
	if err := s.commitLocked(prev); err != nil {
		return nil, err
	}
	return append([]model.RoutingRule{}, kept...), nil
}

func (s *Store) RoutingProfiles() []model.RoutingProfile {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := append([]model.RoutingProfile(nil), s.data.RoutingProfiles...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].OrderIndex != out[j].OrderIndex {
			return out[i].OrderIndex < out[j].OrderIndex
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (s *Store) SaveRoutingProfile(p model.RoutingProfile, seedDefaultRulesIfNew bool) (model.RoutingProfile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	p.ID = strings.TrimSpace(p.ID)
	p.Name = strings.TrimSpace(p.Name)
	if strings.EqualFold(p.DefaultOutbound, "direct") {
		p.DefaultOutbound = "direct"
	} else {
		p.DefaultOutbound = "proxy"
	}
	isNew := p.ID == ""
	if isNew {
		base := fmt.Sprintf("rp_%x", model.NowMs())
		candidate := base
		for suffix := 1; ; suffix++ {
			conflict := false
			for _, existing := range s.data.RoutingProfiles {
				if existing.ID == candidate {
					conflict = true
					break
				}
			}
			if !conflict {
				break
			}
			candidate = fmt.Sprintf("%s_%d", base, suffix)
		}
		p.ID = candidate
		p.OrderIndex = len(s.data.RoutingProfiles)
		if p.Name == "" {
			p.Name = p.ID
		}
		s.data.RoutingProfiles = append(s.data.RoutingProfiles, p)
		if seedDefaultRulesIfNew {
			rules := DefaultRoutingRules()
			for i := range rules {
				rules[i].ID = s.data.NextRuleID
				s.data.NextRuleID++
				rules[i].ProfileID = p.ID
				rules[i].OriginGroupId = 0
			}
			s.data.Rules = append(s.data.Rules, rules...)
		}
	} else {
		if p.Name == "" {
			if p.ID == model.DefaultRoutingProfileID {
				p.Name = "Default"
			} else {
				p.Name = p.ID
			}
		}
		found := false
		for i := range s.data.RoutingProfiles {
			if s.data.RoutingProfiles[i].ID == p.ID {
				p.OrderIndex = s.data.RoutingProfiles[i].OrderIndex
				s.data.RoutingProfiles[i] = p
				found = true
				break
			}
		}
		if !found {
			p.OrderIndex = len(s.data.RoutingProfiles)
			s.data.RoutingProfiles = append(s.data.RoutingProfiles, p)
		}
	}
	if err := s.commitLocked(prev); err != nil {
		return model.RoutingProfile{}, err
	}
	return p, nil
}

func (s *Store) DuplicateRoutingProfile(sourceID, newName string) (model.RoutingProfile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	srcID := strings.TrimSpace(sourceID)
	if srcID == "" {
		srcID = model.DefaultRoutingProfileID
	}
	src := model.RoutingProfile{ID: model.DefaultRoutingProfileID, Name: "Default", DefaultOutbound: "proxy"}
	for _, rp := range s.data.RoutingProfiles {
		if rp.ID == srcID {
			src = rp
			break
		}
	}
	base := fmt.Sprintf("rp_%x", model.NowMs())
	candidate := base
	for suffix := 1; ; suffix++ {
		conflict := false
		for _, existing := range s.data.RoutingProfiles {
			if existing.ID == candidate {
				conflict = true
				break
			}
		}
		if !conflict {
			break
		}
		candidate = fmt.Sprintf("%s_%d", base, suffix)
	}
	name := strings.TrimSpace(newName)
	if name == "" {
		name = src.Name + " Copy"
	}
	created := model.RoutingProfile{
		ID:              candidate,
		Name:            name,
		DefaultOutbound: src.DefaultOutbound,
		OrderIndex:      len(s.data.RoutingProfiles),
	}
	s.data.RoutingProfiles = append(s.data.RoutingProfiles, created)
	for _, r := range s.data.Rules {
		if r.OriginGroupId == 0 && effectiveRuleProfileID(r) == src.ID {
			cp := r
			cp.ID = s.data.NextRuleID
			s.data.NextRuleID++
			cp.ProfileID = created.ID
			s.data.Rules = append(s.data.Rules, cp)
		}
	}
	if err := s.commitLocked(prev); err != nil {
		return model.RoutingProfile{}, err
	}
	return created, nil
}

func (s *Store) DeleteRoutingProfile(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	target := strings.TrimSpace(id)
	if target == "" || target == model.DefaultRoutingProfileID {
		return errors.New("cannot delete built-in default routing profile")
	}
	prev := clonePersistedData(s.data)
	nextRPs := make([]model.RoutingProfile, 0, len(s.data.RoutingProfiles))
	for _, rp := range s.data.RoutingProfiles {
		if rp.ID != target {
			nextRPs = append(nextRPs, rp)
		}
	}
	s.data.RoutingProfiles = nextRPs
	nextRules := make([]model.RoutingRule, 0, len(s.data.Rules))
	for _, r := range s.data.Rules {
		if r.OriginGroupId > 0 || effectiveRuleProfileID(r) != target {
			nextRules = append(nextRules, r)
		}
	}
	s.data.Rules = nextRules
	for i := range s.data.Groups {
		if s.data.Groups[i].RoutingProfileID == target {
			s.data.Groups[i].RoutingProfileID = ""
		}
	}
	if s.data.Settings.ActiveRoutingProfileID == target {
		s.data.Settings.ActiveRoutingProfileID = model.DefaultRoutingProfileID
	}
	return s.commitLocked(prev)
}

func (s *Store) CustomRuleSets() []model.RuleSetEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]model.RuleSetEntry(nil), s.data.CustomRuleSets...)
}

// ReplaceCustomRuleSets commits a complete catalog in one transaction. Optional
// revision matches the catalog and its routing dependencies at preparation time.
func (s *Store) ReplaceCustomRuleSets(entries []model.RuleSetEntry, expected *uint64) error {
	normalized := slices.Clone(entries)
	known := make(map[string]bool, len(entries))
	for i, entry := range normalized {
		tag := strings.ToLower(strings.TrimSpace(entry.Tag))
		if tag == "" || known[tag] {
			return errors.New("invalid or duplicate rule-set tag")
		}
		normalized[i].Tag = tag
		known[tag] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if expected != nil && s.configRevision != *expected {
		return ErrStagedRevisionConflict
	}
	if slices.Equal(s.data.CustomRuleSets, normalized) {
		return nil
	}
	prev := clonePersistedData(s.data)
	s.data.CustomRuleSets = normalized
	return s.commitLocked(prev)
}

func (s *Store) SaveCustomRuleSet(entry model.RuleSetEntry) (model.RuleSetEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	entry.Tag = strings.ToLower(strings.TrimSpace(entry.Tag))
	if entry.Tag == "" {
		return model.RuleSetEntry{}, errors.New("rule-set tag is required")
	}
	replaced := false
	for i := range s.data.CustomRuleSets {
		if strings.EqualFold(s.data.CustomRuleSets[i].Tag, entry.Tag) {
			s.data.CustomRuleSets[i] = entry
			replaced = true
			break
		}
	}
	if !replaced {
		s.data.CustomRuleSets = append(s.data.CustomRuleSets, entry)
	}
	if err := s.commitLocked(prev); err != nil {
		return model.RuleSetEntry{}, err
	}
	return entry, nil
}

func (s *Store) DeleteCustomRuleSet(tag string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	target := strings.ToLower(strings.TrimSpace(tag))
	next := make([]model.RuleSetEntry, 0, len(s.data.CustomRuleSets))
	for _, rs := range s.data.CustomRuleSets {
		if !strings.EqualFold(rs.Tag, target) {
			next = append(next, rs)
		}
	}
	s.data.CustomRuleSets = next
	return s.commitLocked(prev)
}

func (s *Store) ExportBackupJSON() (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	backup := s.data
	backup.AcceptedSubscriptions = nil
	backup.SyncBases = nil
	backup.TrafficRestoreID = ""
	if runtime.GOOS == "darwin" {
		return exportMacBackup(backup)
	}
	backup.Settings.ExternalController = controller.Defaults()
	// Tailscale settings (especially local authKey, exitNode, and login state) are device-local.
	backup.Settings.Tailscale = model.TailscaleConfig{}
	raw, err := json.MarshalIndent(backup, "", "  ")
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (s *Store) ImportBackupJSON(raw string) error {
	var d persistedData
	if runtime.GOOS == "darwin" {
		var err error
		if d, err = decodeMacBackup(raw); err != nil {
			return err
		}
	} else {
		d.Settings.AutoCheckUpdate = true
		if err := decodePersistedData([]byte(raw), &d); err != nil {
			return err
		}
		if d.Version <= 0 {
			d.Version = 1
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	d.AcceptedSubscriptions = nil
	d.SyncBases = nil
	d.TrafficRestoreID = s.data.TrafficRestoreID
	// The decoded state is independent. Keep the original intact for rollback.
	prev := s.data
	if runtime.GOOS == "darwin" {
		d.Settings = model.MergeMacPortableSettings(prev.Settings, d.Settings)
	} else {
		d.Settings.ExternalController = prev.Settings.ExternalController
		d.Settings.Tailscale = prev.Settings.Tailscale
	}
	s.data = d
	s.normalizeLocked()
	return s.commitReplacementLocked(prev, nil)
}

// ReplaceSyncedData atomically replaces groups, profiles, rules, policy groups, and merged settings from Cloud Sync.
func (s *Store) ReplaceSyncedDataWithRoutingProfiles(
	settings model.AppSettings,
	groups []model.ProxyGroup,
	profiles []model.ProxyProfile,
	rules []model.RoutingRule,
	policyGroups []model.PolicyGroup,
	routingProfiles []model.RoutingProfile,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	s.data.Settings = settings
	s.data.AcceptedSubscriptions = nil
	s.data.Groups = append([]model.ProxyGroup(nil), groups...)
	s.data.Profiles = cloneProxyProfiles(profiles)
	s.data.Rules = append([]model.RoutingRule{}, rules...)
	if runtime.GOOS == "darwin" || policyGroups != nil {
		s.data.PolicyGroups = append([]model.PolicyGroup(nil), policyGroups...)
	}
	if runtime.GOOS == "darwin" || len(routingProfiles) > 0 {
		s.data.RoutingProfiles = append([]model.RoutingProfile(nil), routingProfiles...)
	}
	var sources map[int64]int64
	if runtime.GOOS == "darwin" {
		sources = restoreSources(&prev, &s.data)
		mergeMacCloud(&prev, &s.data, sources)
	}
	s.normalizeLocked()
	return s.commitReplacementLocked(prev, sources)
}

func (s *Store) ReplaceSyncedData(
	settings model.AppSettings,
	groups []model.ProxyGroup,
	profiles []model.ProxyProfile,
	rules []model.RoutingRule,
	policyGroups ...[]model.PolicyGroup,
) error {
	var pgs []model.PolicyGroup
	if len(policyGroups) > 0 {
		pgs = policyGroups[0]
	}
	return s.ReplaceSyncedDataWithRoutingProfiles(settings, groups, profiles, rules, pgs, nil)
}

func (s *Store) PolicyGroups() []model.PolicyGroup {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.PolicyGroup, len(s.data.PolicyGroups))
	for i, g := range s.data.PolicyGroups {
		cp := g
		cp.MemberRefs = append([]string(nil), g.MemberRefs...)
		cp.SourceGroupIds = append([]int64(nil), g.SourceGroupIds...)
		out[i] = cp
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].OrderIndex != out[j].OrderIndex {
			return out[i].OrderIndex < out[j].OrderIndex
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (s *Store) SavePolicyGroup(g model.PolicyGroup) (model.PolicyGroup, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g.Tag = strings.TrimSpace(g.Tag)
	if g.Tag == "" {
		return model.PolicyGroup{}, errors.New("policy group name cannot be empty")
	}
	if strings.EqualFold(g.Tag, "direct") || strings.EqualFold(g.Tag, "block") {
		return model.PolicyGroup{}, errors.New("reserved policy group name")
	}
	if inc := strings.TrimSpace(g.IncludeRegex); inc != "" {
		if _, err := regexp.Compile(inc); err != nil {
			return model.PolicyGroup{}, fmt.Errorf("invalid include regex in group %q: %w", g.Tag, err)
		}
	}
	if exc := strings.TrimSpace(g.ExcludeRegex); exc != "" {
		if _, err := regexp.Compile(exc); err != nil {
			return model.PolicyGroup{}, fmt.Errorf("invalid exclude regex in group %q: %w", g.Tag, err)
		}
	}
	switch strings.ToLower(strings.TrimSpace(g.Type)) {
	case "urltest", "fallback":
		g.Type = strings.ToLower(strings.TrimSpace(g.Type))
	default:
		g.Type = "selector"
	}
	if g.IntervalSec <= 0 {
		g.IntervalSec = 600
	}
	if g.ToleranceMs <= 0 {
		g.ToleranceMs = 50
	}
	if g.IdleTimeoutSec <= 0 {
		g.IdleTimeoutSec = 1800
	}
	g.MemberRefs = append([]string{}, g.MemberRefs...)
	g.SourceGroupIds = append([]int64{}, g.SourceGroupIds...)
	for _, existing := range s.data.PolicyGroups {
		if existing.Tag == g.Tag && existing.OriginGroupId == g.OriginGroupId && existing.ID != g.ID {
			return model.PolicyGroup{}, errors.New("policy group with this name already exists")
		}
	}
	prev := clonePersistedData(s.data)
	if g.ID <= 0 {
		g.UserManaged = g.OriginGroupId > 0
		g.ID = s.data.NextPolicyGroupID
		s.data.NextPolicyGroupID++
		if g.OrderIndex == 0 && len(s.data.PolicyGroups) > 0 {
			g.OrderIndex = len(s.data.PolicyGroups)
		}
		s.data.PolicyGroups = append(s.data.PolicyGroups, g)
	} else {
		found := false
		for i := range s.data.PolicyGroups {
			if s.data.PolicyGroups[i].ID == g.ID {
				old := s.data.PolicyGroups[i]
				if old.OriginGroupId != g.OriginGroupId {
					return model.PolicyGroup{}, errors.New("cannot change policy group ownership")
				}
				g.UserManaged = old.UserManaged
				g.SelectedByDefault = old.SelectedByDefault && old.Selected == g.Selected
				s.data.PolicyGroups[i] = g
				if old.Tag != g.Tag {
					if err := s.renamePolicyGroupRefsLocked(prev, old, g); err != nil {
						s.data = prev
						return model.PolicyGroup{}, err
					}
					g = s.data.PolicyGroups[i]
				}
				found = true
				break
			}
		}
		if !found {
			return model.PolicyGroup{}, errors.New("policy group not found")
		}
	}
	if err := s.commitLocked(prev); err != nil {
		return model.PolicyGroup{}, err
	}
	return g, nil
}

func (s *Store) DeletePolicyGroup(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	next := s.data.PolicyGroups[:0]
	for _, g := range s.data.PolicyGroups {
		if g.ID != id {
			next = append(next, g)
		}
	}
	s.data.PolicyGroups = next
	if len(s.data.PolicyGroups) == 0 {
		s.data.Settings.PolicyGroupsEnabled = false
	}
	return s.commitRemovalLocked(prev)
}

func (s *Store) ReorderPolicyGroups(ids []int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)
	pos := make(map[int64]int, len(ids))
	for i, id := range ids {
		pos[id] = i
	}
	for i := range s.data.PolicyGroups {
		if idx, ok := pos[s.data.PolicyGroups[i].ID]; ok {
			s.data.PolicyGroups[i].OrderIndex = idx
		}
	}
	return s.commitLocked(prev)
}

func (s *Store) UpdatePolicyGroupSelection(groupTag, targetRef string) error {
	return s.UpdatePolicyGroupSelectionForOrigin(groupTag, targetRef, -1)
}

func (s *Store) UpdatePolicyGroupSelectionForOrigin(groupTag, targetRef string, originGroupId int64, expected ...uint64) error {
	return s.writePolicySelection(groupTag, targetRef, originGroupId, false, nil, expected...)
}

// A rejected live switch must restore the origin of a selection as well as its value.
func (s *Store) RestorePolicySelection(group model.PolicyGroup, prior *model.AppSettings, expected ...uint64) error {
	return s.writePolicySelection(group.Tag, group.Selected, group.OriginGroupId, group.SelectedByDefault, prior, expected...)
}

func (s *Store) writePolicySelection(groupTag, targetRef string, originGroupId int64, fromDefault bool, prior *model.AppSettings, expected ...uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(expected) > 0 && s.configRevision != expected[0] {
		return ErrStagedRevisionConflict
	}
	for i := range s.data.PolicyGroups {
		if s.data.PolicyGroups[i].Tag == groupTag && (originGroupId < 0 || s.data.PolicyGroups[i].OriginGroupId == originGroupId) {
			prev := clonePersistedData(s.data)
			s.data.PolicyGroups[i].Selected = targetRef
			s.data.PolicyGroups[i].SelectedByDefault = fromDefault
			if prior != nil {
				// The profile fast path also wrote the selected node and its
				// remembered ID. Restore all three in the same transaction.
				settings := &s.data.Settings
				id := settings.SelectedGroupId
				if oldID, ok := prior.LastProfileByGroup[id]; ok {
					if settings.LastProfileByGroup == nil {
						settings.LastProfileByGroup = make(map[int64]int64)
					}
					settings.LastProfileByGroup[id] = oldID
				} else {
					delete(settings.LastProfileByGroup, id)
				}
				settings.SelectedGroupId, settings.SelectedProfileId = prior.SelectedGroupId, prior.SelectedProfileId
			}
			return s.commitLocked(prev)
		}
	}
	if len(expected) > 0 {
		return ErrStagedRevisionConflict
	}
	return nil
}

// ConfigRevision does not advance for traffic and probe samples.
func (s *Store) ConfigRevision() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.configRevision
}

// SelectProfileAndPolicySelection atomically persists the active node selection together with
// the primary selector's target member in a single disk write.
func (s *Store) SelectProfileAndPolicySelection(
	profileID, groupID int64,
	groupTag, targetRef string,
	originGroupID int64, expected ...uint64,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(expected) > 0 && s.configRevision != expected[0] {
		return ErrStagedRevisionConflict
	}
	prev := clonePersistedData(s.data)
	s.data.Settings.SelectedProfileId = profileID
	s.data.Settings.SelectedGroupId = groupID
	if s.data.Settings.LastProfileByGroup == nil {
		s.data.Settings.LastProfileByGroup = map[int64]int64{}
	}
	s.data.Settings.LastProfileByGroup[groupID] = profileID
	if groupTag != "" && targetRef != "" {
		found := false
		for i := range s.data.PolicyGroups {
			if s.data.PolicyGroups[i].Tag == groupTag && (originGroupID < 0 || s.data.PolicyGroups[i].OriginGroupId == originGroupID) {
				s.data.PolicyGroups[i].Selected = targetRef
				s.data.PolicyGroups[i].SelectedByDefault = false
				found = true
				break
			}
		}
		if !found && len(expected) > 0 {
			s.data = prev
			return ErrStagedRevisionConflict
		}
	}
	return s.commitLocked(prev)
}

// ReplaceSubscriptionFullConfig retains the original API for documents with
// no explicit default target. The compiler infers their fallback as before.
func (s *Store) ReplaceSubscriptionFullConfig(groupID int64, policyGroups []model.PolicyGroup, rules []model.RoutingRule, hostsJson string) error {
	return s.ReplaceSubscriptionFullConfigWithFinal(groupID, policyGroups, rules, hostsJson, "")
}

// ReplaceSubscriptionFullConfigWithFinal replaces a subscription's groups,
// rules, hosts and final target together, retaining user rules and selections.
func (s *Store) ReplaceSubscriptionFullConfigWithFinal(
	groupID int64,
	policyGroups []model.PolicyGroup,
	rules []model.RoutingRule,
	hostsJson, defaultOutbound string,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := clonePersistedData(s.data)

	prevSelected := make(map[string]string)
	var manual []model.PolicyGroup
	incoming := map[string]bool{}
	for _, pg := range policyGroups {
		incoming[pg.Tag] = true
	}
	keptPGs := make([]model.PolicyGroup, 0, len(s.data.PolicyGroups))
	for _, pg := range s.data.PolicyGroups {
		if pg.OriginGroupId == groupID {
			if pg.UserManaged {
				if incoming[pg.Tag] {
					return errors.New("subscription_policy_conflict")
				}
				manual = append(manual, pg)
				continue
			}
			if pg.Selected != "" && !pg.SelectedByDefault {
				prevSelected[pg.Tag] = pg.Selected
			}
			continue
		}
		keptPGs = append(keptPGs, pg)
	}
	for i, pg := range policyGroups {
		pg.ID = s.data.NextPolicyGroupID
		s.data.NextPolicyGroupID++
		pg.OriginGroupId = groupID
		pg.OrderIndex = i
		if pg.Selected == "" || pg.SelectedByDefault {
			if prev, ok := prevSelected[pg.Tag]; ok && isSelectionValidForPolicyGroup(prev, pg, groupID, s.data.Profiles) {
				pg.Selected = prev
				pg.SelectedByDefault = false
			}
		}
		if pg.MemberRefs == nil {
			pg.MemberRefs = []string{}
		}
		if pg.SourceGroupIds == nil {
			pg.SourceGroupIds = []int64{}
		}
		keptPGs = append(keptPGs, pg)
	}
	for i, pg := range manual {
		pg.OrderIndex = len(policyGroups) + i
		keptPGs = append(keptPGs, pg)
	}
	s.data.PolicyGroups = keptPGs

	keptRules := make([]model.RoutingRule, 0, len(s.data.Rules))
	var preservedUserSubRules []model.RoutingRule
	for _, r := range s.data.Rules {
		if r.OriginGroupId != groupID {
			keptRules = append(keptRules, r)
		} else if r.UserManaged || strings.TrimSpace(r.ProfileID) == "__user__" {
			r.UserManaged = true
			preservedUserSubRules = append(preservedUserSubRules, r)
		}
	}
	sort.Slice(preservedUserSubRules, func(i, j int) bool {
		if preservedUserSubRules[i].OrderIndex != preservedUserSubRules[j].OrderIndex {
			return preservedUserSubRules[i].OrderIndex < preservedUserSubRules[j].OrderIndex
		}
		return preservedUserSubRules[i].ID < preservedUserSubRules[j].ID
	})
	for i := range preservedUserSubRules {
		preservedUserSubRules[i].OrderIndex = i
		keptRules = append(keptRules, preservedUserSubRules[i])
	}
	offset := len(preservedUserSubRules)
	for i, r := range rules {
		r.ID = s.data.NextRuleID
		s.data.NextRuleID++
		r.OriginGroupId = groupID
		r.ProfileID = ""
		r.UserManaged = false
		r.OrderIndex = offset + i
		keptRules = append(keptRules, r)
	}
	s.data.Rules = keptRules

	for i := range s.data.Groups {
		if s.data.Groups[i].ID == groupID {
			s.data.Groups[i].HostsJson = hostsJson
			s.data.Groups[i].DefaultOutbound = defaultOutbound
			break
		}
	}
	return s.commitLocked(prev)
}

// AllEffectivePolicyGroups returns global user groups (OriginGroupId == 0) plus owned policy groups
// for every FULL_CONFIG subscription, enabling cross-subscription detour resolution without collisions.
func (s *Store) AllEffectivePolicyGroups() []model.PolicyGroup {
	s.mu.RLock()
	defer s.mu.RUnlock()
	fullSubIDs := make(map[int64]bool, len(s.data.Groups))
	for _, g := range s.data.Groups {
		if strings.EqualFold(g.ImportMode, "FULL_CONFIG") {
			fullSubIDs[g.ID] = true
		}
	}
	out := make([]model.PolicyGroup, 0, len(s.data.PolicyGroups))
	for _, pg := range s.data.PolicyGroups {
		if pg.OriginGroupId == 0 || fullSubIDs[pg.OriginGroupId] {
			cp := pg
			cp.MemberRefs = append([]string(nil), pg.MemberRefs...)
			cp.SourceGroupIds = append([]int64(nil), pg.SourceGroupIds...)
			out = append(out, cp)
		}
	}
	return out
}

func isSelectionValidForPolicyGroup(sel string, pg model.PolicyGroup, groupID int64, profiles []model.ProxyProfile) bool {
	s := strings.TrimSpace(sel)
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "node_") {
		if id, err := strconv.ParseInt(strings.TrimPrefix(s, "node_"), 10, 64); err == nil && id > 0 {
			s = fmt.Sprintf("node:%d", id)
		}
	}
	for _, rawRef := range pg.MemberRefs {
		ref := strings.TrimSpace(rawRef)
		if ref == "" {
			continue
		}
		if strings.EqualFold(s, ref) {
			return true
		}
		if strings.HasPrefix(ref, "pg:") && strings.TrimPrefix(ref, "pg:") == s {
			return true
		}
		if strings.HasPrefix(s, "pg:") && strings.TrimPrefix(s, "pg:") == ref {
			return true
		}
	}
	if !strings.HasPrefix(s, "node:") || (!pg.IncludeAllNodes && len(pg.SourceGroupIds) == 0) {
		return false
	}
	pid, err := strconv.ParseInt(strings.TrimPrefix(s, "node:"), 10, 64)
	if err != nil || pid <= 0 {
		return false
	}
	var matched *model.ProxyProfile
	for i := range profiles {
		if profiles[i].ID == pid {
			matched = &profiles[i]
			break
		}
	}
	if matched == nil || matched.Config.Protocol == model.ProtocolCustom || matched.Protocol == model.ProtocolCustom {
		return false
	}
	allowedGroups := make(map[int64]bool, len(pg.SourceGroupIds))
	for _, gid := range pg.SourceGroupIds {
		if gid == -1 && groupID > 0 {
			allowedGroups[groupID] = true
		} else if gid > 0 {
			allowedGroups[gid] = true
		}
	}
	if len(allowedGroups) > 0 && !allowedGroups[matched.GroupID] {
		return false
	}
	matchName := matched.Name
	if pg.OriginGroupId > 0 {
		if raw := strings.TrimSpace(matched.Config.SourceName); raw != "" {
			matchName = raw
		}
	}
	if inc := strings.TrimSpace(pg.IncludeRegex); inc != "" {
		re, err := regexp.Compile(inc)
		if err != nil || !re.MatchString(matchName) {
			return false
		}
	}
	if exc := strings.TrimSpace(pg.ExcludeRegex); exc != "" {
		re, err := regexp.Compile(exc)
		if err != nil || re.MatchString(matchName) {
			return false
		}
	}
	return true
}

// EffectivePolicyGroupsForSub returns imported groups when groupID is FULL_CONFIG and owns groups,
// otherwise returns user/default groups (OriginGroupId == 0).
func (s *Store) EffectivePolicyGroupsForSub(groupID int64) ([]model.PolicyGroup, bool) {
	grp, ok := s.GetGroup(groupID)
	all := s.PolicyGroups()
	if ok && strings.EqualFold(grp.ImportMode, "FULL_CONFIG") {
		var owned []model.PolicyGroup
		for _, pg := range all {
			if pg.OriginGroupId == groupID {
				owned = append(owned, pg)
			}
		}
		if len(owned) > 0 {
			return owned, true
		}
	}
	var global []model.PolicyGroup
	for _, pg := range all {
		if pg.OriginGroupId == 0 {
			global = append(global, pg)
		}
	}
	return global, false
}

// EffectiveRoutingForGroup resolves the active RoutingProfile (group-bound override, else global active,
// else built-in "default") and returns its ordered rules plus fallback target.
// When policyMode is enabled and groupID is a FULL_CONFIG subscription owning imported rules, those rules take precedence.
func (s *Store) EffectiveRoutingForGroup(groupID int64, policyMode bool, globalProfileID string) ([]model.RoutingRule, string) {
	grp, hasGrp := s.GetGroup(groupID)
	all := s.Rules()
	if policyMode && hasGrp && strings.EqualFold(grp.ImportMode, "FULL_CONFIG") {
		var owned []model.RoutingRule
		for _, r := range all {
			if r.OriginGroupId == groupID {
				owned = append(owned, r)
			}
		}
		// MATCH-only documents are complete policies. Never add the global
		// profile's rules ahead of an explicit subscription fallback.
		if grp.DefaultOutbound != "" {
			return owned, grp.DefaultOutbound
		}
		if len(owned) > 0 {
			return owned, "proxy"
		}
	}
	rps := s.RoutingProfiles()
	byID := make(map[string]model.RoutingProfile, len(rps))
	for _, rp := range rps {
		byID[rp.ID] = rp
	}
	target := model.RoutingProfile{ID: model.DefaultRoutingProfileID, Name: "Default", DefaultOutbound: "proxy"}
	boundID := ""
	if hasGrp {
		boundID = strings.TrimSpace(grp.RoutingProfileID)
	}
	resolved := false
	if boundID != "" {
		if rp, ok := byID[boundID]; ok {
			target = rp
			resolved = true
		}
	}
	if !resolved {
		if gid := strings.TrimSpace(globalProfileID); gid != "" {
			if rp, ok := byID[gid]; ok {
				target = rp
				resolved = true
			}
		}
	}
	if !resolved {
		if rp, ok := byID[model.DefaultRoutingProfileID]; ok {
			target = rp
		}
	}

	var scoped []model.RoutingRule
	for _, r := range all {
		if r.OriginGroupId == 0 && effectiveRuleProfileID(r) == target.ID {
			scoped = append(scoped, r)
		}
	}
	defaultOut := "proxy"
	if strings.EqualFold(target.DefaultOutbound, "direct") {
		defaultOut = "direct"
	}
	return scoped, defaultOut
}

// EffectiveRulesForSub returns imported rules when groupID is FULL_CONFIG and owns rules,
// otherwise returns rules of the active RoutingProfile.
func (s *Store) EffectiveRulesForSub(groupID int64) []model.RoutingRule {
	rules, _ := s.EffectiveRoutingForGroup(groupID, groupID > 0, s.Settings().ActiveRoutingProfileID)
	return rules
}

// PrepareDefaultPolicyGroups builds a private view for validation and startup.
// Only publish the template after the new listeners have successfully bound.
func (s *Store) PrepareDefaultPolicyGroups(language string) (*Store, func() error) {
	s.mu.RLock()
	before := clonePersistedData(s.data)
	rev := s.configRevision
	s.mu.RUnlock()

	view := &Store{data: clonePersistedData(before), staged: true, stageRevision: rev, stageBase: &before}
	applyDefaultPolicyGroups(&view.data, language)
	commit := func() error {
		s.mu.Lock()
		defer s.mu.Unlock()

		// The core can take time to start. Keep independent settings writes and
		// never replace rules or groups edited while the candidate was starting.
		current := clonePersistedData(s.data)
		if current.NextPolicyGroupID != before.NextPolicyGroupID ||
			current.Settings.PolicyGroupsEnabled != before.Settings.PolicyGroupsEnabled ||
			!reflect.DeepEqual(current.PolicyGroups, before.PolicyGroups) ||
			!reflect.DeepEqual(current.Rules, before.Rules) {
			return errors.New("policy groups or rules changed while applying the template")
		}
		applyDefaultPolicyGroups(&s.data, language)
		return s.commitLocked(current)
	}
	return view, commit
}

func applyDefaultPolicyGroups(data *persistedData, language string) {
	tpl := topology.DefaultPolicyGroups(language)
	next := make([]model.PolicyGroup, 0, len(tpl))
	for _, t := range tpl {
		id := data.NextPolicyGroupID
		data.NextPolicyGroupID++
		refs := append([]string(nil), t.MemberRefs...)
		if refs == nil {
			refs = []string{}
		}
		srcIDs := append([]int64(nil), t.SourceGroupIds...)
		if srcIDs == nil {
			srcIDs = []int64{}
		}
		next = append(next, model.PolicyGroup{
			ID:                        id,
			Tag:                       t.Tag,
			Type:                      t.Type,
			Selected:                  t.Selected,
			MemberRefs:                refs,
			SourceGroupIds:            srcIDs,
			IncludeAllNodes:           t.IncludeAllNodes,
			IncludeRegex:              t.IncludeRegex,
			ExcludeRegex:              t.ExcludeRegex,
			URL:                       t.URL,
			IntervalSec:               t.IntervalSec,
			ToleranceMs:               t.ToleranceMs,
			IdleTimeoutSec:            t.IdleTimeoutSec,
			InterruptExistConnections: t.InterruptExistConnections,
			OrderIndex:                t.OrderIndex,
		})
	}
	// Preserve FULL_CONFIG subscription-owned policy groups (OriginGroupId > 0).
	combined := make([]model.PolicyGroup, 0, len(next)+len(data.PolicyGroups))
	combined = append(combined, next...)
	for _, pg := range data.PolicyGroups {
		if pg.OriginGroupId > 0 {
			combined = append(combined, pg)
		}
	}
	data.PolicyGroups = combined
	data.Settings.PolicyGroupsEnabled = true
	// Only rebind the global service rule and preserve subscription-owned rules.
	servicesTag := ""
	for _, g := range next {
		if g.Tag == "对话服务" || g.Tag == "對話服務" || g.Tag == "Chat services" {
			servicesTag = g.Tag
			break
		}
	}
	if servicesTag != "" {
		for i := range data.Rules {
			r := &data.Rules[i]
			if r.OriginGroupId == 0 && strings.Contains(r.RuleSets, "geosite-category-ai-!cn") &&
				(strings.EqualFold(r.Outbound, "proxy") || r.Outbound == "pg:对话服务" || r.Outbound == "pg:對話服務" || r.Outbound == "pg:Chat services" ||
					r.Outbound == "pg:AI 服务" || r.Outbound == "pg:AI 服務" || strings.EqualFold(r.Outbound, "pg:AI")) {
				r.Outbound = "pg:" + servicesTag
			}
		}
	}
}

func (s *Store) profileExistsLocked(id int64) bool {
	for _, p := range s.data.Profiles {
		if p.ID == id {
			return true
		}
	}
	return false
}

func (s *Store) firstProfileIDLocked() int64 {
	if len(s.data.Profiles) == 0 {
		return -1
	}
	return s.data.Profiles[0].ID
}

func (s *Store) countProfilesInGroupLocked(groupID int64) int {
	n := 0
	for _, p := range s.data.Profiles {
		if p.GroupID == groupID {
			n++
		}
	}
	return n
}

var DefaultCNDomainSuffixes = []string{
	"cn",
	"douyin.com", "douyinvod.com", "douyinpic.com", "douyinliving.com", "douyincdn.com", "iesdouyin.com",
	"snssdk.com", "amemv.com", "byteimg.com", "bytedance.com", "bytetos.com", "byteeffecttos.com",
	"ibyteimg.com", "bytegoofy.com", "zijieapi.com", "toutiaoapi.com", "pstatp.com",
	"volcengine.com", "volces.com", "volccdn.com",
	"meituan.com", "meituan.net", "sankuai.com", "dpfile.com", "dianping.com",
	"servicewechat.com", "weixin.qq.com", "tenpay.com",
	"xiaohongshu.com", "xhscdn.com", "xhscdn.net",
	// JD (incl. in-app WebView static/HK/CDN domains)
	"jd.com", "jd.hk", "360buy.com", "360buyimg.com", "3.cn", "jstatic.com",
	"jdcloud.com", "jcloudstatic.com", "jdcloudstatic.com", "jdpay.com", "jdl.com", "jdwl.com", "jdcdn.com", "jdgslb.com",
	// NetEase / 163 Mail safety net
	"163.com", "126.com", "126.net", "127.net", "yeah.net", "netease.com", "netease.im", "ydstatic.com",
	// Captive portal & NTP FakeIP-bypass safety net
	"msftconnecttest.com", "msftncsi.com", "captive.apple.com", "time.apple.com", "time.windows.com", "pool.ntp.org",
	"connect.rom.miui.com", "conn1.oppomobile.com", "conn2.oppomobile.com",
	"connectivitycheck.platform.hicloud.com", "wifi.vivo.com.cn",
}

var DefaultNonCNDomainSuffixes = []string{
	"okx.com", "okex.com", "okx-dns.com", "okx-dns1.com", "okx-dns2.com",
	"okcoin.com", "okg.com", "coinall.ltd", "myouyi.com", "ouyicn.blue", "ouyi.art",
}

func DefaultRoutingRules() []model.RoutingRule {
	return []model.RoutingRule{
		{
			Name:       "Private & LAN Direct",
			Enabled:    true,
			OrderIndex: 0,
			RuleSets:   "geosite-private",
			Outbound:   "direct",
		},
		{
			Name:       "Block Ads & Trackers",
			Enabled:    false,
			OrderIndex: 1,
			RuleSets:   "geosite-category-ads-all",
			Outbound:   "block",
		},
		{
			Name:           "China Direct Domains",
			Enabled:        true,
			OrderIndex:     2,
			RuleSets:       "geosite-cn",
			DomainSuffixes: strings.Join(DefaultCNDomainSuffixes, ", "),
			Outbound:       "direct",
		},
		{
			Name:       "China Direct IPs",
			Enabled:    true,
			OrderIndex: 3,
			RuleSets:   "geoip-cn",
			Outbound:   "direct",
		},
		{
			Name:       "Block QUIC on 443",
			Enabled:    true,
			OrderIndex: 4,
			Ports:      "443",
			Network:    "udp",
			Outbound:   "block",
		},
		{
			Name:       "Telegram",
			Enabled:    true,
			OrderIndex: 5,
			RuleSets:   "geosite-telegram",
			IpCidrs:    "91.108.4.0/22, 91.108.8.0/22, 91.108.12.0/22, 91.108.16.0/22, 91.108.20.0/22, 91.108.56.0/22, 149.154.160.0/20, 91.105.192.0/23, 95.161.64.0/20, 185.76.151.0/24, 2001:b28:f23d::/48, 2001:b28:f23f::/48, 2001:67c:4e8::/48, 2001:b28:f23c::/48, 2a0a:f280::/32",
			Outbound:   "proxy",
		},
		{
			Name:       "Chat services",
			Enabled:    true,
			OrderIndex: 6,
			RuleSets:   "geosite-category-ai-!cn",
			Outbound:   "proxy",
		},
		{
			Name:           "Global Non-CN Domains",
			Enabled:        true,
			OrderIndex:     7,
			RuleSets:       "geosite-geolocation-!cn",
			DomainSuffixes: strings.Join(DefaultNonCNDomainSuffixes, ", "),
			Outbound:       "proxy",
		},
	}
}
