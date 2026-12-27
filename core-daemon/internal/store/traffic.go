package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hacrubin/hacbox/core-daemon/internal/model"
	"github.com/hacrubin/hacbox/core-daemon/internal/userfile"
)

const (
	trafficMaxRetainDays  = 90
	hourlyMaxRetainDays   = 7
	maxDomainsRetainDaily = 120
)

type trafficCounters struct {
	ProcessPath string `json:"processPath,omitempty"`
	ProxyUp     int64  `json:"proxyUp,omitempty"`
	ProxyDown   int64  `json:"proxyDown,omitempty"`
	DirectUp    int64  `json:"directUp,omitempty"`
	DirectDown  int64  `json:"directDown,omitempty"`
}

func (c *trafficCounters) add(pu, pd, du, dd int64) {
	if pu > 0 {
		c.ProxyUp += pu
	}
	if pd > 0 {
		c.ProxyDown += pd
	}
	if du > 0 {
		c.DirectUp += du
	}
	if dd > 0 {
		c.DirectDown += dd
	}
}

func (c trafficCounters) total() int64 {
	return c.ProxyUp + c.ProxyDown + c.DirectUp + c.DirectDown
}

type persistedTrafficData struct {
	NodeAttributionSinceMs int64                                       `json:"nodeAttributionSinceMs,omitempty"`
	PendingRestore         *trafficRestore                             `json:"pendingRestore,omitempty"`
	Version                int                                         `json:"version"`
	DailyApps              map[string]map[string]*trafficCounters      `json:"dailyApps"`
	DailyNodes             map[string]map[int64]model.NodeTrafficTotal `json:"dailyNodes,omitempty"`
	DailyDomains           map[string]map[string]*trafficCounters      `json:"dailyDomains,omitempty"`
	Hourly                 map[string][24]trafficCounters              `json:"hourly"`
}

// TrafficStore persists 90-day daily per-app traffic and 7-day hourly buckets in
// a dedicated hacbox-traffic.json file so frequent traffic flushes never bloat hacbox-state.json.
type TrafficStore struct {
	mu        sync.Mutex
	writeMu   sync.Mutex
	filePath  string
	loadErr   error
	data      persistedTrafficData
	dirty     bool
	dataGen   uint64
	redirects map[int64]int64
}

func OpenTrafficStore(dataDir string) *TrafficStore {
	_ = os.MkdirAll(dataDir, 0o755)
	fp := filepath.Join(dataDir, "hacbox-traffic.json")
	ts := &TrafficStore{
		filePath: fp,
		data: persistedTrafficData{
			Version:      1,
			DailyApps:    make(map[string]map[string]*trafficCounters),
			DailyDomains: make(map[string]map[string]*trafficCounters),
			Hourly:       make(map[string][24]trafficCounters),
		},
	}
	raw, err := os.ReadFile(fp)
	if err != nil && !os.IsNotExist(err) {
		// A non-elevated launch must not overwrite unreadable history.
		ts.loadErr = err
		return ts
	}
	if len(raw) > 0 {
		var loaded persistedTrafficData
		if err := json.Unmarshal(raw, &loaded); err == nil && loaded.Version > 0 {
			if loaded.DailyApps == nil {
				loaded.DailyApps = make(map[string]map[string]*trafficCounters)
			}
			if loaded.DailyDomains == nil {
				loaded.DailyDomains = make(map[string]map[string]*trafficCounters)
			}
			if loaded.Hourly == nil {
				loaded.Hourly = make(map[string][24]trafficCounters)
			}
			ts.data = loaded
		} else {
			// Never replace a corrupt file with an apparently empty history.
			ts.loadErr = fmt.Errorf("invalid traffic history")
		}
	}
	return ts
}

func formatDayKey(t time.Time) string {
	return t.Local().Format("2006-01-02")
}

// RemapNodes moves only matched subscription nodes. A connection opened
// before a refresh may still report its old tag until the core is replaced.
func (s *TrafficStore) RemapNodes(remap map[int64]int64) {
	if len(remap) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.redirects == nil {
		s.redirects = make(map[int64]int64)
	}
	for old, current := range s.redirects {
		if next := remap[current]; next > 0 {
			s.redirects[old] = next
		}
	}
	for old, next := range remap {
		if old > 0 && next > 0 && old != next {
			s.redirects[old] = next
		}
	}
	for _, nodes := range s.data.DailyNodes {
		moved := make(map[int64]model.NodeTrafficTotal)
		for id, row := range nodes {
			next := remap[id]
			if next <= 0 || next == id {
				continue
			}
			delete(nodes, id)
			total := moved[next]
			total.TxBytes += row.TxBytes
			total.RxBytes += row.RxBytes
			moved[next] = total
		}
		for id, row := range moved {
			total := nodes[id]
			total.TxBytes += row.TxBytes
			total.RxBytes += row.RxBytes
			nodes[id] = total
		}
		if len(moved) > 0 {
			s.dirty = true
			s.dataGen++
		}
	}
}

// CurrentNode applies the same session-only redirect as Record to a late
// per-profile sample. RemapNodes has already flattened previous redirects.
func (s *TrafficStore) CurrentNode(id int64) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if next := s.redirects[id]; next > 0 {
		return next
	}
	return id
}

func (s *TrafficStore) BeginSession() {
	s.mu.Lock()
	s.redirects = nil
	s.mu.Unlock()
}

func (s *TrafficStore) Record(now time.Time, deltas []model.AppTrafficDelta) {
	if len(deltas) == 0 {
		return
	}
	localNow := now.Local()
	dayKey := formatDayKey(localNow)
	hour := localNow.Hour()
	if hour < 0 || hour > 23 {
		hour = 0
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	dayApps := s.data.DailyApps[dayKey]
	if dayApps == nil {
		dayApps = make(map[string]*trafficCounters)
		s.data.DailyApps[dayKey] = dayApps
	}
	if s.data.DailyNodes == nil {
		s.data.DailyNodes = make(map[string]map[int64]model.NodeTrafficTotal)
	}
	dayNodes := s.data.DailyNodes[dayKey]
	if dayNodes == nil {
		dayNodes = make(map[int64]model.NodeTrafficTotal)
		s.data.DailyNodes[dayKey] = dayNodes
	}
	hours := s.data.Hourly[dayKey]

	recorded := false
	for _, d := range deltas {
		if d.ProxyUp <= 0 && d.ProxyDown <= 0 && d.DirectUp <= 0 && d.DirectDown <= 0 {
			continue
		}
		appKey := strings.TrimSpace(d.App)
		rec := dayApps[appKey]
		if rec == nil {
			rec = &trafficCounters{ProcessPath: d.ProcessPath}
			dayApps[appKey] = rec
		} else if rec.ProcessPath == "" && d.ProcessPath != "" {
			rec.ProcessPath = d.ProcessPath
		}
		rec.add(d.ProxyUp, d.ProxyDown, d.DirectUp, d.DirectDown)
		hours[hour].add(d.ProxyUp, d.ProxyDown, d.DirectUp, d.DirectDown)
		if d.ProfileID > 0 && (d.ProxyUp > 0 || d.ProxyDown > 0) {
			if s.data.NodeAttributionSinceMs == 0 {
				s.data.NodeAttributionSinceMs = now.UnixMilli()
			}
			id := d.ProfileID
			if current := s.redirects[id]; current > 0 {
				id = current
			}
			node := dayNodes[id]
			node.TxBytes += max(d.ProxyUp, 0)
			node.RxBytes += max(d.ProxyDown, 0)
			dayNodes[id] = node
		}
		recorded = true
	}
	if recorded {
		s.data.Hourly[dayKey] = hours
		s.pruneLocked(localNow)
		s.dirty = true
		s.dataGen++
	}
}

func (s *TrafficStore) RecordDomains(now time.Time, deltas []model.DomainTrafficDelta) {
	if len(deltas) == 0 {
		return
	}
	localNow := now.Local()
	dayKey := formatDayKey(localNow)

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.data.DailyDomains == nil {
		s.data.DailyDomains = make(map[string]map[string]*trafficCounters)
	}
	dayDomains := s.data.DailyDomains[dayKey]
	if dayDomains == nil {
		dayDomains = make(map[string]*trafficCounters)
		s.data.DailyDomains[dayKey] = dayDomains
	}

	recorded := false
	for _, d := range deltas {
		dom := strings.ToLower(strings.TrimSpace(d.Domain))
		if dom == "" || (d.ProxyUp <= 0 && d.ProxyDown <= 0 && d.DirectUp <= 0 && d.DirectDown <= 0) {
			continue
		}
		rec := dayDomains[dom]
		if rec == nil {
			rec = &trafficCounters{}
			dayDomains[dom] = rec
		}
		rec.add(d.ProxyUp, d.ProxyDown, d.DirectUp, d.DirectDown)
		recorded = true
	}
	if recorded {
		s.pruneLocked(localNow)
		s.dirty = true
		s.dataGen++
	}
}

func (s *TrafficStore) pruneLocked(now time.Time) {
	dailyCutoff := formatDayKey(now.AddDate(0, 0, -(trafficMaxRetainDays - 1)))
	for day := range s.data.DailyNodes {
		if day < dailyCutoff {
			delete(s.data.DailyNodes, day)
		}
	}
	for day := range s.data.DailyApps {
		if day < dailyCutoff {
			delete(s.data.DailyApps, day)
		}
	}
	for day, domMap := range s.data.DailyDomains {
		if day < dailyCutoff {
			delete(s.data.DailyDomains, day)
			continue
		}
		if len(domMap) > maxDomainsRetainDaily {
			type kv struct {
				k      string
				total  int64
				proxy  int64
				direct int64
			}
			all := make([]kv, 0, len(domMap))
			for k, v := range domMap {
				all = append(all, kv{
					k:      k,
					total:  v.total(),
					proxy:  v.ProxyUp + v.ProxyDown,
					direct: v.DirectUp + v.DirectDown,
				})
			}
			keep := make(map[string]struct{}, maxDomainsRetainDaily*2)
			sort.Slice(all, func(i, j int) bool { return all[i].total > all[j].total })
			for i := 0; i < len(all) && i < maxDomainsRetainDaily; i++ {
				keep[all[i].k] = struct{}{}
			}
			perBucketCap := maxDomainsRetainDaily / 2
			sort.Slice(all, func(i, j int) bool { return all[i].proxy > all[j].proxy })
			for i := 0; i < len(all) && i < perBucketCap && all[i].proxy > 0; i++ {
				keep[all[i].k] = struct{}{}
			}
			sort.Slice(all, func(i, j int) bool { return all[i].direct > all[j].direct })
			for i := 0; i < len(all) && i < perBucketCap && all[i].direct > 0; i++ {
				keep[all[i].k] = struct{}{}
			}
			for k := range domMap {
				if _, ok := keep[k]; !ok {
					delete(domMap, k)
				}
			}
		}
	}
	hourlyCutoff := formatDayKey(now.AddDate(0, 0, -(hourlyMaxRetainDays - 1)))
	for day := range s.data.Hourly {
		if day < hourlyCutoff {
			delete(s.data.Hourly, day)
		}
	}
}

func (s *TrafficStore) Flush() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.mu.Lock()
	if s.loadErr != nil {
		s.mu.Unlock()
		return s.loadErr
	}
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	raw, err := json.Marshal(s.data)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	gen := s.dataGen
	fp := s.filePath
	s.mu.Unlock()

	if err := userfile.Replace(fp, raw); err != nil {
		return err
	}
	s.mu.Lock()
	if s.dataGen == gen {
		s.dirty = false
	}
	s.mu.Unlock()
	return nil
}

func (s *TrafficStore) Reset() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	empty := persistedTrafficData{
		Version:      1,
		DailyApps:    make(map[string]map[string]*trafficCounters),
		DailyDomains: make(map[string]map[string]*trafficCounters),
		Hourly:       make(map[string][24]trafficCounters),
	}
	raw, err := json.Marshal(empty)
	if err != nil {
		return err
	}

	s.mu.Lock()
	fp := s.filePath
	s.mu.Unlock()

	// Persist the empty state BEFORE mutating in-memory counters so any lock/rename failure
	// leaves in-memory state, dirty bit, and future flushes consistent with the disk file.
	if err := userfile.Replace(fp, raw); err != nil {
		return err
	}

	s.mu.Lock()
	s.data = empty
	s.loadErr = nil
	s.dirty = false
	s.dataGen++
	s.mu.Unlock()
	return nil
}

func normalizeDesktopAppLabel(appID string) string {
	trimmed := strings.TrimSpace(appID)
	if trimmed == "" {
		return ""
	}
	lower := strings.ToLower(trimmed)
	if strings.HasSuffix(lower, ".exe") && len(trimmed) > 4 {
		return trimmed[:len(trimmed)-4]
	}
	return trimmed
}

func (s *TrafficStore) Query(rangeKey string, now time.Time) model.TrafficStatsResponse {
	localNow := now.Local()
	normalized := strings.ToLower(strings.TrimSpace(rangeKey))
	var days int
	switch normalized {
	case "week":
		days = 7
	case "month":
		days = 30
	default:
		normalized = "day"
		days = 1
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneLocked(localNow)
	todayKey := formatDayKey(localNow)

	appAgg := make(map[string]*trafficCounters)
	domainAgg := make(map[string]*trafficCounters)
	var totalPU, totalPD, totalDU, totalDD int64

	buckets := make([]model.TrafficTimeBucket, 0, 30)
	if normalized == "day" {
		hours := s.data.Hourly[todayKey]
		for h := 0; h < 24; h++ {
			hc := hours[h]
			pBytes := hc.ProxyUp + hc.ProxyDown
			dBytes := hc.DirectUp + hc.DirectDown
			buckets = append(buckets, model.TrafficTimeBucket{
				Key:         fmt.Sprintf("%02d", h),
				Label:       fmt.Sprintf("%02d:00", h),
				ProxyBytes:  pBytes,
				DirectBytes: dBytes,
				TotalBytes:  pBytes + dBytes,
			})
		}
		for appKey, rec := range s.data.DailyApps[todayKey] {
			if rec == nil || rec.total() <= 0 {
				continue
			}
			cp := *rec
			appAgg[appKey] = &cp
			totalPU += rec.ProxyUp
			totalPD += rec.ProxyDown
			totalDU += rec.DirectUp
			totalDD += rec.DirectDown
		}
		for domKey, rec := range s.data.DailyDomains[todayKey] {
			if rec == nil || rec.total() <= 0 {
				continue
			}
			cp := *rec
			domainAgg[domKey] = &cp
		}
	} else {
		for offset := days - 1; offset >= 0; offset-- {
			dayTime := localNow.AddDate(0, 0, -offset)
			dayKey := formatDayKey(dayTime)
			var dayProxy, dayDirect int64
			for appKey, rec := range s.data.DailyApps[dayKey] {
				if rec == nil || rec.total() <= 0 {
					continue
				}
				dayProxy += rec.ProxyUp + rec.ProxyDown
				dayDirect += rec.DirectUp + rec.DirectDown
				totalPU += rec.ProxyUp
				totalPD += rec.ProxyDown
				totalDU += rec.DirectUp
				totalDD += rec.DirectDown

				agg := appAgg[appKey]
				if agg == nil {
					agg = &trafficCounters{ProcessPath: rec.ProcessPath}
					appAgg[appKey] = agg
				} else if agg.ProcessPath == "" && rec.ProcessPath != "" {
					agg.ProcessPath = rec.ProcessPath
				}
				agg.add(rec.ProxyUp, rec.ProxyDown, rec.DirectUp, rec.DirectDown)
			}
			for domKey, rec := range s.data.DailyDomains[dayKey] {
				if rec == nil || rec.total() <= 0 {
					continue
				}
				agg := domainAgg[domKey]
				if agg == nil {
					agg = &trafficCounters{}
					domainAgg[domKey] = agg
				}
				agg.add(rec.ProxyUp, rec.ProxyDown, rec.DirectUp, rec.DirectDown)
			}
			buckets = append(buckets, model.TrafficTimeBucket{
				Key:         dayKey,
				Label:       dayTime.Format("01/02"),
				ProxyBytes:  dayProxy,
				DirectBytes: dayDirect,
				TotalBytes:  dayProxy + dayDirect,
			})
		}
	}

	apps := make([]model.AppTrafficRankItem, 0, len(appAgg))
	for appKey, rec := range appAgg {
		tot := rec.total()
		if tot <= 0 {
			continue
		}
		apps = append(apps, model.AppTrafficRankItem{
			AppID:       appKey,
			Label:       normalizeDesktopAppLabel(appKey),
			ProcessPath: rec.ProcessPath,
			ProxyUp:     rec.ProxyUp,
			ProxyDown:   rec.ProxyDown,
			DirectUp:    rec.DirectUp,
			DirectDown:  rec.DirectDown,
			TotalBytes:  tot,
		})
	}
	sort.Slice(apps, func(i, j int) bool {
		if apps[i].TotalBytes != apps[j].TotalBytes {
			return apps[i].TotalBytes > apps[j].TotalBytes
		}
		return apps[i].AppID < apps[j].AppID
	})

	allDomains := make([]model.DomainTrafficRankItem, 0, len(domainAgg))
	for domKey, rec := range domainAgg {
		tot := rec.total()
		if tot <= 0 {
			continue
		}
		allDomains = append(allDomains, model.DomainTrafficRankItem{
			Domain:     domKey,
			ProxyUp:    rec.ProxyUp,
			ProxyDown:  rec.ProxyDown,
			DirectUp:   rec.DirectUp,
			DirectDown: rec.DirectDown,
			TotalBytes: tot,
		})
	}
	// Preserve top 50 by total PLUS top 50 proxy-only and top 50 direct-only so large direct
	// domains can never evict proxy domains (or vice versa) before UI mode filtering.
	selected := make(map[string]model.DomainTrafficRankItem, 64)
	pickTop := func(score func(model.DomainTrafficRankItem) int64) {
		cand := make([]model.DomainTrafficRankItem, 0, len(allDomains))
		for _, d := range allDomains {
			if score(d) > 0 {
				cand = append(cand, d)
			}
		}
		sort.Slice(cand, func(i, j int) bool {
			si, sj := score(cand[i]), score(cand[j])
			if si != sj {
				return si > sj
			}
			return cand[i].Domain < cand[j].Domain
		})
		if len(cand) > 50 {
			cand = cand[:50]
		}
		for _, d := range cand {
			selected[d.Domain] = d
		}
	}
	pickTop(func(d model.DomainTrafficRankItem) int64 { return d.TotalBytes })
	pickTop(func(d model.DomainTrafficRankItem) int64 { return d.ProxyUp + d.ProxyDown })
	pickTop(func(d model.DomainTrafficRankItem) int64 { return d.DirectUp + d.DirectDown })

	domains := make([]model.DomainTrafficRankItem, 0, len(selected))
	for _, d := range selected {
		domains = append(domains, d)
	}
	sort.Slice(domains, func(i, j int) bool {
		if domains[i].TotalBytes != domains[j].TotalBytes {
			return domains[i].TotalBytes > domains[j].TotalBytes
		}
		return domains[i].Domain < domains[j].Domain
	})

	// Legacy per-profile totals have no date, so never import them into a range.
	nodes := make(map[int64]model.NodeTrafficTotal)
	for offset := 0; offset < days; offset++ {
		day := formatDayKey(localNow.AddDate(0, 0, -offset))
		for id, delta := range s.data.DailyNodes[day] {
			total := nodes[id]
			total.TxBytes += delta.TxBytes
			total.RxBytes += delta.RxBytes
			nodes[id] = total
		}
	}
	return model.TrafficStatsResponse{
		NodeAttributionSinceMs: s.data.NodeAttributionSinceMs,
		Nodes:                  nodes,
		Range:                  normalized,
		TotalBytes:             totalPU + totalPD + totalDU + totalDD,
		ProxyUp:                totalPU,
		ProxyDown:              totalPD,
		DirectUp:               totalDU,
		DirectDown:             totalDD,
		Buckets:                buckets,
		Apps:                   apps,
		Domains:                domains,
	}
}
