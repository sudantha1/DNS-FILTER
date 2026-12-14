package resolver

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fluxdns/internal/model"
	"github.com/miekg/dns"
)

const (
	maxMetricKeys     = 4096
	maxGeoEntries     = 1500
	maxLogFileBytes   = 40 * 1024 * 1024 // 40 MB disk cap for 1GB VPS safety
	maxLogRetention   = 90 * 24 * time.Hour
	pendingFlushBatch = 32
)

type QueryEntry struct {
	TimestampMs int64              `json:"ts"`
	ClientIP    string             `json:"client_ip"`
	ClientID    string             `json:"client_id,omitempty"`
	Protocol    model.Protocol     `json:"protocol"`
	Domain      string             `json:"domain"`
	QType       string             `json:"qtype"`
	Status      model.ResponseType `json:"status"`
	Reason      string             `json:"reason,omitempty"`
	AnswerIP    string             `json:"answer_ip,omitempty"`
	Country     string             `json:"country,omitempty"`
	DNSSEC      bool               `json:"dnssec,omitempty"`
	LatencyMs   float64            `json:"latency_ms"`
}

type StatsSnapshot struct {
	TotalQueries   uint64  `json:"total_queries"`
	BlockedQueries uint64  `json:"blocked_queries"`
	CachedQueries  uint64  `json:"cached_queries"`
	ErrorQueries   uint64  `json:"error_queries"`
	HeapMB         float64 `json:"heap_mb"`
	Goroutines     int     `json:"goroutines"`
	LogSizeKB      float64 `json:"log_size_kb"`
}

type LogsPage struct {
	Items   []QueryEntry `json:"items"`
	Offset  int          `json:"offset"`
	Limit   int          `json:"limit"`
	HasMore bool         `json:"has_more"`
}

type CountItem struct {
	Name  string `json:"name"`
	Count uint64 `json:"count"`
}

type IPItem struct {
	IP       string `json:"ip"`
	Count    uint64 `json:"count"`
	ISP      string `json:"isp,omitempty"`
	Location string `json:"location,omitempty"`
	Country  string `json:"country,omitempty"`
}

type TimelinePoint struct {
	TimestampMs int64  `json:"ts"`
	Total       uint64 `json:"total"`
	Blocked     uint64 `json:"blocked"`
}

type CountryTraffic struct {
	Code       string   `json:"code"`
	Name       string   `json:"name"`
	Count      uint64   `json:"count"`
	TopDomains []string `json:"top_domains"`
}

type GAFAMStats struct {
	Google    uint64 `json:"google"`
	Meta      uint64 `json:"meta"`
	Amazon    uint64 `json:"amazon"`
	Apple     uint64 `json:"apple"`
	Microsoft uint64 `json:"microsoft"`
	Others    uint64 `json:"others"`
}

type AnalyticsSnapshot struct {
	Range            string           `json:"range"`
	Device           string           `json:"device"`
	AvailableDevices []string         `json:"available_devices"`
	TotalQueries     uint64           `json:"total_queries"`
	BlockedQueries   uint64           `json:"blocked_queries"`
	CachedQueries    uint64           `json:"cached_queries"`
	ErrorQueries     uint64           `json:"error_queries"`
	EncryptedQueries uint64           `json:"encrypted_queries"`
	DNSSECQueries    uint64           `json:"dnssec_queries"`
	HeapMB           float64          `json:"heap_mb"`
	Goroutines       int              `json:"goroutines"`
	Timeline         []TimelinePoint  `json:"timeline"`
	ResolvedDomains  []CountItem      `json:"resolved_domains"`
	BlockedDomains   []CountItem      `json:"blocked_domains"`
	BlockReasons     []CountItem      `json:"block_reasons"`
	Devices          []CountItem      `json:"devices"`
	ClientIPs        []IPItem         `json:"client_ips"`
	RootDomains      []CountItem      `json:"root_domains"`
	GAFAM            GAFAMStats       `json:"gafam"`
	Destinations     []CountryTraffic `json:"destinations"`
}

type geoInfo struct {
	Code     string `json:"code"`
	Country  string `json:"country"`
	City     string `json:"city"`
	ISP      string `json:"isp"`
	Resolved bool   `json:"resolved"`
}

type countryAgg struct {
	name    string
	count   uint64
	domains map[string]uint64
}

type StatsResolver struct {
	NextResolver

	logDir   string
	logPath  string
	geoPath  string

	total   atomic.Uint64
	blocked atomic.Uint64
	cached  atomic.Uint64
	errors  atomic.Uint64

	pendMu   sync.Mutex
	pending  []QueryEntry
	flushSig chan struct{}

	fileMu sync.RWMutex

	geoMu    sync.RWMutex
	geoCache map[string]*geoInfo
	geoDirty atomic.Bool
	geoQueue chan string

	stopCh chan struct{}
	wg     sync.WaitGroup
}

func NewStatsResolver(logDir string) *StatsResolver {
	if logDir == "" {
		logDir = "./data/logs"
	}
	_ = os.MkdirAll(logDir, 0o750)

	s := &StatsResolver{
		logDir:   logDir,
		logPath:  filepath.Join(logDir, "queries.ndjson"),
		geoPath:  filepath.Join(logDir, "geo_cache.json"),
		pending:  make([]QueryEntry, 0, pendingFlushBatch),
		flushSig: make(chan struct{}, 1),
		geoCache: make(map[string]*geoInfo),
		geoQueue: make(chan string, 128),
		stopCh:   make(chan struct{}),
	}

	s.loadGeoCache()

	s.wg.Add(2)
	go s.writerLoop()
	go s.geoWorker()
	return s
}

func (s *StatsResolver) Name() string { return "stats" }

func (s *StatsResolver) Close() {
	select {
	case <-s.stopCh:
		return
	default:
		close(s.stopCh)
	}
	s.wg.Wait()
	s.flushPending()
	s.saveGeoCache()
}

func (s *StatsResolver) Reset() error {
	s.total.Store(0)
	s.blocked.Store(0)
	s.cached.Store(0)
	s.errors.Store(0)

	s.pendMu.Lock()
	s.pending = s.pending[:0]
	s.pendMu.Unlock()

	s.fileMu.Lock()
	defer s.fileMu.Unlock()
	err := os.Remove(s.logPath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (s *StatsResolver) Resolve(ctx context.Context, req *model.Request) (*model.Response, error) {
	s.total.Add(1)

	resp, err := s.next.Resolve(ctx, req)
	elapsed := float64(time.Since(req.StartTime).Microseconds()) / 1000.0

	domain, qtype := "", ""
	if len(req.Req.Question) > 0 {
		domain = strings.ToLower(strings.TrimSuffix(req.Req.Question[0].Name, "."))
		qtype = dns.TypeToString[req.Req.Question[0].Qtype]
	}

	clientIPStr := ""
	if req.ClientIP != nil {
		clientIPStr = req.ClientIP.String()
		s.enqueueGeo(req.ClientIP)
	}

	entry := QueryEntry{
		TimestampMs: time.Now().UnixMilli(),
		ClientIP:    clientIPStr,
		ClientID:    req.ClientID,
		Protocol:    req.Protocol,
		Domain:      domain,
		QType:       qtype,
		LatencyMs:   elapsed,
	}

	isBlocked := false
	if err != nil {
		s.errors.Add(1)
		entry.Status = "ERROR"
		entry.Reason = err.Error()
	} else if resp != nil {
		entry.Status = resp.RType
		entry.Reason = resp.Reason
		if resp.Res != nil && resp.Res.AuthenticatedData {
			entry.DNSSEC = true
		}
		switch resp.RType {
		case model.ResponseBlocked, model.ResponseRebind:
			s.blocked.Add(1)
			isBlocked = true
		case model.ResponseCached, model.ResponseStale:
			s.cached.Add(1)
		}
		if !isBlocked && resp.Res != nil {
			if answerIP := firstPublicAnswerIP(resp.Res); answerIP != nil {
				entry.AnswerIP = answerIP.String()
				s.enqueueGeo(answerIP)
				if info := s.lookupGeo(answerIP.String()); info != nil && info.Code != "" {
					entry.Country = info.Code
				}
			}
		}
	}

	s.enqueueEntry(entry)
	return resp, err
}

func (s *StatsResolver) enqueueEntry(e QueryEntry) {
	s.pendMu.Lock()
	if len(s.pending) >= 2048 {
		// Safety cap under extreme flood: drop oldest buffered entry rather than spiking RAM.
		s.pending = s.pending[1:]
	}
	s.pending = append(s.pending, e)
	shouldFlush := len(s.pending) >= pendingFlushBatch
	s.pendMu.Unlock()

	if shouldFlush {
		select {
		case s.flushSig <- struct{}{}:
		default:
		}
	}
}

func (s *StatsResolver) writerLoop() {
	defer s.wg.Done()
	flushTicker := time.NewTicker(2 * time.Second)
	pruneTicker := time.NewTicker(30 * time.Minute)
	defer flushTicker.Stop()
	defer pruneTicker.Stop()

	for {
		select {
		case <-s.stopCh:
			return
		case <-s.flushSig:
			s.flushPending()
		case <-flushTicker.C:
			s.flushPending()
			if s.geoDirty.Swap(false) {
				s.saveGeoCache()
			}
		case <-pruneTicker.C:
			s.pruneLogsIfNeeded()
		}
	}
}

func (s *StatsResolver) flushPending() {
	s.pendMu.Lock()
	if len(s.pending) == 0 {
		s.pendMu.Unlock()
		return
	}
	batch := s.pending
	s.pending = make([]QueryEntry, 0, pendingFlushBatch)
	s.pendMu.Unlock()

	s.fileMu.Lock()
	defer s.fileMu.Unlock()

	if err := os.MkdirAll(s.logDir, 0o750); err != nil {
		log.Printf("[logs] mkdir error: %v", err)
		return
	}

	f, err := os.OpenFile(s.logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("[logs] open error: %v", err)
		return
	}
	bw := bufio.NewWriterSize(f, 32*1024)
	for i := range batch {
		b, err := json.Marshal(&batch[i])
		if err != nil {
			continue
		}
		_, _ = bw.Write(b)
		_ = bw.WriteByte('\n')
	}
	_ = bw.Flush()
	_ = f.Close()
}

func (s *StatsResolver) pruneLogsIfNeeded() {
	s.fileMu.Lock()
	defer s.fileMu.Unlock()

	fi, err := os.Stat(s.logPath)
	if err != nil || fi.Size() < maxLogFileBytes {
		return
	}

	cutoff := time.Now().Add(-maxLogRetention).UnixMilli()
	// Also drop the oldest ~25% by byte offset if still over limit after 90-day cutoff.
	skipBytes := fi.Size() / 4

	src, err := os.Open(s.logPath)
	if err != nil {
		return
	}
	defer src.Close()

	tmpPath := s.logPath + ".tmp"
	dst, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}

	bw := bufio.NewWriterSize(dst, 64*1024)
	scanner := bufio.NewScanner(src)
	scanner.Buffer(make([]byte, 64*1024), 512*1024)

	var seenBytes int64
	for scanner.Scan() {
		line := scanner.Bytes()
		seenBytes += int64(len(line)) + 1
		if seenBytes < skipBytes {
			continue
		}
		var e QueryEntry
		if err := json.Unmarshal(line, &e); err != nil {
			continue
		}
		if e.TimestampMs < cutoff {
			continue
		}
		_, _ = bw.Write(line)
		_ = bw.WriteByte('\n')
	}
	_ = bw.Flush()
	_ = dst.Close()
	_ = src.Close()

	if err := os.Rename(tmpPath, s.logPath); err != nil {
		_ = os.Remove(tmpPath)
	}
}

func (s *StatsResolver) Snapshot() StatsSnapshot {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	var sizeKB float64
	s.fileMu.RLock()
	if fi, err := os.Stat(s.logPath); err == nil {
		sizeKB = float64(fi.Size()) / 1024.0
	}
	s.fileMu.RUnlock()

	return StatsSnapshot{
		TotalQueries:   s.total.Load(),
		BlockedQueries: s.blocked.Load(),
		CachedQueries:  s.cached.Load(),
		ErrorQueries:   s.errors.Load(),
		HeapMB:         float64(m.HeapAlloc) / 1024 / 1024,
		Goroutines:     runtime.NumGoroutine(),
		LogSizeKB:      sizeKB,
	}
}

// QueryLogs reads paginated logs from newest to oldest directly from VPS disk storage.
// Constant low RAM regardless of total log size.
func (s *StatsResolver) QueryLogs(offset, limit int, filter, search, device string, afterTS int64) LogsPage {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}

	s.flushPending()

	filter = strings.ToUpper(strings.TrimSpace(filter))
	search = strings.ToLower(strings.TrimSpace(search))
	device = strings.TrimSpace(device)

	items := make([]QueryEntry, 0, limit)
	skipped := 0
	hasMore := false

	s.fileMu.RLock()
	_ = readLinesReverse(s.logPath, func(line []byte) bool {
		var e QueryEntry
		if err := json.Unmarshal(line, &e); err != nil {
			return true
		}

		// Live-poll mode: stop as soon as we reach already-seen timestamps
		if afterTS > 0 {
			if e.TimestampMs <= afterTS {
				return false
			}
			if !matchesLogFilter(&e, filter, search, device) {
				return true
			}
			items = append(items, e)
			return len(items) < limit
		}

		if !matchesLogFilter(&e, filter, search, device) {
			return true
		}
		if skipped < offset {
			skipped++
			return true
		}
		if len(items) < limit {
			items = append(items, e)
			return true
		}
		hasMore = true
		return false
	})
	s.fileMu.RUnlock()

	return LogsPage{
		Items:   items,
		Offset:  offset,
		Limit:   limit,
		HasMore: hasMore,
	}
}

func matchesLogFilter(e *QueryEntry, filter, search, device string) bool {
	if device != "" && device != "all" {
		dev := e.ClientID
		if dev == "" {
			dev = "Unidentified devices"
		}
		if dev != device {
			return false
		}
	}

	switch filter {
	case "BLOCKED":
		if e.Status != model.ResponseBlocked && e.Status != model.ResponseRebind {
			return false
		}
	case "CACHED":
		if e.Status != model.ResponseCached && e.Status != model.ResponseStale {
			return false
		}
	case "RESOLVED":
		if e.Status != model.ResponseResolved && e.Status != model.ResponseCustomDNS {
			return false
		}
	}

	if search != "" {
		if !strings.Contains(strings.ToLower(e.Domain), search) &&
			!strings.Contains(strings.ToLower(e.Reason), search) &&
			!strings.Contains(strings.ToLower(e.ClientIP), search) &&
			!strings.Contains(strings.ToLower(e.ClientID), search) &&
			!strings.Contains(strings.ToLower(e.AnswerIP), search) {
			return false
		}
	}
	return true
}

func parseTimeRange(rangeKey string, now time.Time) (normKey string, cutoffMs int64, bucketDur time.Duration, bucketCount int) {
	switch strings.ToLower(strings.TrimSpace(rangeKey)) {
	case "30m":
		return "30m", now.Add(-30 * time.Minute).UnixMilli(), time.Minute, 30
	case "6h":
		return "6h", now.Add(-6 * time.Hour).UnixMilli(), 10 * time.Minute, 36
	case "24h", "1d":
		return "24h", now.Add(-24 * time.Hour).UnixMilli(), time.Hour, 24
	case "7d":
		return "7d", now.Add(-7 * 24 * time.Hour).UnixMilli(), 6 * time.Hour, 28
	case "30d":
		return "30d", now.Add(-30 * 24 * time.Hour).UnixMilli(), 24 * time.Hour, 30
	case "90d", "3m":
		return "90d", now.Add(-90 * 24 * time.Hour).UnixMilli(), 3 * 24 * time.Hour, 30
	case "all":
		return "all", 0, 24 * time.Hour, 30
	default:
		return "24h", now.Add(-24 * time.Hour).UnixMilli(), time.Hour, 24
	}
}

// Analytics streams persisted disk logs for the requested time window and optional device filter.
func (s *StatsResolver) Analytics(rangeKey, device string) AnalyticsSnapshot {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	s.flushPending()

	now := time.Now()
	normRange, cutoffMs, bucketDur, bucketCount := parseTimeRange(rangeKey, now)
	device = strings.TrimSpace(device)
	if device == "all" {
		device = ""
	}

	bucketMs := bucketDur.Milliseconds()
	endBucketMs := (now.UnixMilli() / bucketMs) * bucketMs
	startBucketMs := endBucketMs - int64(bucketCount-1)*bucketMs

	timeline := make([]TimelinePoint, bucketCount)
	for i := range bucketCount {
		timeline[i].TimestampMs = startBucketMs + int64(i)*bucketMs
	}

	resolvedDom := make(map[string]uint64)
	blockedDom := make(map[string]uint64)
	blockReasons := make(map[string]uint64)
	devicesMap := make(map[string]uint64)
	allDevicesSet := make(map[string]struct{})
	clientIPs := make(map[string]uint64)
	rootDomains := make(map[string]uint64)
	destByPrefix := make(map[string]map[string]uint64)

	var (
		totalQ     uint64
		blockedQ   uint64
		cachedQ    uint64
		errorQ     uint64
		encryptedQ uint64
		dnssecQ    uint64
		gafam      GAFAMStats
	)

	s.fileMu.RLock()
	_ = readLinesReverse(s.logPath, func(line []byte) bool {
		var e QueryEntry
		if err := json.Unmarshal(line, &e); err != nil {
			return true
		}

		// Stop early when scanning backwards past the requested window (15s skew buffer)
		if cutoffMs > 0 && e.TimestampMs < cutoffMs-15000 {
			return false
		}
		if cutoffMs > 0 && e.TimestampMs < cutoffMs {
			return true
		}

		dev := e.ClientID
		if dev == "" {
			dev = "Unidentified devices"
		}
		allDevicesSet[dev] = struct{}{}

		if device != "" && dev != device {
			return true
		}

		totalQ++
		if e.Protocol == model.ProtoDoT || e.Protocol == model.ProtoDoH {
			encryptedQ++
		}
		if e.DNSSEC {
			dnssecQ++
		}

		isBlocked := e.Status == model.ResponseBlocked || e.Status == model.ResponseRebind
		if isBlocked {
			blockedQ++
		} else if e.Status == model.ResponseCached || e.Status == model.ResponseStale {
			cachedQ++
		} else if e.Status == "ERROR" {
			errorQ++
		}

		// Timeline bucket
		if e.TimestampMs >= startBucketMs {
			idx := int((e.TimestampMs - startBucketMs) / bucketMs)
			if idx >= 0 && idx < bucketCount {
				timeline[idx].Total++
				if isBlocked {
					timeline[idx].Blocked++
				}
			}
		}

		// Domain & reason counters
		if e.Domain != "" {
			if isBlocked {
				incBounded(blockedDom, e.Domain)
				reason := strings.TrimSpace(e.Reason)
				if reason == "" {
					reason = "Blocklist"
				}
				incBounded(blockReasons, reason)
			} else if e.Status != "ERROR" {
				incBounded(resolvedDom, e.Domain)
			}

			if root := extractRootDomain(e.Domain); root != "" {
				incBounded(rootDomains, root)
				classifyGAFAM(&gafam, root)
			}
		}

		incBounded(devicesMap, dev)
		if e.ClientIP != "" {
			incBounded(clientIPs, e.ClientIP)
			if ip := net.ParseIP(e.ClientIP); ip != nil {
				s.enqueueGeo(ip)
			}
		}

		if !isBlocked && e.AnswerIP != "" && e.Domain != "" {
			if ip := net.ParseIP(e.AnswerIP); ip != nil {
				s.enqueueGeo(ip)
				if prefix := geoKey(ip); prefix != "" {
					dm, ok := destByPrefix[prefix]
					if !ok && len(destByPrefix) < maxGeoEntries {
						dm = make(map[string]uint64)
						destByPrefix[prefix] = dm
					}
					if dm != nil {
						if _, exists := dm[e.Domain]; exists || len(dm) < 40 {
							dm[e.Domain]++
						}
					}
				}
			}
		}

		return true
	})
	s.fileMu.RUnlock()

	availDevices := make([]string, 0, len(allDevicesSet))
	for d := range allDevicesSet {
		availDevices = append(availDevices, d)
	}
	slices.Sort(availDevices)

	ipsTop := topN(clientIPs, 10)
	ipItems := make([]IPItem, 0, len(ipsTop))
	for _, item := range ipsTop {
		ipItem := IPItem{IP: item.Name, Count: item.Count}
		if info := s.lookupGeo(item.Name); info != nil && info.Resolved {
			ipItem.ISP = info.ISP
			ipItem.Country = info.Code
			if info.City != "" && info.Country != "" {
				ipItem.Location = info.City + ", " + info.Country
			} else {
				ipItem.Location = info.Country
			}
		}
		ipItems = append(ipItems, ipItem)
	}

	countryMap := make(map[string]*countryAgg)
	for prefix, domCounts := range destByPrefix {
		info := s.lookupGeoByKey(prefix)
		if info == nil || info.Code == "" {
			continue
		}
		agg, ok := countryMap[info.Code]
		if !ok {
			agg = &countryAgg{name: info.Country, domains: make(map[string]uint64)}
			countryMap[info.Code] = agg
		}
		for dom, cnt := range domCounts {
			agg.count += cnt
			agg.domains[dom] += cnt
		}
	}

	dests := make([]CountryTraffic, 0, len(countryMap))
	for code, agg := range countryMap {
		topDoms := topN(agg.domains, 5)
		names := make([]string, 0, len(topDoms))
		for _, td := range topDoms {
			names = append(names, td.Name)
		}
		dests = append(dests, CountryTraffic{
			Code:       code,
			Name:       agg.name,
			Count:      agg.count,
			TopDomains: names,
		})
	}
	slices.SortFunc(dests, func(a, b CountryTraffic) int {
		if b.Count > a.Count {
			return 1
		}
		if b.Count < a.Count {
			return -1
		}
		return strings.Compare(a.Code, b.Code)
	})

	return AnalyticsSnapshot{
		Range:            normRange,
		Device:           device,
		AvailableDevices: availDevices,
		TotalQueries:     totalQ,
		BlockedQueries:   blockedQ,
		CachedQueries:    cachedQ,
		ErrorQueries:     errorQ,
		EncryptedQueries: encryptedQ,
		DNSSECQueries:    dnssecQ,
		HeapMB:           float64(m.HeapAlloc) / 1024 / 1024,
		Goroutines:       runtime.NumGoroutine(),
		Timeline:         timeline,
		ResolvedDomains:  topN(resolvedDom, 12),
		BlockedDomains:   topN(blockedDom, 12),
		BlockReasons:     topN(blockReasons, 10),
		Devices:          topN(devicesMap, 10),
		ClientIPs:        ipItems,
		RootDomains:      topN(rootDomains, 12),
		GAFAM:            gafam,
		Destinations:     dests,
	}
}

// readLinesReverse reads a newline-delimited file from end to start using O(1) RAM.
func readLinesReverse(path string, fn func(line []byte) bool) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return err
	}
	pos := fi.Size()
	if pos == 0 {
		return nil
	}

	const chunkSize = 32 * 1024
	buf := make([]byte, chunkSize)
	var leftover []byte

	for pos > 0 {
		readLen := int64(chunkSize)
		if pos < readLen {
			readLen = pos
		}
		pos -= readLen
		n, err := f.ReadAt(buf[:readLen], pos)
		if err != nil && err != io.EOF {
			return err
		}

		chunk := make([]byte, n+len(leftover))
		copy(chunk, buf[:n])
		copy(chunk[n:], leftover)

		end := len(chunk)
		for i := len(chunk) - 1; i >= 0; i-- {
			if chunk[i] == '\n' {
				line := chunk[i+1 : end]
				if len(line) > 0 {
					if !fn(line) {
						return nil
					}
				}
				end = i
			}
		}
		leftover = append([]byte(nil), chunk[:end]...)
	}

	if len(leftover) > 0 {
		fn(leftover)
	}
	return nil
}

func incBounded(m map[string]uint64, key string) {
	if _, ok := m[key]; ok || len(m) < maxMetricKeys {
		m[key]++
	}
}

func topN(m map[string]uint64, n int) []CountItem {
	items := make([]CountItem, 0, len(m))
	for k, v := range m {
		items = append(items, CountItem{Name: k, Count: v})
	}
	slices.SortFunc(items, func(a, b CountItem) int {
		if b.Count > a.Count {
			return 1
		}
		if b.Count < a.Count {
			return -1
		}
		return strings.Compare(a.Name, b.Name)
	})
	if len(items) > n {
		items = items[:n]
	}
	return items
}

func firstPublicAnswerIP(msg *dns.Msg) net.IP {
	for _, rr := range msg.Answer {
		if a, ok := rr.(*dns.A); ok && !isNonPublic(a.A) {
			return a.A
		}
	}
	for _, rr := range msg.Answer {
		if aaaa, ok := rr.(*dns.AAAA); ok && !isNonPublic(aaaa.AAAA) {
			return aaaa.AAAA
		}
	}
	return nil
}

func extractRootDomain(domain string) string {
	parts := strings.Split(strings.Trim(domain, "."), ".")
	if len(parts) < 2 {
		return domain
	}
	last := parts[len(parts)-1]
	prev := parts[len(parts)-2]
	if len(parts) >= 3 && len(last) == 2 && (prev == "co" || prev == "com" || prev == "net" || prev == "org" || prev == "gov" || prev == "ac" || prev == "edu") {
		return strings.Join(parts[len(parts)-3:], ".")
	}
	return prev + "." + last
}

func classifyGAFAM(g *GAFAMStats, root string) {
	switch root {
	case "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "googlevideo.com",
		"youtube.com", "youtu.be", "ytimg.com", "ggpht.com", "doubleclick.net", "googlesyndication.com",
		"googleadservices.com", "google-analytics.com", "android.com", "gvt1.com", "gvt2.com", "firebaseio.com", "app-measurement.com":
		g.Google++
	case "facebook.com", "fbcdn.net", "fb.com", "fbsbx.com", "instagram.com", "cdninstagram.com",
		"whatsapp.net", "whatsapp.com", "messenger.com", "meta.com", "oculus.com":
		g.Meta++
	case "amazon.com", "amazonaws.com", "cloudfront.net", "awsstatic.com", "a2z.com", "primevideo.com", "twitch.tv", "ttvnw.net":
		g.Amazon++
	case "apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com", "aaplimg.com", "apple-dns.net":
		g.Apple++
	case "microsoft.com", "msn.com", "live.com", "office.com", "office365.com", "windows.com",
		"windowsupdate.com", "azure.com", "bing.com", "github.com", "githubusercontent.com", "linkedin.com", "skype.com", "xboxlive.com":
		g.Microsoft++
	default:
		g.Others++
	}
}

// --- Persistent Non-Blocking GeoIP Cache ---

func geoKey(ip net.IP) string {
	if ip == nil || isNonPublic(ip) {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.Mask(net.CIDRMask(24, 32)).String()
	}
	if len(ip) == net.IPv6len {
		return ip.Mask(net.CIDRMask(48, 128)).String()
	}
	return ""
}

func (s *StatsResolver) loadGeoCache() {
	data, err := os.ReadFile(s.geoPath)
	if err != nil {
		return
	}
	var saved map[string]*geoInfo
	if err := json.Unmarshal(data, &saved); err == nil && saved != nil {
		s.geoMu.Lock()
		s.geoCache = saved
		s.geoMu.Unlock()
	}
}

func (s *StatsResolver) saveGeoCache() {
	s.geoMu.RLock()
	cp := make(map[string]*geoInfo, len(s.geoCache))
	for k, v := range s.geoCache {
		if v != nil && v.Resolved {
			cp[k] = v
		}
	}
	s.geoMu.RUnlock()

	if len(cp) == 0 {
		return
	}
	data, err := json.Marshal(cp)
	if err != nil {
		return
	}
	tmp := s.geoPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err == nil {
		_ = os.Rename(tmp, s.geoPath)
	}
}

func (s *StatsResolver) enqueueGeo(ip net.IP) {
	key := geoKey(ip)
	if key == "" {
		return
	}
	s.geoMu.RLock()
	_, exists := s.geoCache[key]
	s.geoMu.RUnlock()
	if exists {
		return
	}

	s.geoMu.Lock()
	if _, exists := s.geoCache[key]; exists || len(s.geoCache) >= maxGeoEntries {
		s.geoMu.Unlock()
		return
	}
	s.geoCache[key] = &geoInfo{}
	s.geoMu.Unlock()

	select {
	case s.geoQueue <- ip.String():
	default:
	}
}

func (s *StatsResolver) lookupGeo(ipStr string) *geoInfo {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return nil
	}
	return s.lookupGeoByKey(geoKey(ip))
}

func (s *StatsResolver) lookupGeoByKey(key string) *geoInfo {
	if key == "" {
		return nil
	}
	s.geoMu.RLock()
	info := s.geoCache[key]
	s.geoMu.RUnlock()
	return info
}

func (s *StatsResolver) geoWorker() {
	defer s.wg.Done()
	client := &http.Client{Timeout: 4 * time.Second}
	limiter := time.NewTicker(1500 * time.Millisecond)
	defer limiter.Stop()

	for {
		select {
		case <-s.stopCh:
			return
		case ipStr := <-s.geoQueue:
			select {
			case <-s.stopCh:
				return
			case <-limiter.C:
			}

			ip := net.ParseIP(ipStr)
			key := geoKey(ip)
			if key == "" {
				continue
			}

			resp, err := client.Get("http://ip-api.com/json/" + ipStr + "?fields=status,country,countryCode,city,isp")
			if err != nil {
				continue
			}
			var data struct {
				Status      string `json:"status"`
				Country     string `json:"country"`
				CountryCode string `json:"countryCode"`
				City        string `json:"city"`
				ISP         string `json:"isp"`
			}
			err = json.NewDecoder(resp.Body).Decode(&data)
			_ = resp.Body.Close()
			if err != nil || data.Status != "success" {
				continue
			}

			s.geoMu.Lock()
			s.geoCache[key] = &geoInfo{
				Code:     data.CountryCode,
				Country:  data.Country,
				City:     data.City,
				ISP:      data.ISP,
				Resolved: true,
			}
			s.geoMu.Unlock()
			s.geoDirty.Store(true)
		}
	}
}
