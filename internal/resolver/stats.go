package resolver

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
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
	maxMetricKeys = 4096
	maxGeoEntries = 1000
)

type QueryEntry struct {
	Timestamp string             `json:"timestamp"`
	ClientIP  string             `json:"client_ip"`
	ClientID  string             `json:"client_id,omitempty"`
	Protocol  model.Protocol     `json:"protocol"`
	Domain    string             `json:"domain"`
	QType     string             `json:"qtype"`
	Status    model.ResponseType `json:"status"`
	Reason    string             `json:"reason"`
	AnswerIP  string             `json:"answer_ip,omitempty"`
	Country   string             `json:"country,omitempty"`
	LatencyMs float64            `json:"latency_ms"`
}

type StatsSnapshot struct {
	TotalQueries   uint64       `json:"total_queries"`
	BlockedQueries uint64       `json:"blocked_queries"`
	CachedQueries  uint64       `json:"cached_queries"`
	ErrorQueries   uint64       `json:"error_queries"`
	HeapMB         float64      `json:"heap_mb"`
	Goroutines     int          `json:"goroutines"`
	Recent         []QueryEntry `json:"recent"`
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
	Label   string `json:"label"`
	Total   uint64 `json:"total"`
	Blocked uint64 `json:"blocked"`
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
	Code     string
	Country  string
	City     string
	ISP      string
	Pending  bool
	Resolved bool
}

type minuteBucket struct {
	minuteUnix int64
	total      uint64
	blocked    uint64
}

type countryAgg struct {
	name    string
	count   uint64
	domains map[string]uint64
}

type StatsResolver struct {
	NextResolver

	total     atomic.Uint64
	blocked   atomic.Uint64
	cached    atomic.Uint64
	errors    atomic.Uint64
	encrypted atomic.Uint64
	dnssec    atomic.Uint64

	mu            sync.Mutex
	ring          []QueryEntry
	cursor        int
	full          bool
	timeline      []minuteBucket
	resolvedDom   map[string]uint64
	blockedDom    map[string]uint64
	blockReasons  map[string]uint64
	devices       map[string]uint64
	clientIPs     map[string]uint64
	rootDomains   map[string]uint64
	gafam         GAFAMStats
	destByPrefix  map[string]map[string]uint64 // answerIP /24 prefix -> domain -> count

	geoMu    sync.RWMutex
	geoCache map[string]*geoInfo
	geoQueue chan string
}

func NewStatsResolver(ringSize int) *StatsResolver {
	if ringSize < 300 {
		ringSize = 300
	}
	s := &StatsResolver{
		ring:         make([]QueryEntry, ringSize),
		timeline:     make([]minuteBucket, 30),
		resolvedDom:  make(map[string]uint64),
		blockedDom:   make(map[string]uint64),
		blockReasons: make(map[string]uint64),
		devices:      make(map[string]uint64),
		clientIPs:    make(map[string]uint64),
		rootDomains:  make(map[string]uint64),
		destByPrefix: make(map[string]map[string]uint64),
		geoCache:     make(map[string]*geoInfo),
		geoQueue:     make(chan string, 128),
	}
	go s.geoWorker()
	return s
}

func (s *StatsResolver) Name() string { return "stats" }

func (s *StatsResolver) Reset() {
	s.total.Store(0)
	s.blocked.Store(0)
	s.cached.Store(0)
	s.errors.Store(0)
	s.encrypted.Store(0)
	s.dnssec.Store(0)

	s.mu.Lock()
	for i := range s.ring {
		s.ring[i] = QueryEntry{}
	}
	s.cursor = 0
	s.full = false
	s.timeline = make([]minuteBucket, 30)
	s.resolvedDom = make(map[string]uint64)
	s.blockedDom = make(map[string]uint64)
	s.blockReasons = make(map[string]uint64)
	s.devices = make(map[string]uint64)
	s.clientIPs = make(map[string]uint64)
	s.rootDomains = make(map[string]uint64)
	s.gafam = GAFAMStats{}
	s.destByPrefix = make(map[string]map[string]uint64)
	s.mu.Unlock()
}

func (s *StatsResolver) Resolve(ctx context.Context, req *model.Request) (*model.Response, error) {
	s.total.Add(1)
	if req.Protocol == model.ProtoDoT || req.Protocol == model.ProtoDoH {
		s.encrypted.Add(1)
	}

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
		Timestamp: time.Now().Format("15:04:05"),
		ClientIP:  clientIPStr,
		ClientID:  req.ClientID,
		Protocol:  req.Protocol,
		Domain:    domain,
		QType:     qtype,
		LatencyMs: elapsed,
	}

	isBlocked := false
	var answerIP net.IP

	if err != nil {
		s.errors.Add(1)
		entry.Status = "ERROR"
		entry.Reason = err.Error()
	} else if resp != nil {
		entry.Status = resp.RType
		entry.Reason = resp.Reason
		if resp.Res != nil && resp.Res.AuthenticatedData {
			s.dnssec.Add(1)
		}
		switch resp.RType {
		case model.ResponseBlocked, model.ResponseRebind:
			s.blocked.Add(1)
			isBlocked = true
		case model.ResponseCached, model.ResponseStale:
			s.cached.Add(1)
		}
		if !isBlocked && resp.Res != nil {
			answerIP = firstPublicAnswerIP(resp.Res)
			if answerIP != nil {
				entry.AnswerIP = answerIP.String()
				s.enqueueGeo(answerIP)
				if info := s.lookupGeo(answerIP.String()); info != nil && info.Code != "" {
					entry.Country = info.Code
				}
			}
		}
	}

	s.record(entry, isBlocked, answerIP)
	return resp, err
}

func (s *StatsResolver) record(e QueryEntry, isBlocked bool, answerIP net.IP) {
	nowMin := time.Now().Unix() / 60
	root := extractRootDomain(e.Domain)

	s.mu.Lock()
	defer s.mu.Unlock()

	// 1. Ring buffer for Logs tab
	s.ring[s.cursor] = e
	s.cursor = (s.cursor + 1) % len(s.ring)
	if s.cursor == 0 {
		s.full = true
	}

	// 2. Minute timeline bucket (30-min rolling window)
	slot := int(nowMin % int64(len(s.timeline)))
	if s.timeline[slot].minuteUnix != nowMin {
		s.timeline[slot] = minuteBucket{minuteUnix: nowMin}
	}
	s.timeline[slot].total++
	if isBlocked {
		s.timeline[slot].blocked++
	}

	// 3. Domain & Reason counters (bounded map growth)
	if e.Domain != "" {
		if isBlocked {
			incBounded(s.blockedDom, e.Domain)
			reason := strings.TrimSpace(e.Reason)
			if reason == "" {
				reason = "Blocklist"
			}
			incBounded(s.blockReasons, reason)
		} else if e.Status != "ERROR" {
			incBounded(s.resolvedDom, e.Domain)
		}
		if root != "" {
			incBounded(s.rootDomains, root)
			classifyGAFAM(&s.gafam, root)
		}
	}

	// 4. Devices & Client IPs
	dev := e.ClientID
	if dev == "" {
		dev = "Unidentified devices"
	}
	incBounded(s.devices, dev)

	if e.ClientIP != "" {
		incBounded(s.clientIPs, e.ClientIP)
	}

	// 5. Destination IP /24 -> domain counts for Traffic Destination world map
	if answerIP != nil && e.Domain != "" {
		prefix := geoKey(answerIP)
		if prefix != "" {
			domMap, ok := s.destByPrefix[prefix]
			if !ok {
				if len(s.destByPrefix) < maxGeoEntries {
					domMap = make(map[string]uint64)
					s.destByPrefix[prefix] = domMap
				}
			}
			if domMap != nil {
				if _, exists := domMap[e.Domain]; exists || len(domMap) < 40 {
					domMap[e.Domain]++
				}
			}
		}
	}
}

func (s *StatsResolver) Snapshot() StatsSnapshot {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	s.mu.Lock()
	var recent []QueryEntry
	if s.full {
		recent = make([]QueryEntry, 0, len(s.ring))
		for i := range len(s.ring) {
			idx := (s.cursor - 1 - i + len(s.ring)) % len(s.ring)
			recent = append(recent, s.ring[idx])
		}
	} else {
		recent = make([]QueryEntry, 0, s.cursor)
		for i := s.cursor - 1; i >= 0; i-- {
			recent = append(recent, s.ring[i])
		}
	}
	s.mu.Unlock()

	return StatsSnapshot{
		TotalQueries:   s.total.Load(),
		BlockedQueries: s.blocked.Load(),
		CachedQueries:  s.cached.Load(),
		ErrorQueries:   s.errors.Load(),
		HeapMB:         float64(m.HeapAlloc) / 1024 / 1024,
		Goroutines:     runtime.NumGoroutine(),
		Recent:         recent,
	}
}

func (s *StatsResolver) Analytics() AnalyticsSnapshot {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	nowMin := time.Now().Unix() / 60

	s.mu.Lock()
	// Build ordered 30-minute timeline
	tlMap := make(map[int64]minuteBucket, len(s.timeline))
	for _, b := range s.timeline {
		if b.minuteUnix > 0 {
			tlMap[b.minuteUnix] = b
		}
	}
	timeline := make([]TimelinePoint, 0, 30)
	for i := 29; i >= 0; i-- {
		minTS := nowMin - int64(i)
		b := tlMap[minTS]
		timeline = append(timeline, TimelinePoint{
			Label:   time.Unix(minTS*60, 0).Format("15:04"),
			Total:   b.total,
			Blocked: b.blocked,
		})
	}

	resolvedTop := topN(s.resolvedDom, 12)
	blockedTop := topN(s.blockedDom, 12)
	reasonsTop := topN(s.blockReasons, 10)
	devicesTop := topN(s.devices, 10)
	rootsTop := topN(s.rootDomains, 12)
	ipsTop := topN(s.clientIPs, 10)
	gafam := s.gafam

	// Snapshot destination prefix map before releasing lock
	destSnap := make(map[string]map[string]uint64, len(s.destByPrefix))
	for p, dm := range s.destByPrefix {
		cp := make(map[string]uint64, len(dm))
		for d, c := range dm {
			cp[d] = c
		}
		destSnap[p] = cp
	}
	s.mu.Unlock()

	// Enrich client IPs with GeoIP ISP + City/Country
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

	// Aggregate Traffic Destination by Country
	countryMap := make(map[string]*countryAgg)
	for prefix, domCounts := range destSnap {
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
		TotalQueries:     s.total.Load(),
		BlockedQueries:   s.blocked.Load(),
		CachedQueries:    s.cached.Load(),
		ErrorQueries:     s.errors.Load(),
		EncryptedQueries: s.encrypted.Load(),
		DNSSECQueries:    s.dnssec.Load(),
		HeapMB:           float64(m.HeapAlloc) / 1024 / 1024,
		Goroutines:       runtime.NumGoroutine(),
		Timeline:         timeline,
		ResolvedDomains:  resolvedTop,
		BlockedDomains:   blockedTop,
		BlockReasons:     reasonsTop,
		Devices:          devicesTop,
		ClientIPs:        ipItems,
		RootDomains:      rootsTop,
		GAFAM:            gafam,
		Destinations:     dests,
	}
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

// --- Lightweight Non-Blocking GeoIP Cache (Zero impact on DNS latency) ---

func geoKey(ip net.IP) string {
	if ip == nil || isNonPublic(ip) {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		masked := v4.Mask(net.CIDRMask(24, 32))
		return masked.String()
	}
	if len(ip) == net.IPv6len {
		masked := ip.Mask(net.CIDRMask(48, 128))
		return masked.String()
	}
	return ""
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
	s.geoCache[key] = &geoInfo{Pending: true}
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
	client := &http.Client{Timeout: 4 * time.Second}
	limiter := time.NewTicker(1500 * time.Millisecond) // Respect free ip-api.com 45 req/min limit
	defer limiter.Stop()

	for ipStr := range s.geoQueue {
		<-limiter.C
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
	}
}
