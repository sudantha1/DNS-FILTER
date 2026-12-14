package resolver

import (
	"context"
	"fmt"
	"log"
	"net"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fluxdns/internal/blocklist"
	"fluxdns/internal/config"
	"fluxdns/internal/model"
	"github.com/miekg/dns"
)

type namedMatcher struct {
	name       string
	url        string
	isParental bool
	matcher    *blocklist.Matcher
}

type ListStat struct {
	Name  string `json:"name"`
	URL   string `json:"url"`
	Count int    `json:"count"`
}

type blockingState struct {
	enabled   bool
	blockType string
	blockTTL  uint32
	parental  config.ParentalConfig
	matchers  []namedMatcher
	allow     *blocklist.Matcher
	listStats []ListStat
	totalEx   int
	totalWc   int
}

type BlockingStatus struct {
	Enabled          bool       `json:"enabled"`
	BlockType        string     `json:"block_type"`
	DenylistExact    int        `json:"denylist_exact"`
	DenylistWildcard int        `json:"denylist_wildcard"`
	AllowlistExact   int        `json:"allowlist_exact"`
	AllowlistWild    int        `json:"allowlist_wildcard"`
	Lists            []ListStat `json:"lists"`
	Refreshing       bool       `json:"refreshing"`
	LastRefresh      string     `json:"last_refresh"`
	LastError        string     `json:"last_error,omitempty"`
}

var knownListNames = map[string]string{
	"https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/light-onlydomains.txt":  "HaGeZi Light",
	"https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt":    "HaGeZi Pro",
	"https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif.mini-onlydomains.txt": "Threat Intelligence Feeds",
	"https://small.oisd.nl/domainswild2":                                                       "OISD Small",
	"https://big.oisd.nl/domainswild2":                                                         "OISD Big",
	"https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt":                       "AdGuard DNS Filter",
	"https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts":                         "StevenBlack Hosts",
	"https://v.firebog.net/hosts/Easyprivacy.txt":                                              "EasyPrivacy",
	"https://phishing.army/download/phishing_army_blocklist.txt":                               "Phishing Army",
}

var parentalAppDomains = map[string][]string{
	"tiktok":    {"tiktok.com", "tiktokcdn.com", "tiktokv.com", "musical.ly", "bytedance.com", "byteoversea.com", "ibytedtos.com"},
	"x":         {"x.com", "twitter.com", "twimg.com", "t.co", "twttr.com"},
	"instagram": {"instagram.com", "cdninstagram.com", "ig.me"},
	"tinder":    {"tinder.com", "gotinder.com", "tindersparks.com"},
	"snapchat":  {"snapchat.com", "sc-cdn.net", "snap-dev.net", "snapkit.co"},
	"reddit":    {"reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"},
	"facebook":  {"facebook.com", "fb.com", "fbcdn.net", "fbsbx.com", "messenger.com", "m.me"},
	"youtube":   {"youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "youtube-nocookie.com"},
	"telegram":  {"telegram.org", "t.me", "telegram.me", "tdesktop.com", "telesco.pe"},
	"roblox":    {"roblox.com", "rbxcdn.com", "rbx.com"},
	"tumblr":    {"tumblr.com", "txmblr.com"},
	"twitch":    {"twitch.tv", "ttvnw.net", "jtvnw.net"},
	"discord":   {"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discord.media"},
}

var parentalAppNames = map[string]string{
	"tiktok": "TikTok", "x": "X (Twitter)", "instagram": "Instagram", "tinder": "Tinder",
	"snapchat": "Snapchat", "reddit": "Reddit", "facebook": "Facebook", "youtube": "YouTube",
	"telegram": "Telegram", "roblox": "Roblox", "tumblr": "Tumblr", "twitch": "Twitch", "discord": "Discord",
}

var parentalCategorySources = map[string]struct {
	name    string
	urls    []string
	domains []string
}{
	"adult": {
		name:    "Category: Adult Content",
		urls:    []string{"https://nsfw.oisd.nl/domainswild2"},
		domains: []string{"pornhub.com", "xvideos.com", "xnxx.com", "xhamster.com", "redtube.com", "youporn.com", "onlyfans.com"},
	},
	"gambling": {
		name:    "Category: Gambling",
		urls:    []string{"https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/gambling.mini-onlydomains.txt"},
		domains: []string{"bet365.com", "1xbet.com", "draftkings.com", "fanduel.com", "pokerstars.com", "betway.com"},
	},
	"dating": {
		name:    "Category: Dating",
		domains: []string{"tinder.com", "bumble.com", "hinge.co", "badoo.com", "okcupid.com", "match.com", "pof.com", "grindr.com"},
	},
	"piracy": {
		name:    "Category: Piracy",
		domains: []string{"thepiratebay.org", "1337x.to", "yts.mx", "rarbg.to", "nyaa.si", "fitgirl-repacks.site", "torrentz2.eu", "fmoviesz.to"},
	},
	"gaming": {
		name:    "Category: Online Gaming",
		domains: []string{"steampowered.com", "steamcommunity.com", "epicgames.com", "roblox.com", "xboxlive.com", "playstation.net", "riotgames.com", "battle.net", "ea.com", "garena.com"},
	},
	"social": {
		name:    "Category: Social Media",
		domains: []string{"facebook.com", "fbcdn.net", "instagram.com", "cdninstagram.com", "tiktok.com", "tiktokcdn.com", "x.com", "twitter.com", "snapchat.com", "reddit.com", "pinterest.com", "tumblr.com"},
	},
	"remote": {
		name:    "Category: Remote Access",
		domains: []string{"anydesk.com", "teamviewer.com", "rustdesk.com", "ultraviewer.net", "parsec.app", "logmein.com"},
	},
}

var safeSearchTargets = map[string]string{
	"google.com":         "forcesafesearch.google.com.",
	"www.google.com":     "forcesafesearch.google.com.",
	"bing.com":           "strict.bing.com.",
	"www.bing.com":       "strict.bing.com.",
	"duckduckgo.com":     "safe.duckduckgo.com.",
	"www.duckduckgo.com": "safe.duckduckgo.com.",
	"youtube.com":        "restrict.youtube.com.",
	"www.youtube.com":    "restrict.youtube.com.",
	"m.youtube.com":      "restrict.youtube.com.",
}

type BlockingResolver struct {
	NextResolver

	store    *config.Store
	cacheDir string
	state    atomic.Pointer[blockingState]

	refreshMu   sync.Mutex
	refreshing  atomic.Bool
	lastRefresh atomic.Value
	lastErr     atomic.Value

	lastFingerprint string
}

func NewBlockingResolver(ctx context.Context, store *config.Store, cacheDir string) *BlockingResolver {
	cfg := store.Get()
	r := &BlockingResolver{
		store:    store,
		cacheDir: cacheDir,
	}
	r.lastRefresh.Store("never")
	r.lastErr.Store("")

	r.state.Store(&blockingState{
		enabled:   cfg.Blocking.Enabled,
		blockType: cfg.Blocking.BlockType,
		blockTTL:  cfg.Blocking.BlockTTLSec,
		parental:  cfg.Parental,
		allow:     &blocklist.Matcher{},
		listStats: []ListStat{},
	})

	go r.reloadLists(ctx, cfg, false)

	store.OnChange(func(next *config.Config) {
		r.onConfigChange(ctx, next)
	})

	go func() {
		ticker := time.NewTicker(4 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				r.reloadLists(ctx, store.Get(), true)
			}
		}
	}()

	return r
}

func (r *BlockingResolver) Name() string { return "blocking" }

func listsFingerprint(cfg *config.Config) string {
	return strings.Join([]string{
		strings.Join(cfg.Blocking.Denylists, ","),
		strings.Join(cfg.Blocking.ThreatLists, ","),
		strings.Join(cfg.Blocking.ManualDeny, ","),
		strings.Join(cfg.Blocking.Allowlists, ","),
		strings.Join(cfg.Parental.Apps, ","),
		strings.Join(cfg.Parental.Categories, ","),
	}, "|")
}

func (r *BlockingResolver) onConfigChange(ctx context.Context, next *config.Config) {
	cur := r.state.Load()
	r.state.Store(&blockingState{
		enabled:   next.Blocking.Enabled,
		blockType: next.Blocking.BlockType,
		blockTTL:  next.Blocking.BlockTTLSec,
		parental:  next.Parental,
		matchers:  cur.matchers,
		allow:     cur.allow,
		listStats: cur.listStats,
		totalEx:   cur.totalEx,
		totalWc:   cur.totalWc,
	})

	fp := listsFingerprint(next)
	r.refreshMu.Lock()
	changed := fp != r.lastFingerprint
	r.refreshMu.Unlock()

	if changed {
		go r.reloadLists(ctx, next, false)
	}
}

func (r *BlockingResolver) RefreshNow(ctx context.Context) {
	go r.reloadLists(ctx, r.store.Get(), true)
}

func friendlyListName(src string) string {
	if n, ok := knownListNames[src]; ok {
		return n
	}
	trimmed := strings.TrimPrefix(strings.TrimPrefix(src, "https://"), "http://")
	if idx := strings.IndexByte(trimmed, '/'); idx != -1 {
		host := trimmed[:idx]
		parts := strings.Split(trimmed, "/")
		last := parts[len(parts)-1]
		if last != "" {
			return host + " (" + last + ")"
		}
		return host
	}
	return trimmed
}

func (r *BlockingResolver) reloadLists(ctx context.Context, cfg *config.Config, forceDownload bool) {
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()

	r.refreshing.Store(true)
	defer r.refreshing.Store(false)

	start := time.Now()
	var matchers []namedMatcher
	var listStats []ListStat
	var firstErr error
	totalEx, totalWc := 0, 0

	// 1. Manual Denylist (Denylist tab + any inline non-URL entries left in Denylists)
	manualB := blocklist.NewBuilder()
	var remoteDenyURLs []string
	for _, entry := range cfg.Blocking.Denylists {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.HasPrefix(entry, "http://") || strings.HasPrefix(entry, "https://") {
			remoteDenyURLs = append(remoteDenyURLs, entry)
		} else {
			manualB.ParseLine(entry)
		}
	}
	for _, entry := range cfg.Blocking.ManualDeny {
		manualB.ParseLine(entry)
	}
	manualM := manualB.Build()
	if manualM.TotalCount() > 0 {
		matchers = append(matchers, namedMatcher{name: "Manual Denylist", matcher: manualM})
		totalEx += manualM.ExactCount()
		totalWc += manualM.WildcardCount()
	}

	// 2. Remote Blocklists (Privacy tab + Security Threat Lists)
	allRemote := make([]string, 0, len(remoteDenyURLs)+len(cfg.Blocking.ThreatLists))
	allRemote = append(allRemote, remoteDenyURLs...)
	for _, tl := range cfg.Blocking.ThreatLists {
		tl = strings.TrimSpace(tl)
		if tl != "" && !slices.Contains(allRemote, tl) {
			allRemote = append(allRemote, tl)
		}
	}

	for _, url := range allRemote {
		name := friendlyListName(url)
		m, err := blocklist.LoadSources(ctx, []string{url}, r.cacheDir, forceDownload)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		if m != nil && m.TotalCount() > 0 {
			matchers = append(matchers, namedMatcher{name: name, url: url, matcher: m})
			totalEx += m.ExactCount()
			totalWc += m.WildcardCount()
		}
		cnt := 0
		if m != nil {
			cnt = m.TotalCount()
		}
		listStats = append(listStats, ListStat{Name: name, URL: url, Count: cnt})
	}

	// 3. Parental Control: Apps
	for _, appID := range cfg.Parental.Apps {
		doms, ok := parentalAppDomains[strings.ToLower(appID)]
		if !ok {
			continue
		}
		b := blocklist.NewBuilder()
		for _, d := range doms {
			b.ParseLine(d)
		}
		m := b.Build()
		if m.TotalCount() > 0 {
			label := parentalAppNames[strings.ToLower(appID)]
			if label == "" {
				label = appID
			}
			matchers = append(matchers, namedMatcher{
				name:       "Parental: " + label,
				isParental: true,
				matcher:    m,
			})
			totalEx += m.ExactCount()
			totalWc += m.WildcardCount()
		}
	}

	// 4. Parental Control: Categories
	for _, catID := range cfg.Parental.Categories {
		cat, ok := parentalCategorySources[strings.ToLower(catID)]
		if !ok {
			continue
		}
		sources := make([]string, 0, len(cat.urls)+len(cat.domains))
		sources = append(sources, cat.urls...)
		sources = append(sources, cat.domains...)
		m, err := blocklist.LoadSources(ctx, sources, r.cacheDir, forceDownload)
		if err != nil && firstErr == nil {
			firstErr = err
		}
		if m != nil && m.TotalCount() > 0 {
			matchers = append(matchers, namedMatcher{
				name:       cat.name,
				isParental: true,
				matcher:    m,
			})
			totalEx += m.ExactCount()
			totalWc += m.WildcardCount()
		}
	}

	// 5. Allowlist
	allow, allowErr := blocklist.LoadSources(ctx, cfg.Blocking.Allowlists, r.cacheDir, forceDownload)
	if allowErr != nil && firstErr == nil {
		firstErr = allowErr
	}
	if allow == nil {
		allow = &blocklist.Matcher{}
	}

	latest := r.store.Get()
	r.state.Store(&blockingState{
		enabled:   latest.Blocking.Enabled,
		blockType: latest.Blocking.BlockType,
		blockTTL:  latest.Blocking.BlockTTLSec,
		parental:  latest.Parental,
		matchers:  matchers,
		allow:     allow,
		listStats: listStats,
		totalEx:   totalEx,
		totalWc:   totalWc,
	})

	r.lastFingerprint = listsFingerprint(cfg)
	r.lastRefresh.Store(time.Now().Format("15:04:05"))
	if firstErr != nil {
		r.lastErr.Store(firstErr.Error())
	} else {
		r.lastErr.Store("")
	}

	runtime.GC()
	debug.FreeOSMemory()

	log.Printf("[blocking] loaded %d rules across %d sources (%d allow) in %s",
		totalEx+totalWc, len(matchers), allow.TotalCount(), time.Since(start).Round(time.Millisecond))
}

func (r *BlockingResolver) Status() BlockingStatus {
	st := r.state.Load()
	return BlockingStatus{
		Enabled:          st.enabled,
		BlockType:        st.blockType,
		DenylistExact:    st.totalEx,
		DenylistWildcard: st.totalWc,
		AllowlistExact:   st.allow.ExactCount(),
		AllowlistWild:    st.allow.WildcardCount(),
		Lists:            st.listStats,
		Refreshing:       r.refreshing.Load(),
		LastRefresh:      r.lastRefresh.Load().(string),
		LastError:        r.lastErr.Load().(string),
	}
}

func (r *BlockingResolver) Resolve(ctx context.Context, req *model.Request) (*model.Response, error) {
	st := r.state.Load()
	if !st.enabled || len(req.Req.Question) == 0 {
		return r.next.Resolve(ctx, req)
	}

	q := req.Req.Question[0]
	domain := strings.ToLower(strings.TrimSuffix(q.Name, "."))

	// 1. Allowlist overrides everything
	if _, allowed := st.allow.Match(domain); allowed {
		return r.next.Resolve(ctx, req)
	}

	inRecreation := isInRecreationTime(st.parental, time.Now())

	// 2. Pre-check against named blocklists + parental matchers
	if reason, blocked := matchAny(st.matchers, domain, inRecreation); blocked {
		return buildBlockedResponse(req.Req, q, st, reason), nil
	}

	// 3. SafeSearch enforcement (rewrite query to strict search host)
	if st.parental.SafeSearch && (q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA) {
		if target, ok := safeSearchTargets[domain]; ok {
			safeReq := *req
			safeMsg := req.Req.Copy()
			safeMsg.Question[0].Name = target
			safeReq.Req = safeMsg

			resp, err := r.next.Resolve(ctx, &safeReq)
			if err == nil && resp != nil && resp.Res != nil {
				out := resp.Res.Copy()
				out.Question[0] = q
				for _, rr := range out.Answer {
					rr.Header().Name = q.Name
				}
				return &model.Response{
					Res:    out,
					RType:  resp.RType,
					Reason: "SafeSearch (" + strings.TrimSuffix(target, ".") + ")",
				}, nil
			}
		}
	}

	// 4. Resolve upstream / cache
	resp, err := r.next.Resolve(ctx, req)
	if err != nil || resp == nil || resp.Res == nil {
		return resp, err
	}

	// 5. Post-check: CNAME & IP Cloaking Defense
	for _, rr := range resp.Res.Answer {
		entry, label := extractAnswerEntry(rr)
		if entry == "" {
			continue
		}
		if _, allowed := st.allow.Match(entry); allowed {
			continue
		}
		if reason, blocked := matchAny(st.matchers, entry, inRecreation); blocked {
			return buildBlockedResponse(req.Req, q, st, fmt.Sprintf("%s (%s)", reason, label)), nil
		}
	}

	return resp, nil
}

func matchAny(matchers []namedMatcher, domain string, skipParental bool) (string, bool) {
	for i := range matchers {
		if skipParental && matchers[i].isParental {
			continue
		}
		if _, matched := matchers[i].matcher.Match(domain); matched {
			return matchers[i].name, true
		}
	}
	return "", false
}

func isInRecreationTime(p config.ParentalConfig, now time.Time) bool {
	if !p.RecreationEnabled {
		return false
	}
	day := int(now.Weekday())
	if len(p.RecreationDays) > 0 && !slices.Contains(p.RecreationDays, day) {
		return false
	}
	startMin, ok1 := parseHHMM(p.RecreationStart)
	endMin, ok2 := parseHHMM(p.RecreationEnd)
	if !ok1 || !ok2 {
		return false
	}
	curMin := now.Hour()*60 + now.Minute()
	if startMin <= endMin {
		return curMin >= startMin && curMin < endMin
	}
	// Overnight window (e.g. 22:00 to 06:00)
	return curMin >= startMin || curMin < endMin
}

func parseHHMM(s string) (int, bool) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 {
		return 0, false
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

func extractAnswerEntry(rr dns.RR) (string, string) {
	switch v := rr.(type) {
	case *dns.CNAME:
		return strings.TrimSuffix(v.Target, "."), "CNAME"
	case *dns.A:
		return v.A.String(), "IP"
	case *dns.AAAA:
		return v.AAAA.String(), "IP"
	default:
		return "", ""
	}
}

func buildBlockedResponse(req *dns.Msg, q dns.Question, st *blockingState, reason string) *model.Response {
	msg := new(dns.Msg)
	msg.SetReply(req)
	msg.RecursionAvailable = true

	ttl := st.blockTTL
	if ttl == 0 {
		ttl = 60
	}

	switch strings.ToLower(st.blockType) {
	case "nxdomain":
		msg.Rcode = dns.RcodeNameError
		msg.Ns = []dns.RR{&dns.SOA{
			Hdr:     dns.RR_Header{Name: q.Name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl},
			Ns:      "fluxdns.local.",
			Mbox:    "hostmaster.fluxdns.local.",
			Serial:  1,
			Refresh: ttl,
			Retry:   ttl,
			Expire:  ttl,
			Minttl:  ttl,
		}}

	case "refused":
		msg.Rcode = dns.RcodeRefused

	default:
		switch q.Qtype {
		case dns.TypeA:
			msg.Answer = append(msg.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
				A:   net.IPv4zero,
			})
		case dns.TypeAAAA:
			msg.Answer = append(msg.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
				AAAA: net.IPv6zero,
			})
		default:
			msg.Rcode = dns.RcodeNameError
		}
	}

	return &model.Response{
		Res:    msg,
		RType:  model.ResponseBlocked,
		Reason: reason,
	}
}
