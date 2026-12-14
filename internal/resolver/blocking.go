package resolver

import (
	"context"
	"fmt"
	"log"
	"net"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fluxdns/internal/blocklist"
	"fluxdns/internal/config"
	"fluxdns/internal/model"
	"github.com/miekg/dns"
)

type blockingState struct {
	enabled   bool
	blockType string
	blockTTL  uint32
	deny      *blocklist.Matcher
	allow     *blocklist.Matcher
}

type BlockingStatus struct {
	Enabled          bool   `json:"enabled"`
	BlockType        string `json:"block_type"`
	DenylistExact    int    `json:"denylist_exact"`
	DenylistWildcard int    `json:"denylist_wildcard"`
	AllowlistExact   int    `json:"allowlist_exact"`
	AllowlistWild    int    `json:"allowlist_wildcard"`
	Refreshing       bool   `json:"refreshing"`
	LastRefresh      string `json:"last_refresh"`
	LastError        string `json:"last_error,omitempty"`
}

type BlockingResolver struct {
	NextResolver

	store    *config.Store
	cacheDir string
	state    atomic.Pointer[blockingState]

	refreshMu   sync.Mutex
	refreshing  atomic.Bool
	lastRefresh atomic.Value // string
	lastErr     atomic.Value // string

	lastDenySrc  []string
	lastAllowSrc []string
}

func NewBlockingResolver(ctx context.Context, store *config.Store, cacheDir string) *BlockingResolver {
	cfg := store.Get()
	r := &BlockingResolver{
		store:    store,
		cacheDir: cacheDir,
	}
	r.lastRefresh.Store("never")
	r.lastErr.Store("")

	// Initialize empty state immediately so DNS server starts without blocking on downloads.
	r.state.Store(&blockingState{
		enabled:   cfg.Blocking.Enabled,
		blockType: cfg.Blocking.BlockType,
		blockTTL:  cfg.Blocking.BlockTTLSec,
		deny:      &blocklist.Matcher{},
		allow:     &blocklist.Matcher{},
	})

	// Initial list load in background.
	go r.reloadLists(ctx, cfg.Blocking, false)

	// Hot-reload whenever config changes via Web Dashboard.
	store.OnChange(func(next *config.Config) {
		r.onConfigChange(ctx, next.Blocking)
	})

	// Periodic background auto-refresh every 4 hours.
	go func() {
		ticker := time.NewTicker(4 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				r.reloadLists(ctx, store.Get().Blocking, true)
			}
		}
	}()

	return r
}

func (r *BlockingResolver) Name() string { return "blocking" }

func (r *BlockingResolver) onConfigChange(ctx context.Context, cfg config.BlockingConfig) {
	cur := r.state.Load()
	// Apply toggle/mode/TTL changes immediately without waiting for downloads.
	r.state.Store(&blockingState{
		enabled:   cfg.Enabled,
		blockType: cfg.BlockType,
		blockTTL:  cfg.BlockTTLSec,
		deny:      cur.deny,
		allow:     cur.allow,
	})

	r.refreshMu.Lock()
	listsChanged := !slices.Equal(r.lastDenySrc, cfg.Denylists) || !slices.Equal(r.lastAllowSrc, cfg.Allowlists)
	r.refreshMu.Unlock()

	if listsChanged {
		go r.reloadLists(ctx, cfg, false)
	}
}

func (r *BlockingResolver) RefreshNow(ctx context.Context) {
	go r.reloadLists(ctx, r.store.Get().Blocking, true)
}

func (r *BlockingResolver) reloadLists(ctx context.Context, cfg config.BlockingConfig, forceDownload bool) {
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()

	r.refreshing.Store(true)
	defer r.refreshing.Store(false)

	start := time.Now()
	deny, denyErr := blocklist.LoadSources(ctx, cfg.Denylists, r.cacheDir, forceDownload)
	allow, allowErr := blocklist.LoadSources(ctx, cfg.Allowlists, r.cacheDir, forceDownload)

	// Merge with the latest enabled/blockType/TTL settings in case user toggled during download.
	latest := r.store.Get().Blocking
	r.state.Store(&blockingState{
		enabled:   latest.Enabled,
		blockType: latest.BlockType,
		blockTTL:  latest.BlockTTLSec,
		deny:      deny,
		allow:     allow,
	})

	r.lastDenySrc = slices.Clone(cfg.Denylists)
	r.lastAllowSrc = slices.Clone(cfg.Allowlists)
	r.lastRefresh.Store(time.Now().Format("15:04:05"))

	switch {
	case denyErr != nil:
		r.lastErr.Store(denyErr.Error())
	case allowErr != nil:
		r.lastErr.Store(allowErr.Error())
	default:
		r.lastErr.Store("")
	}

	// Reclaim temporary parse buffers back to OS (crucial for 1GB RAM VPS).
	runtime.GC()
	debug.FreeOSMemory()

	log.Printf("[blocking] loaded %d deny (%d exact, %d wildcard) & %d allow rules in %s",
		deny.TotalCount(), deny.ExactCount(), deny.WildcardCount(), allow.TotalCount(), time.Since(start).Round(time.Millisecond))
}

func (r *BlockingResolver) Status() BlockingStatus {
	st := r.state.Load()
	return BlockingStatus{
		Enabled:          st.enabled,
		BlockType:        st.blockType,
		DenylistExact:    st.deny.ExactCount(),
		DenylistWildcard: st.deny.WildcardCount(),
		AllowlistExact:   st.allow.ExactCount(),
		AllowlistWild:    st.allow.WildcardCount(),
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
	domain := strings.TrimSuffix(q.Name, ".")

	// 1. Pre-check: Allowlist overrides everything (including downstream CNAME/IP checks)
	if _, allowed := st.allow.Match(domain); allowed {
		return r.next.Resolve(ctx, req)
	}

	// 2. Pre-check: Denylist
	if kind, blocked := st.deny.Match(domain); blocked {
		return buildBlockedResponse(req.Req, q, st, "BLOCKED ("+kind+")"), nil
	}

	// 3. Resolve upstream / cache
	resp, err := r.next.Resolve(ctx, req)
	if err != nil || resp == nil || resp.Res == nil {
		return resp, err
	}

	// 4. Post-check: CNAME & IP Cloaking Defense
	for _, rr := range resp.Res.Answer {
		entry, label := extractAnswerEntry(rr)
		if entry == "" {
			continue
		}
		if _, allowed := st.allow.Match(entry); allowed {
			continue
		}
		if kind, blocked := st.deny.Match(entry); blocked {
			return buildBlockedResponse(req.Req, q, st, fmt.Sprintf("BLOCKED %s (%s)", label, kind)), nil
		}
	}

	return resp, nil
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

	default: // zeroip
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
