package resolver

import (
	"context"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"fluxdns/internal/cache"
	"fluxdns/internal/config"
	"fluxdns/internal/model"
	"github.com/miekg/dns"
)

type CacheStatus struct {
	Enabled    bool   `json:"enabled"`
	Entries    int    `json:"entries"`
	MaxItems   int    `json:"max_items"`
	Prefetch   bool   `json:"prefetch"`
	ServeStale bool   `json:"serve_stale"`
	Prefetched uint64 `json:"prefetched"`
	StaleHits  uint64 `json:"stale_hits"`
}

type inflightCall struct {
	done chan struct{}
	resp *model.Response
	err  error
}

type CachingResolver struct {
	NextResolver

	store *config.Store
	cache *cache.DNSCache

	inflightMu sync.Mutex
	inflight   map[string]*inflightCall
}

func NewCachingResolver(ctx context.Context, store *config.Store) *CachingResolver {
	cfg := store.Get().Caching
	r := &CachingResolver{
		store:    store,
		inflight: make(map[string]*inflightCall),
	}
	r.cache = cache.NewDNSCache(ctx, cfg.MaxItems, cfg.Prefetch, cfg.ServeStale, r.reloadForPrefetch)

	store.OnChange(func(next *config.Config) {
		r.cache.SetPrefetch(next.Caching.Prefetch)
		r.cache.SetServeStale(next.Caching.ServeStale)
		r.cache.SetMaxItems(next.Caching.MaxItems)
	})

	return r
}

func (r *CachingResolver) Name() string { return "caching" }

func (r *CachingResolver) Flush() {
	r.cache.Clear()
}

func (r *CachingResolver) Status() CacheStatus {
	cfg := r.store.Get().Caching
	return CacheStatus{
		Enabled:    cfg.Enabled,
		Entries:    r.cache.Count(),
		MaxItems:   cfg.MaxItems,
		Prefetch:   cfg.Prefetch,
		ServeStale: cfg.ServeStale,
		Prefetched: r.cache.PrefetchedCount(),
		StaleHits:  r.cache.StaleHitsCount(),
	}
}

func (r *CachingResolver) Resolve(ctx context.Context, req *model.Request) (*model.Response, error) {
	cfg := r.store.Get().Caching
	if !cfg.Enabled || len(req.Req.Question) != 1 || !isCacheableRequest(req.Req) {
		return r.next.Resolve(ctx, req)
	}

	q := req.Req.Question[0]
	key := makeCacheKey(q.Qtype, q.Name, req.ECSSubnet)

	// 1. Check sharded wire-byte cache (Fresh or Serve-Stale)
	if wire, rem, baseTTL, stale, found := r.cache.Get(key); found {
		msg := new(dns.Msg)
		if err := msg.Unpack(wire); err == nil {
			msg.SetRcode(req.Req, msg.Rcode)
			if stale {
				setStaleTTL(msg, 5) // RFC 8767: short TTL while background refresh completes
				return &model.Response{
					Res:    msg,
					RType:  model.ResponseStale,
					Reason: "STALE (instant + bg refresh)",
				}, nil
			}
			ageTTLs(msg, baseTTL, rem)
			reason := "CACHED"
			if msg.Rcode != dns.RcodeSuccess {
				reason = "CACHED NEGATIVE"
			}
			return &model.Response{
				Res:    msg,
				RType:  model.ResponseCached,
				Reason: reason,
			}, nil
		}
	}

	// 2. Singleflight deduplication: coalesce concurrent identical misses into 1 upstream query
	r.inflightMu.Lock()
	if call, exists := r.inflight[key]; exists {
		r.inflightMu.Unlock()
		select {
		case <-call.done:
			if call.err != nil || call.resp == nil || call.resp.Res == nil {
				return nil, call.err
			}
			cloned := call.resp.Res.Copy()
			cloned.SetRcode(req.Req, cloned.Rcode)
			return &model.Response{
				Res:    cloned,
				RType:  call.resp.RType,
				Reason: call.resp.Reason,
			}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	call := &inflightCall{done: make(chan struct{})}
	r.inflight[key] = call
	r.inflightMu.Unlock()

	resp, err := r.next.Resolve(ctx, req)
	if err == nil && resp != nil && resp.Res != nil &&
		resp.RType == model.ResponseResolved && isCacheableResponse(resp.Res) {
		msgCopy := resp.Res.Copy()
		ttl := clampTTLs(msgCopy, cfg)
		if ttl > 0 {
			stripOPTForCache(msgCopy)
			if packed, packErr := msgCopy.Pack(); packErr == nil {
				r.cache.Put(key, packed, ttl)
			}
		}
	}

	if err == nil && resp != nil && resp.Res != nil {
		call.resp = &model.Response{
			Res:    resp.Res.Copy(),
			RType:  resp.RType,
			Reason: resp.Reason,
		}
	} else {
		call.err = err
	}

	r.inflightMu.Lock()
	delete(r.inflight, key)
	r.inflightMu.Unlock()
	close(call.done)

	return resp, err
}

func (r *CachingResolver) reloadForPrefetch(ctx context.Context, key string) ([]byte, time.Duration, bool) {
	qtype, domain, ecsSubnet, ok := parseCacheKey(key)
	if !ok {
		return nil, 0, false
	}

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), qtype)
	m.RecursionDesired = true
	if ecsSubnet != "" {
		AttachECS(m, ecsSubnet)
	}

	resp, err := r.next.Resolve(ctx, &model.Request{
		ECSSubnet: ecsSubnet,
		Protocol:  model.ProtoUDP,
		Req:       m,
		StartTime: time.Now(),
	})
	if err != nil || resp == nil || resp.Res == nil || resp.RType != model.ResponseResolved {
		return nil, 0, false
	}
	if resp.Res.Rcode != dns.RcodeSuccess || !isCacheableResponse(resp.Res) {
		return nil, 0, false
	}

	msgCopy := resp.Res.Copy()
	ttl := clampTTLs(msgCopy, r.store.Get().Caching)
	if ttl <= 0 {
		return nil, 0, false
	}
	stripOPTForCache(msgCopy)
	packed, err := msgCopy.Pack()
	if err != nil {
		return nil, 0, false
	}
	return packed, ttl, true
}

func makeCacheKey(qtype uint16, name, ecsSubnet string) string {
	return strconv.Itoa(int(qtype)) + "|" + strings.ToLower(strings.TrimSuffix(name, ".")) + "|" + ecsSubnet
}

func parseCacheKey(key string) (uint16, string, string, bool) {
	parts := strings.SplitN(key, "|", 3)
	if len(parts) != 3 {
		return 0, "", "", false
	}
	qt, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, "", "", false
	}
	return uint16(qt), parts[1], parts[2], true
}

func isCacheableRequest(m *dns.Msg) bool {
	return m.Opcode == dns.OpcodeQuery && m.RecursionDesired && m.Question[0].Qclass == dns.ClassINET
}

func isCacheableResponse(m *dns.Msg) bool {
	return !m.Truncated && !m.CheckingDisabled && (m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError)
}

func clampTTLs(m *dns.Msg, cfg config.CachingConfig) time.Duration {
	minSec := uint32(max(cfg.MinTTLSec, 0))
	maxSec := uint32(max(cfg.MaxTTLSec, 0))

	if m.Rcode != dns.RcodeSuccess || len(m.Answer) == 0 {
		return 60 * time.Second
	}

	var lowest uint32 = math.MaxUint32
	for _, rr := range m.Answer {
		h := rr.Header()
		if minSec > 0 && h.Ttl < minSec {
			h.Ttl = minSec
		}
		if maxSec > 0 && h.Ttl > maxSec {
			h.Ttl = maxSec
		}
		if h.Ttl < lowest {
			lowest = h.Ttl
		}
	}
	if lowest == math.MaxUint32 || lowest == 0 {
		return 0
	}
	return time.Duration(lowest) * time.Second
}

func setStaleTTL(m *dns.Msg, ttl uint32) {
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			if rr.Header().Rrtype != dns.TypeOPT {
				rr.Header().Ttl = ttl
			}
		}
	}
}

func ageTTLs(m *dns.Msg, baseTTL, remaining time.Duration) {
	baseSec := uint32(max(int64(baseTTL/time.Second), 0))
	remSec := uint32(max(int64(remaining/time.Second), 0))
	var elapsed uint32
	if baseSec > remSec {
		elapsed = baseSec - remSec
	}
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			if rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			if rr.Header().Ttl > elapsed {
				rr.Header().Ttl -= elapsed
			} else {
				rr.Header().Ttl = 0
			}
		}
	}
}

func stripOPTForCache(m *dns.Msg) {
	n := 0
	for _, rr := range m.Extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			m.Extra[n] = rr
			n++
		}
	}
	m.Extra = m.Extra[:n]
}
