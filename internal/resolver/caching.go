package resolver

import (
	"context"
	"math"
	"strconv"
	"strings"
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
	Prefetched uint64 `json:"prefetched"`
}

type CachingResolver struct {
	NextResolver

	store *config.Store
	cache *cache.DNSCache
}

func NewCachingResolver(ctx context.Context, store *config.Store) *CachingResolver {
	cfg := store.Get().Caching
	r := &CachingResolver{store: store}
	r.cache = cache.NewDNSCache(ctx, cfg.MaxItems, cfg.Prefetch, r.reloadForPrefetch)

	store.OnChange(func(next *config.Config) {
		r.cache.SetPrefetch(next.Caching.Prefetch)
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
		Prefetched: r.cache.PrefetchedCount(),
	}
}

func (r *CachingResolver) Resolve(ctx context.Context, req *model.Request) (*model.Response, error) {
	cfg := r.store.Get().Caching
	if !cfg.Enabled || len(req.Req.Question) != 1 || !isCacheableRequest(req.Req) {
		return r.next.Resolve(ctx, req)
	}

	q := req.Req.Question[0]
	key := makeCacheKey(q.Qtype, q.Name)

	// 1. Check sharded wire-byte cache
	if wire, rem, baseTTL, found := r.cache.Get(key); found {
		msg := new(dns.Msg)
		if err := msg.Unpack(wire); err == nil {
			msg.SetRcode(req.Req, msg.Rcode)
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

	// 2. Cache miss -> delegate to upstream
	resp, err := r.next.Resolve(ctx, req)
	if err != nil || resp == nil || resp.Res == nil {
		return resp, err
	}

	// Only cache upstream-resolved answers (never CustomDNS/Blocked)
	if resp.RType == model.ResponseResolved && isCacheableResponse(resp.Res) {
		msgCopy := resp.Res.Copy()
		ttl := clampTTLs(msgCopy, cfg)
		if ttl > 0 {
			stripOPTForCache(msgCopy)
			if packed, packErr := msgCopy.Pack(); packErr == nil {
				r.cache.Put(key, packed, ttl)
			}
		}
	}

	return resp, nil
}

func (r *CachingResolver) reloadForPrefetch(ctx context.Context, key string) ([]byte, time.Duration, bool) {
	qtype, domain, ok := parseCacheKey(key)
	if !ok {
		return nil, 0, false
	}

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), qtype)
	m.RecursionDesired = true

	resp, err := r.next.Resolve(ctx, &model.Request{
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

func makeCacheKey(qtype uint16, name string) string {
	return strconv.Itoa(int(qtype)) + ":" + strings.ToLower(strings.TrimSuffix(name, "."))
}

func parseCacheKey(key string) (uint16, string, bool) {
	idx := strings.IndexByte(key, ':')
	if idx <= 0 || idx+1 >= len(key) {
		return 0, "", false
	}
	qt, err := strconv.Atoi(key[:idx])
	if err != nil {
		return 0, "", false
	}
	return uint16(qt), key[idx+1:], true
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
		// Negative cache (NXDOMAIN) for 60s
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
				continue // OPT TTL carries EDNS flags, not a lifetime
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
