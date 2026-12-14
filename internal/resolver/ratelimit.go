package resolver

import (
	"context"
	"net"
	"sync"
	"time"

	"fluxdns/internal/config"
	"fluxdns/internal/model"
)

const maxRateLimitBuckets = 16384

type tokenBucket struct {
	tokens   float64
	lastRef  time.Time
	lastSeen time.Time
}

type RateLimitResolver struct {
	NextResolver

	store   *config.Store
	mu      sync.Mutex
	buckets map[string]*tokenBucket
}

func NewRateLimitResolver(ctx context.Context, store *config.Store) *RateLimitResolver {
	r := &RateLimitResolver{
		store:   store,
		buckets: make(map[string]*tokenBucket),
	}
	go r.janitor(ctx)
	return r
}

func (r *RateLimitResolver) Name() string { return "rate-limit" }

func (r *RateLimitResolver) Resolve(ctx context.Context, req *model.Request) (*model.Response, error) {
	cfg := r.store.Get().Security
	if !cfg.RateLimitEnabled || cfg.RateLimitQPS <= 0 || req.ClientIP == nil || req.ClientIP.IsLoopback() {
		return r.next.Resolve(ctx, req)
	}

	key := rateLimitKey(req.ClientIP)
	qps := float64(cfg.RateLimitQPS)
	burst := float64(max(cfg.RateLimitBurst, cfg.RateLimitQPS))

	if !r.allow(key, qps, burst) {
		return nil, model.ErrRateLimited
	}
	return r.next.Resolve(ctx, req)
}

func (r *RateLimitResolver) allow(key string, qps, burst float64) bool {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()

	b, exists := r.buckets[key]
	if !exists {
		if len(r.buckets) >= maxRateLimitBuckets {
			// Bounded cap: drop new clients during spoofed-IP floods to protect VPS RAM.
			return false
		}
		r.buckets[key] = &tokenBucket{
			tokens:   burst - 1,
			lastRef:  now,
			lastSeen: now,
		}
		return true
	}

	elapsed := now.Sub(b.lastRef).Seconds()
	if elapsed > 0 {
		b.tokens = min(burst, b.tokens+elapsed*qps)
		b.lastRef = now
	}
	b.lastSeen = now

	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

func (r *RateLimitResolver) janitor(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-2 * time.Minute)
			r.mu.Lock()
			for k, b := range r.buckets {
				if b.lastSeen.Before(cutoff) {
					delete(r.buckets, k)
				}
			}
			r.mu.Unlock()
		}
	}
}

func rateLimitKey(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	// Group IPv6 clients by /64 prefix to prevent per-IP evasion.
	if len(ip) == net.IPv6len {
		masked := ip.Mask(net.CIDRMask(64, 128))
		return masked.String()
	}
	return ip.String()
}
