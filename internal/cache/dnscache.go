package cache

import (
	"container/list"
	"context"
	"hash/fnv"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

const staleGracePeriod = 24 * time.Hour

type entry struct {
	key        string
	wire       []byte
	baseTTL    time.Duration
	expiresAt  time.Time
	hits       uint32
	refreshing bool
	elem       *list.Element
}

type shard struct {
	mu      sync.Mutex
	items   map[string]*entry
	lru     *list.List
	maxSize int
}

type ReloadFunc func(ctx context.Context, key string) ([]byte, time.Duration, bool)

type DNSCache struct {
	rootCtx      context.Context
	shards       []*shard
	mask         uint64
	prefetchOn   atomic.Bool
	serveStaleOn atomic.Bool
	prefetched   atomic.Uint64
	staleHits    atomic.Uint64
	reloadFn     ReloadFunc
	refreshSem   chan struct{}
}

func shardCount() int {
	procs := runtime.GOMAXPROCS(0)
	if procs <= 1 {
		return 1
	}
	n := min(procs*2, 32)
	p := 1
	for p < n {
		p <<= 1
	}
	return p
}

func NewDNSCache(ctx context.Context, maxItems int, prefetch, serveStale bool, reloadFn ReloadFunc) *DNSCache {
	if maxItems <= 0 {
		maxItems = 10000
	}
	sc := shardCount()
	perShard := max(maxItems/sc, 16)

	c := &DNSCache{
		rootCtx:    ctx,
		shards:     make([]*shard, sc),
		mask:       uint64(sc - 1),
		reloadFn:   reloadFn,
		refreshSem: make(chan struct{}, 32), // cap concurrent background refreshes
	}
	c.prefetchOn.Store(prefetch)
	c.serveStaleOn.Store(serveStale)

	for i := range sc {
		c.shards[i] = &shard{
			items:   make(map[string]*entry),
			lru:     list.New(),
			maxSize: perShard,
		}
	}

	go c.cleanupLoop(ctx)
	return c
}

func (c *DNSCache) SetPrefetch(enabled bool)   { c.prefetchOn.Store(enabled) }
func (c *DNSCache) SetServeStale(enabled bool) { c.serveStaleOn.Store(enabled) }

func (c *DNSCache) SetMaxItems(maxItems int) {
	if maxItems <= 0 {
		maxItems = 10000
	}
	perShard := max(maxItems/len(c.shards), 16)
	for _, s := range c.shards {
		s.mu.Lock()
		s.maxSize = perShard
		for s.lru.Len() > s.maxSize {
			s.evictOldestLocked()
		}
		s.mu.Unlock()
	}
}

func (c *DNSCache) getShard(key string) *shard {
	if len(c.shards) == 1 {
		return c.shards[0]
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(key))
	return c.shards[h.Sum64()&c.mask]
}

// Get returns (wire, remainingTTL, baseTTL, isStale, found).
// When Serve-Stale is enabled, expired entries within staleGracePeriod are returned
// immediately (0.0ms) while a deduplicated background refresh updates them.
func (c *DNSCache) Get(key string) (wire []byte, remaining time.Duration, baseTTL time.Duration, stale bool, ok bool) {
	s := c.getShard(key)
	now := time.Now()

	s.mu.Lock()
	e, found := s.items[key]
	if !found {
		s.mu.Unlock()
		return nil, 0, 0, false, false
	}

	rem := e.expiresAt.Sub(now)
	if rem <= 0 {
		if c.serveStaleOn.Load() && now.Sub(e.expiresAt) < staleGracePeriod {
			wireCopy := e.wire
			base := e.baseTTL
			needRefresh := !e.refreshing && c.reloadFn != nil
			if needRefresh {
				e.refreshing = true
			}
			s.lru.MoveToFront(e.elem)
			s.mu.Unlock()

			c.staleHits.Add(1)
			if needRefresh {
				c.triggerRefresh(key)
			}
			return wireCopy, 0, base, true, true
		}

		s.removeLocked(e)
		s.mu.Unlock()
		return nil, 0, 0, false, false
	}

	e.hits++
	s.lru.MoveToFront(e.elem)
	wireCopy := e.wire
	base := e.baseTTL

	// Proactive background refresh when entry is in the final 15% of its TTL
	needPrefetch := c.prefetchOn.Load() && c.reloadFn != nil && !e.refreshing &&
		e.hits >= 2 && rem <= max(5*time.Second, e.baseTTL/6)
	if needPrefetch {
		e.refreshing = true
		e.hits = 0
	}
	s.mu.Unlock()

	if needPrefetch {
		c.triggerRefresh(key)
	}
	return wireCopy, rem, base, false, true
}

func (c *DNSCache) Put(key string, wire []byte, ttl time.Duration) {
	if ttl <= 0 || len(wire) == 0 {
		return
	}
	s := c.getShard(key)
	exp := time.Now().Add(ttl)

	s.mu.Lock()
	if e, found := s.items[key]; found {
		e.wire = wire
		e.baseTTL = ttl
		e.expiresAt = exp
		e.refreshing = false
		s.lru.MoveToFront(e.elem)
		s.mu.Unlock()
		return
	}

	if s.lru.Len() >= s.maxSize {
		s.evictOldestLocked()
	}

	e := &entry{
		key:       key,
		wire:      wire,
		baseTTL:   ttl,
		expiresAt: exp,
	}
	e.elem = s.lru.PushFront(e)
	s.items[key] = e
	s.mu.Unlock()
}

func (c *DNSCache) Clear() {
	for _, s := range c.shards {
		s.mu.Lock()
		s.items = make(map[string]*entry)
		s.lru.Init()
		s.mu.Unlock()
	}
}

func (c *DNSCache) Count() int {
	total := 0
	for _, s := range c.shards {
		s.mu.Lock()
		total += len(s.items)
		s.mu.Unlock()
	}
	return total
}

func (c *DNSCache) PrefetchedCount() uint64 { return c.prefetched.Load() }
func (c *DNSCache) StaleHitsCount() uint64  { return c.staleHits.Load() }

func (c *DNSCache) triggerRefresh(key string) {
	select {
	case c.refreshSem <- struct{}{}:
	default:
		// Semaphore full: reset refreshing flag so a later query can try again
		c.clearRefreshing(key)
		return
	}

	go func() {
		defer func() { <-c.refreshSem }()
		pCtx, cancel := context.WithTimeout(c.rootCtx, 4*time.Second)
		defer cancel()

		if wire, ttl, ok := c.reloadFn(pCtx, key); ok {
			c.Put(key, wire, ttl)
			c.prefetched.Add(1)
			return
		}
		c.clearRefreshing(key)
	}()
}

func (c *DNSCache) clearRefreshing(key string) {
	s := c.getShard(key)
	s.mu.Lock()
	if e, found := s.items[key]; found {
		e.refreshing = false
	}
	s.mu.Unlock()
}

func (s *shard) evictOldestLocked() {
	back := s.lru.Back()
	if back == nil {
		return
	}
	s.removeLocked(back.Value.(*entry))
}

func (s *shard) removeLocked(e *entry) {
	s.lru.Remove(e.elem)
	delete(s.items, e.key)
}

func (c *DNSCache) cleanupLoop(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.sweep()
		}
	}
}

func (c *DNSCache) sweep() {
	now := time.Now()
	staleOn := c.serveStaleOn.Load()
	prefetchOn := c.prefetchOn.Load() && c.reloadFn != nil
	var toPrefetch []string

	for _, s := range c.shards {
		s.mu.Lock()
		for _, e := range s.items {
			rem := e.expiresAt.Sub(now)
			if rem <= 0 {
				if !staleOn || now.Sub(e.expiresAt) >= staleGracePeriod {
					s.removeLocked(e)
				}
				continue
			}
			if prefetchOn && !e.refreshing && e.hits >= 2 && rem <= 10*time.Second {
				e.refreshing = true
				e.hits = 0
				toPrefetch = append(toPrefetch, e.key)
			}
		}
		s.mu.Unlock()
	}

	for _, key := range toPrefetch {
		c.triggerRefresh(key)
	}
}
