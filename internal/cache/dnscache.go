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

type entry struct {
	key       string
	wire      []byte
	baseTTL   time.Duration
	expiresAt time.Time
	hits      uint32
	elem      *list.Element
}

type shard struct {
	mu      sync.Mutex
	items   map[string]*entry
	lru     *list.List
	maxSize int
}

type ReloadFunc func(ctx context.Context, key string) ([]byte, time.Duration, bool)

type DNSCache struct {
	shards     []*shard
	mask       uint64
	prefetchOn atomic.Bool
	prefetched atomic.Uint64
	reloadFn   ReloadFunc
}

func shardCount() int {
	procs := runtime.GOMAXPROCS(0)
	if procs <= 1 {
		return 1
	}
	n := min(procs*2, 32)
	// Round up to power of two for fast bitmask indexing.
	p := 1
	for p < n {
		p <<= 1
	}
	return p
}

func NewDNSCache(ctx context.Context, maxItems int, prefetch bool, reloadFn ReloadFunc) *DNSCache {
	if maxItems <= 0 {
		maxItems = 10000
	}
	sc := shardCount()
	perShard := max(maxItems/sc, 16)

	c := &DNSCache{
		shards:   make([]*shard, sc),
		mask:     uint64(sc - 1),
		reloadFn: reloadFn,
	}
	c.prefetchOn.Store(prefetch)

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

func (c *DNSCache) SetPrefetch(enabled bool) {
	c.prefetchOn.Store(enabled)
}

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

func (c *DNSCache) Get(key string) (wire []byte, remaining time.Duration, baseTTL time.Duration, ok bool) {
	s := c.getShard(key)
	now := time.Now()

	s.mu.Lock()
	e, found := s.items[key]
	if !found {
		s.mu.Unlock()
		return nil, 0, 0, false
	}

	rem := e.expiresAt.Sub(now)
	if rem <= 0 {
		s.removeLocked(e)
		s.mu.Unlock()
		return nil, 0, 0, false
	}

	e.hits++
	s.lru.MoveToFront(e.elem)
	wireCopy := e.wire // immutable slice
	base := e.baseTTL
	s.mu.Unlock()

	return wireCopy, rem, base, true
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

func (c *DNSCache) PrefetchedCount() uint64 {
	return c.prefetched.Load()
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
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.sweep(ctx)
		}
	}
}

func (c *DNSCache) sweep(ctx context.Context) {
	now := time.Now()
	prefetch := c.prefetchOn.Load() && c.reloadFn != nil
	var toPrefetch []string

	for _, s := range c.shards {
		s.mu.Lock()
		for _, e := range s.items {
			rem := e.expiresAt.Sub(now)
			if rem <= 0 {
				if prefetch && e.hits >= 3 {
					toPrefetch = append(toPrefetch, e.key)
				}
				s.removeLocked(e)
			} else if prefetch && e.hits >= 3 && rem <= 5*time.Second {
				// Refresh popular domains right before they expire for 0ms hits.
				e.hits = 0
				toPrefetch = append(toPrefetch, e.key)
			}
		}
		s.mu.Unlock()
	}

	// Cap concurrent prefetch reloads per sweep to keep VPS CPU calm.
	if len(toPrefetch) > 16 {
		toPrefetch = toPrefetch[:16]
	}
	for _, key := range toPrefetch {
		k := key
		go func() {
			pCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()
			if wire, ttl, ok := c.reloadFn(pCtx, k); ok {
				c.Put(k, wire, ttl)
				c.prefetched.Add(1)
			}
		}()
	}
}
