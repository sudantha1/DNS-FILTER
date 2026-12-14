package resolver

import (
	"context"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fluxdns/internal/model"
	"github.com/miekg/dns"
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

type StatsResolver struct {
	NextResolver

	total   atomic.Uint64
	blocked atomic.Uint64
	cached  atomic.Uint64
	errors  atomic.Uint64

	mu     sync.Mutex
	ring   []QueryEntry
	cursor int
	full   bool
}

func NewStatsResolver(ringSize int) *StatsResolver {
	return &StatsResolver{ring: make([]QueryEntry, ringSize)}
}

func (s *StatsResolver) Name() string { return "stats" }

func (s *StatsResolver) Resolve(ctx context.Context, req *model.Request) (*model.Response, error) {
	s.total.Add(1)

	resp, err := s.next.Resolve(ctx, req)
	elapsed := float64(time.Since(req.StartTime).Microseconds()) / 1000.0

	domain, qtype := "", ""
	if len(req.Req.Question) > 0 {
		domain = strings.TrimSuffix(req.Req.Question[0].Name, ".")
		qtype = dns.TypeToString[req.Req.Question[0].Qtype]
	}

	entry := QueryEntry{
		Timestamp: time.Now().Format("15:04:05"),
		Protocol:  req.Protocol,
		ClientID:  req.ClientID,
		Domain:    domain,
		QType:     qtype,
		LatencyMs: elapsed,
	}
	if req.ClientIP != nil {
		entry.ClientIP = req.ClientIP.String()
	}

	if err != nil {
		s.errors.Add(1)
		entry.Status = "ERROR"
		entry.Reason = err.Error()
	} else if resp != nil {
		entry.Status = resp.RType
		entry.Reason = resp.Reason
		switch resp.RType {
		case model.ResponseBlocked, model.ResponseRebind:
			s.blocked.Add(1)
		case model.ResponseCached, model.ResponseStale:
			s.cached.Add(1)
		}
	}

	s.push(entry)
	return resp, err
}

func (s *StatsResolver) push(e QueryEntry) {
	s.mu.Lock()
	s.ring[s.cursor] = e
	s.cursor = (s.cursor + 1) % len(s.ring)
	if s.cursor == 0 {
		s.full = true
	}
	s.mu.Unlock()
}

func (s *StatsResolver) Snapshot() StatsSnapshot {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	s.mu.Lock()
	var recent []QueryEntry
	if s.full {
		recent = make([]QueryEntry, 0, len(s.ring))
		for i := 0; i < len(s.ring); i++ {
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
