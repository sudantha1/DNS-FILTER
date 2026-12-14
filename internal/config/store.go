package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
)

type TLSConfig struct {
	// Mode: "none" | "autocert" (built-in Let's Encrypt) | "files" (cert/key files)
	Mode     string `json:"mode"`
	Domain   string `json:"domain"`
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
	CacheDir string `json:"cache_dir"`
}

type UpstreamConfig struct {
	Strategy   string   `json:"strategy"` // "parallel_best" | "random"
	TimeoutSec int      `json:"timeout_sec"`
	Servers    []string `json:"servers"` // e.g. "1.1.1.1:53", "https://dns.quad9.net/dns-query", "tls://1.1.1.1:853"
}

type BlockingConfig struct {
	Enabled     bool     `json:"enabled"`
	BlockType   string   `json:"block_type"` // "zeroip" | "nxdomain" | "refused"
	BlockTTLSec uint32   `json:"block_ttl_sec"`
	Denylists   []string `json:"denylists"`
	Allowlists  []string `json:"allowlists"`
}

type CachingConfig struct {
	Enabled   bool `json:"enabled"`
	MaxItems  int  `json:"max_items"`
	MinTTLSec int  `json:"min_ttl_sec"`
	MaxTTLSec int  `json:"max_ttl_sec"`
	Prefetch  bool `json:"prefetch"`
}

type SecurityConfig struct {
	RebindingProtection bool `json:"rebinding_protection"`
	RateLimitEnabled    bool `json:"rate_limit_enabled"`
	RateLimitQPS        int  `json:"rate_limit_qps"`
	RateLimitBurst      int  `json:"rate_limit_burst"`
}

type Config struct {
	ListenDNS string            `json:"listen_dns"` // e.g. ":53" or ":5353" for testing
	ListenDoT string            `json:"listen_dot"` // ":853" for Android Private DNS
	ListenWeb string            `json:"listen_web"` // ":8080" Web Dashboard & DoH
	TLS       TLSConfig         `json:"tls"`
	Upstreams UpstreamConfig    `json:"upstreams"`
	Blocking  BlockingConfig    `json:"blocking"`
	Caching   CachingConfig     `json:"caching"`
	Security  SecurityConfig    `json:"security"`
	CustomDNS map[string]string `json:"custom_dns"`
}

func Default() Config {
	return Config{
		ListenDNS: ":5353", // Change to ":53" in production (with root or CAP_NET_BIND_SERVICE)
		ListenDoT: ":853",  // Android Private DNS strictly requires port 853
		ListenWeb: ":8080",
		TLS: TLSConfig{
			Mode:     "none",
			Domain:   "",
			CacheDir: "./data/certs",
		},
		Upstreams: UpstreamConfig{
			Strategy:   "parallel_best",
			TimeoutSec: 3,
			Servers: []string{
				"https://cloudflare-dns.com/dns-query",
				"https://dns.quad9.net/dns-query",
				"1.1.1.1:53",
			},
		},
		Blocking: BlockingConfig{
			Enabled:     true,
			BlockType:   "zeroip",
			BlockTTLSec: 60,
			Denylists:   []string{},
			Allowlists:  []string{},
		},
		Caching: CachingConfig{
			Enabled:   true,
			MaxItems:  10000,
			MinTTLSec: 60,
			MaxTTLSec: 3600,
			Prefetch:  true,
		},
		Security: SecurityConfig{
			RebindingProtection: true,
			RateLimitEnabled:    true,
			RateLimitQPS:        50,
			RateLimitBurst:      100,
		},
		CustomDNS: map[string]string{},
	}
}

type Store struct {
	path     string
	mu       sync.Mutex
	current  atomic.Pointer[Config]
	watchers []func(*Config)
}

func NewStore(path string) (*Store, error) {
	s := &Store{path: path}
	cfg := Default()

	data, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(data, &cfg); err != nil {
			return nil, fmt.Errorf("parse state file %s: %w", path, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read state file %s: %w", path, err)
	} else {
		if err := s.saveAtomic(&cfg); err != nil {
			return nil, err
		}
	}

	s.current.Store(&cfg)
	return s, nil
}

// Get returns an immutable snapshot of the active config (lock-free).
func (s *Store) Get() *Config {
	return s.current.Load()
}

// OnChange registers a callback fired whenever config is updated via the Web Dashboard.
func (s *Store) OnChange(fn func(*Config)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.watchers = append(s.watchers, fn)
}

// Replace validates, persists atomically, swaps the in-memory pointer, and notifies live resolvers.
func (s *Store) Replace(next Config) error {
	if len(next.Upstreams.Servers) == 0 {
		return errors.New("at least one upstream server is required")
	}
	if next.Upstreams.TimeoutSec <= 0 {
		next.Upstreams.TimeoutSec = 3
	}
	if next.Upstreams.Strategy != "random" {
		next.Upstreams.Strategy = "parallel_best"
	}
	if next.CustomDNS == nil {
		next.CustomDNS = map[string]string{}
	}

	// Deep copy via JSON round-trip so the stored snapshot can never be mutated externally.
	raw, err := json.Marshal(&next)
	if err != nil {
		return err
	}
	var snapshot Config
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return err
	}

	s.mu.Lock()
	if err := s.saveAtomic(&snapshot); err != nil {
		s.mu.Unlock()
		return err
	}
	s.current.Store(&snapshot)
	watchers := append([]func(*Config){}, s.watchers...)
	s.mu.Unlock()

	for _, fn := range watchers {
		fn(&snapshot)
	}
	return nil
}

func (s *Store) saveAtomic(cfg *Config) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o750); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write temp state: %w", err)
	}
	return os.Rename(tmp, s.path)
}
