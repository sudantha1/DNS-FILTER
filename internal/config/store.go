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

type AuthConfig struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type TLSConfig struct {
	Mode     string `json:"mode"` // "none" | "autocert" | "files"
	Domain   string `json:"domain"`
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
	CacheDir string `json:"cache_dir"`
}

type UpstreamConfig struct {
	Strategy   string   `json:"strategy"` // "parallel_best" | "random"
	TimeoutSec int      `json:"timeout_sec"`
	Servers    []string `json:"servers"`
}

type BlockingConfig struct {
	Enabled     bool     `json:"enabled"`
	BlockType   string   `json:"block_type"` // "zeroip" | "nxdomain" | "refused"
	BlockTTLSec uint32   `json:"block_ttl_sec"`
	Denylists   []string `json:"denylists"`    // Remote blocklist URLs (Privacy tab)
	ThreatLists []string `json:"threat_lists"` // Security threat-intel URLs (Security tab)
	ManualDeny  []string `json:"manual_deny"`  // Single denied domains (Denylist tab)
	Allowlists  []string `json:"allowlists"`   // Single allowed domains / URLs (Allowlist tab)
}

type ParentalConfig struct {
	Apps              []string `json:"apps"`               // e.g. ["tiktok", "facebook"]
	Categories        []string `json:"categories"`         // e.g. ["adult", "gambling"]
	SafeSearch        bool     `json:"safe_search"`        // Enforce SafeSearch on Google/Bing/DDG/YouTube
	RecreationEnabled bool     `json:"recreation_enabled"` // Allow blocked apps/categories during window
	RecreationStart   string   `json:"recreation_start"`   // "18:00"
	RecreationEnd     string   `json:"recreation_end"`     // "20:00"
	RecreationDays    []int    `json:"recreation_days"`    // 0=Sun..6=Sat
}

type CachingConfig struct {
	Enabled    bool `json:"enabled"`
	MaxItems   int  `json:"max_items"`
	MinTTLSec  int  `json:"min_ttl_sec"`
	MaxTTLSec  int  `json:"max_ttl_sec"`
	Prefetch   bool `json:"prefetch"`
	ServeStale bool `json:"serve_stale"`
}

type ECSConfig struct {
	Enabled  bool   `json:"enabled"`
	IPv4Mask uint8  `json:"ipv4_mask"`
	IPv6Mask uint8  `json:"ipv6_mask"`
	CustomIP string `json:"custom_ip"`
}

type SecurityConfig struct {
	RebindingProtection bool `json:"rebinding_protection"`
	RateLimitEnabled    bool `json:"rate_limit_enabled"`
	RateLimitQPS        int  `json:"rate_limit_qps"`
	RateLimitBurst      int  `json:"rate_limit_burst"`
}

type Config struct {
	ListenDNS string            `json:"listen_dns"`
	ListenDoT string            `json:"listen_dot"`
	ListenWeb string            `json:"listen_web"`
	Auth      AuthConfig        `json:"auth"`
	TLS       TLSConfig         `json:"tls"`
	Upstreams UpstreamConfig    `json:"upstreams"`
	Blocking  BlockingConfig    `json:"blocking"`
	Parental  ParentalConfig    `json:"parental"`
	Caching   CachingConfig     `json:"caching"`
	ECS       ECSConfig         `json:"ecs"`
	Security  SecurityConfig    `json:"security"`
	CustomDNS map[string]string `json:"custom_dns"`
}

func Default() Config {
	return Config{
		ListenDNS: ":5353",
		ListenDoT: ":853",
		ListenWeb: ":8080",
		Auth: AuthConfig{
			Username: "admin",
			Password: "",
		},
		TLS: TLSConfig{
			Mode:     "none",
			Domain:   "",
			CacheDir: "./data/certs",
		},
		Upstreams: UpstreamConfig{
			Strategy:   "parallel_best",
			TimeoutSec: 3,
			Servers: []string{
				"https://dns.google/dns-query",
				"https://dns11.quad9.net/dns-query",
				"8.8.8.8:53",
			},
		},
		Blocking: BlockingConfig{
			Enabled:     true,
			BlockType:   "zeroip",
			BlockTTLSec: 60,
			Denylists:   []string{},
			ThreatLists: []string{},
			ManualDeny:  []string{},
			Allowlists:  []string{},
		},
		Parental: ParentalConfig{
			Apps:              []string{},
			Categories:        []string{},
			SafeSearch:        false,
			RecreationEnabled: false,
			RecreationStart:   "18:00",
			RecreationEnd:     "20:00",
			RecreationDays:    []int{0, 1, 2, 3, 4, 5, 6},
		},
		Caching: CachingConfig{
			Enabled:    true,
			MaxItems:   10000,
			MinTTLSec:  60,
			MaxTTLSec:  3600,
			Prefetch:   true,
			ServeStale: true,
		},
		ECS: ECSConfig{
			Enabled:  true,
			IPv4Mask: 24,
			IPv6Mask: 56,
			CustomIP: "",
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

func normalizeConfig(cfg *Config) {
	if cfg.Blocking.Denylists == nil {
		cfg.Blocking.Denylists = []string{}
	}
	if cfg.Blocking.ThreatLists == nil {
		cfg.Blocking.ThreatLists = []string{}
	}
	if cfg.Blocking.ManualDeny == nil {
		cfg.Blocking.ManualDeny = []string{}
	}
	if cfg.Blocking.Allowlists == nil {
		cfg.Blocking.Allowlists = []string{}
	}
	if cfg.Parental.Apps == nil {
		cfg.Parental.Apps = []string{}
	}
	if cfg.Parental.Categories == nil {
		cfg.Parental.Categories = []string{}
	}
	if cfg.Parental.RecreationDays == nil {
		cfg.Parental.RecreationDays = []int{0, 1, 2, 3, 4, 5, 6}
	}
	if cfg.Parental.RecreationStart == "" {
		cfg.Parental.RecreationStart = "18:00"
	}
	if cfg.Parental.RecreationEnd == "" {
		cfg.Parental.RecreationEnd = "20:00"
	}
	if cfg.CustomDNS == nil {
		cfg.CustomDNS = map[string]string{}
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
		normalizeConfig(&cfg)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read state file %s: %w", path, err)
	} else {
		normalizeConfig(&cfg)
		if err := s.saveAtomic(&cfg); err != nil {
			return nil, err
		}
	}

	s.current.Store(&cfg)
	return s, nil
}

func (s *Store) Get() *Config {
	return s.current.Load()
}

func (s *Store) OnChange(fn func(*Config)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.watchers = append(s.watchers, fn)
}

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
	if next.ECS.IPv4Mask == 0 || next.ECS.IPv4Mask > 32 {
		next.ECS.IPv4Mask = 24
	}
	if next.ECS.IPv6Mask == 0 || next.ECS.IPv6Mask > 128 {
		next.ECS.IPv6Mask = 56
	}
	normalizeConfig(&next)

	raw, err := json.Marshal(&next)
	if err != nil {
		return err
	}
	var snapshot Config
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return err
	}
	normalizeConfig(&snapshot)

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
