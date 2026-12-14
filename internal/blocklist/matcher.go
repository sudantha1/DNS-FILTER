package blocklist

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	maxDomainLen = 255
	maxLabelLen  = 63
)

type Matcher struct {
	exact    hashSet
	wildcard hashSet
}

func (m *Matcher) ExactCount() int    { return m.exact.len() }
func (m *Matcher) WildcardCount() int { return m.wildcard.len() }
func (m *Matcher) TotalCount() int    { return m.exact.len() + m.wildcard.len() }

// Match checks exact hashSet first, then walks backwards over label boundaries for wildcard rules.
// Returns (matchedRuleType, matched). Zero heap allocations on the hot path.
func (m *Matcher) Match(domain string) (string, bool) {
	if m == nil || domain == "" {
		return "", false
	}
	if m.exact.len() > 0 && m.exact.contains(hashExact(domain)) {
		return "exact", true
	}
	if m.wildcard.len() > 0 && m.matchWildcard(domain) {
		return "wildcard", true
	}
	return "", false
}

func (m *Matcher) matchWildcard(domain string) bool {
	var (
		h        uint64 = fnvOffset64
		labelLen int
	)

	for i := len(domain) - 1; i >= 0; i-- {
		b := domain[i]
		if b != '.' {
			h = fnvStep(h, lowerASCII(b))
			labelLen++
			continue
		}
		if labelLen == 0 {
			continue // ignore leading, trailing, or repeated dots
		}
		if m.wildcard.contains(mix(h)) {
			return true
		}
		h = fnvStep(h, '.')
		labelLen = 0
	}

	return labelLen > 0 && m.wildcard.contains(mix(h))
}

type Builder struct {
	exactKeys    []uint64
	wildcardKeys []uint64
}

func NewBuilder() *Builder {
	return &Builder{}
}

func (b *Builder) Build() *Matcher {
	return &Matcher{
		exact:    newHashSet(b.exactKeys),
		wildcard: newHashSet(b.wildcardKeys),
	}
}

// ParseLine parses one line from Hosts, AdBlock Plus (||domain^), Wildcard (*.domain), Plain Domain, or IP lists.
func (b *Builder) ParseLine(line string) {
	// Strip inline comments (# or !)
	if idx := strings.IndexAny(line, "#!"); idx != -1 {
		line = line[:idx]
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}

	// Skip AdBlock exception rules (@@||...) or cosmetic/path rules
	if strings.HasPrefix(line, "@@") || strings.ContainsAny(line, "/$") {
		return
	}

	fields := strings.Fields(line)
	if len(fields) == 0 {
		return
	}

	// Hosts file format: "0.0.0.0 ads.example.com alias.example.com"
	if len(fields) >= 2 && mightBeIP(fields[0]) && net.ParseIP(fields[0]) != nil {
		for _, host := range fields[1:] {
			b.addSingleEntry(host)
		}
		return
	}

	b.addSingleEntry(fields[0])
}

func (b *Builder) addSingleEntry(raw string) {
	// ABP style "||example.com^" -> wildcard (blocks example.com and all subdomains)
	if strings.HasPrefix(raw, "||") {
		dom := strings.TrimSuffix(strings.TrimPrefix(raw, "||"), "^")
		dom = strings.Trim(dom, ".")
		if isValidDomain(dom) {
			b.wildcardKeys = append(b.wildcardKeys, hashReversed(dom))
		}
		return
	}

	// Wildcard style "*.example.com"
	if strings.HasPrefix(raw, "*.") {
		dom := strings.Trim(raw[2:], ".")
		if !strings.Contains(dom, "*") && isValidDomain(dom) {
			b.wildcardKeys = append(b.wildcardKeys, hashReversed(dom))
		}
		return
	}

	raw = strings.TrimSuffix(raw, "^")
	raw = strings.Trim(raw, ".")
	if raw == "" {
		return
	}

	// Ignore localhost entries commonly found in /etc/hosts lists
	if strings.EqualFold(raw, "localhost") || strings.EqualFold(raw, "localhost.localdomain") ||
		strings.EqualFold(raw, "broadcasthost") || strings.EqualFold(raw, "local") {
		return
	}

	if mightBeIP(raw) && net.ParseIP(raw) != nil {
		b.exactKeys = append(b.exactKeys, hashExact(raw))
		return
	}

	if isValidDomain(raw) {
		b.exactKeys = append(b.exactKeys, hashExact(raw))
	}
}

func (b *Builder) ParseReader(r io.Reader) error {
	scanner := bufio.NewScanner(r)
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 1024*1024)
	for scanner.Scan() {
		b.ParseLine(scanner.Text())
	}
	return scanner.Err()
}

// LoadSources loads a mixed list of remote HTTP/HTTPS URLs and direct inline rules (e.g. "*.ads.com").
// Remote lists are streamed to cacheDir on disk for low peak RAM and offline resilience.
func LoadSources(ctx context.Context, sources []string, cacheDir string, forceDownload bool) (*Matcher, error) {
	if err := os.MkdirAll(cacheDir, 0o750); err != nil {
		return nil, fmt.Errorf("create list cache dir: %w", err)
	}

	client := &http.Client{Timeout: 45 * time.Second}
	builder := NewBuilder()
	var firstErr error

	for _, src := range sources {
		src = strings.TrimSpace(src)
		if src == "" {
			continue
		}

		if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
			path, err := fetchCachedFile(ctx, client, src, cacheDir, forceDownload)
			if err != nil {
				log.Printf("[blocklist] download failed for %s: %v", src, err)
				if firstErr == nil {
					firstErr = fmt.Errorf("%s: %w", src, err)
				}
				continue
			}

			f, err := os.Open(path)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			err = builder.ParseReader(f)
			_ = f.Close()
			if err != nil && firstErr == nil {
				firstErr = err
			}
			continue
		}

		// Direct inline rule (e.g. "ads.example.com", "*.doubleclick.net", "||tracker.com^")
		builder.ParseLine(src)
	}

	return builder.Build(), firstErr
}

func fetchCachedFile(ctx context.Context, client *http.Client, rawURL, cacheDir string, force bool) (string, error) {
	sum := sha256.Sum256([]byte(rawURL))
	cachePath := filepath.Join(cacheDir, hex.EncodeToString(sum[:12])+".list")

	if !force {
		if fi, err := os.Stat(cachePath); err == nil && fi.Size() > 0 && time.Since(fi.ModTime()) < 4*time.Hour {
			return cachePath, nil
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fallbackCache(cachePath, err)
	}
	req.Header.Set("User-Agent", "FluxDNS/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return fallbackCache(cachePath, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fallbackCache(cachePath, fmt.Errorf("http status %d", resp.StatusCode))
	}

	tmpPath := cachePath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fallbackCache(cachePath, err)
	}

	// Stream straight to disk (max 50MB per list to protect 1GB VPS).
	_, copyErr := io.Copy(f, io.LimitReader(resp.Body, 50<<20))
	closeErr := f.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return fallbackCache(cachePath, copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return fallbackCache(cachePath, closeErr)
	}

	if err := os.Rename(tmpPath, cachePath); err != nil {
		_ = os.Remove(tmpPath)
		return fallbackCache(cachePath, err)
	}
	return cachePath, nil
}

func fallbackCache(cachePath string, origErr error) (string, error) {
	if fi, err := os.Stat(cachePath); err == nil && fi.Size() > 0 {
		log.Printf("[blocklist] using cached copy %s after error: %v", filepath.Base(cachePath), origErr)
		return cachePath, nil
	}
	return "", origErr
}

func mightBeIP(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '.' || c == ':') {
			return false
		}
	}
	return true
}

func isValidDomain(s string) bool {
	if len(s) == 0 || len(s) > maxDomainLen {
		return false
	}
	labelLen := 0
	for i := range len(s) {
		c := s[i]
		if c == '.' {
			if labelLen == 0 {
				return false
			}
			labelLen = 0
			continue
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
		labelLen++
		if labelLen > maxLabelLen {
			return false
		}
	}
	return labelLen > 0
}
