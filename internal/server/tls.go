package server

import (
	"crypto/tls"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"fluxdns/internal/config"
	"golang.org/x/crypto/acme/autocert"
)

type TLSBundle struct {
	TLSConfig  *tls.Config
	ACMEHTTP   *http.Server // non-nil only in "autocert" mode (listens on :80 for HTTP-01)
}

func BuildTLS(cfg config.TLSConfig) (*TLSBundle, error) {
	switch cfg.Mode {
	case "", "none":
		return nil, nil

	case "autocert":
		if cfg.Domain == "" {
			return nil, fmt.Errorf("tls.domain is required for autocert mode")
		}
		if cfg.CacheDir == "" {
			cfg.CacheDir = "./data/certs"
		}
		if err := os.MkdirAll(cfg.CacheDir, 0o700); err != nil {
			return nil, err
		}

		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(cfg.Domain),
			Cache:      autocert.DirCache(cfg.CacheDir),
		}
		tlsCfg := m.TLSConfig()
		tlsCfg.MinVersion = tls.VersionTLS12

		// HTTP-01 challenge listener on port 80 so Let's Encrypt can issue/renew certs for DoT :853
		acmeSrv := &http.Server{
			Addr:              ":80",
			Handler:           m.HTTPHandler(nil),
			ReadHeaderTimeout: 5 * time.Second,
		}
		return &TLSBundle{TLSConfig: tlsCfg, ACMEHTTP: acmeSrv}, nil

	case "files":
		if cfg.CertFile == "" || cfg.KeyFile == "" {
			return nil, fmt.Errorf("tls.cert_file and tls.key_file are required for files mode")
		}
		reloader, err := newFileCertReloader(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, err
		}
		tlsCfg := &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: reloader.getCertificate,
		}
		return &TLSBundle{TLSConfig: tlsCfg}, nil

	default:
		return nil, fmt.Errorf("unknown tls mode: %s", cfg.Mode)
	}
}

type fileCertReloader struct {
	certFile string
	keyFile  string
	mu       sync.RWMutex
	cert     *tls.Certificate
	modTime  time.Time
}

func newFileCertReloader(certFile, keyFile string) (*fileCertReloader, error) {
	r := &fileCertReloader{certFile: certFile, keyFile: keyFile}
	if err := r.reloadIfNeeded(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *fileCertReloader) reloadIfNeeded() error {
	fi, err := os.Stat(r.certFile)
	if err != nil {
		return err
	}
	r.mu.RLock()
	unchanged := r.cert != nil && !fi.ModTime().After(r.modTime)
	r.mu.RUnlock()
	if unchanged {
		return nil
	}

	loaded, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.cert = &loaded
	r.modTime = fi.ModTime()
	r.mu.Unlock()
	log.Printf("[tls] reloaded certificate from %s", r.certFile)
	return nil
}

func (r *fileCertReloader) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	_ = r.reloadIfNeeded()
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cert, nil
}
