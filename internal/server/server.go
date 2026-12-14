package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"fluxdns/internal/config"
	"fluxdns/internal/model"
	"fluxdns/internal/resolver"
	"github.com/miekg/dns"
)

//go:embed index.html
var dashboardHTML []byte

const (
	sessionCookieName = "fluxdns_session"
	sessionDuration   = 7 * 24 * time.Hour
)

type Server struct {
	store      *config.Store
	chain      resolver.ChainedResolver
	stats      *resolver.StatsResolver
	blocking   *resolver.BlockingResolver
	caching    *resolver.CachingResolver
	dnsServers []*dns.Server
	webServer  *http.Server
	tlsBundle  *TLSBundle

	sessMu   sync.Mutex
	sessions map[string]time.Time
}

func New(
	store *config.Store,
	chain resolver.ChainedResolver,
	stats *resolver.StatsResolver,
	blocking *resolver.BlockingResolver,
	caching *resolver.CachingResolver,
) (*Server, error) {
	cfg := store.Get()

	tlsBundle, err := BuildTLS(cfg.TLS)
	if err != nil {
		return nil, err
	}

	s := &Server{
		store:     store,
		chain:     chain,
		stats:     stats,
		blocking:  blocking,
		caching:   caching,
		tlsBundle: tlsBundle,
		sessions:  make(map[string]time.Time),
	}

	mux := dns.NewServeMux()
	mux.HandleFunc(".", s.onDNSRequest)

	if cfg.ListenDNS != "" {
		s.dnsServers = append(s.dnsServers,
			&dns.Server{
				Addr:          cfg.ListenDNS,
				Net:           "udp",
				Handler:       mux,
				UDPSize:       65535,
				MsgAcceptFunc: acceptUDPQuery,
			},
			&dns.Server{
				Addr:    cfg.ListenDNS,
				Net:     "tcp",
				Handler: mux,
			},
		)
	}

	if cfg.ListenDoT != "" && tlsBundle != nil {
		s.dnsServers = append(s.dnsServers, &dns.Server{
			Addr:      cfg.ListenDoT,
			Net:       "tcp-tls",
			TLSConfig: tlsBundle.TLSConfig,
			Handler:   mux,
		})
	}

	httpMux := http.NewServeMux()
	httpMux.HandleFunc("GET /{$}", s.handleDashboard)
	httpMux.HandleFunc("GET /api/auth/status", s.handleAuthStatus)
	httpMux.HandleFunc("POST /api/auth/login", s.handleAuthLogin)
	httpMux.HandleFunc("POST /api/auth/logout", s.handleAuthLogout)

	httpMux.HandleFunc("GET /api/setup/info", s.withAuth(s.handleSetupInfo))
	httpMux.HandleFunc("GET /api/config", s.withAuth(s.handleGetConfig))
	httpMux.HandleFunc("PUT /api/config", s.withAuth(s.handlePutConfig))
	httpMux.HandleFunc("GET /api/stats", s.withAuth(s.handleGetStats))
	httpMux.HandleFunc("GET /api/logs", s.withAuth(s.handleGetLogs))
	httpMux.HandleFunc("GET /api/analytics", s.withAuth(s.handleGetAnalytics))
	httpMux.HandleFunc("POST /api/analytics/reset", s.withAuth(s.handleResetAnalytics))
	httpMux.HandleFunc("GET /api/blocking/status", s.withAuth(s.handleBlockingStatus))
	httpMux.HandleFunc("POST /api/blocking/refresh", s.withAuth(s.handleBlockingRefresh))
	httpMux.HandleFunc("GET /api/cache/status", s.withAuth(s.handleCacheStatus))
	httpMux.HandleFunc("POST /api/cache/flush", s.withAuth(s.handleCacheFlush))
	httpMux.HandleFunc("/dns-query", s.handleDoH)

	s.webServer = &http.Server{
		Addr:              cfg.ListenWeb,
		Handler:           httpMux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	return s, nil
}

func (s *Server) isSessionValid(r *http.Request) bool {
	auth := s.store.Get().Auth
	if auth.Password == "" {
		return true
	}

	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return false
	}

	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	exp, ok := s.sessions[c.Value]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(s.sessions, c.Value)
		return false
	}
	return true
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	if s.isSessionValid(r) {
		return true
	}
	if r.Header.Get("X-FluxDNS-UI") == "1" {
		return false
	}
	auth := s.store.Get().Auth
	if user, pass, ok := r.BasicAuth(); ok {
		return checkCredentials(auth, user, pass)
	}
	return false
}

func checkCredentials(auth config.AuthConfig, user, pass string) bool {
	expectedUser := auth.Username
	if expectedUser == "" {
		expectedUser = "admin"
	}
	uOK := subtle.ConstantTimeCompare([]byte(user), []byte(expectedUser)) == 1
	pOK := subtle.ConstantTimeCompare([]byte(pass), []byte(auth.Password)) == 1
	return uOK && pOK
}

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthenticated(r) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	auth := s.store.Get().Auth
	user := auth.Username
	if user == "" {
		user = "admin"
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"auth_enabled":  auth.Password != "",
		"authenticated": s.isSessionValid(r),
		"username":      user,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	auth := s.store.Get().Auth
	if auth.Password != "" && !checkCredentials(auth, body.Username, body.Password) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "Invalid username or password"})
		return
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		http.Error(w, "session error", http.StatusInternalServerError)
		return
	}
	token := hex.EncodeToString(raw)

	s.sessMu.Lock()
	now := time.Now()
	for k, exp := range s.sessions {
		if now.After(exp) {
			delete(s.sessions, k)
		}
	}
	s.sessions[token] = now.Add(sessionDuration)
	s.sessMu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionDuration.Seconds()),
	})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		s.sessMu.Lock()
		delete(s.sessions, c.Value)
		s.sessMu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
	})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "logged_out"})
}

func (s *Server) Start() error {
	if s.tlsBundle != nil && s.tlsBundle.ACMEHTTP != nil {
		go func() {
			log.Printf("[acme] HTTP-01 challenge listener on %s", s.tlsBundle.ACMEHTTP.Addr)
			if err := s.tlsBundle.ACMEHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[acme] error: %v", err)
			}
		}()
	}

	for _, ds := range s.dnsServers {
		srv := ds
		go func() {
			log.Printf("[dns] listening on %s (%s)", srv.Addr, strings.ToUpper(srv.Net))
			if err := srv.ListenAndServe(); err != nil {
				log.Printf("[dns] %s listener stopped: %v", srv.Net, err)
			}
		}()
	}

	go func() {
		log.Printf("[web] dashboard & DoH listening on http://localhost%s", s.webServer.Addr)
		if err := s.webServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[web] error: %v", err)
		}
	}()

	return nil
}

func (s *Server) Stop(ctx context.Context) {
	for _, ds := range s.dnsServers {
		_ = ds.ShutdownContext(ctx)
	}
	_ = s.webServer.Shutdown(ctx)
	if s.tlsBundle != nil && s.tlsBundle.ACMEHTTP != nil {
		_ = s.tlsBundle.ACMEHTTP.Shutdown(ctx)
	}
}

func (s *Server) onDNSRequest(w dns.ResponseWriter, msg *dns.Msg) {
	proto := model.ProtoUDP
	var ip net.IP

	switch a := w.RemoteAddr().(type) {
	case *net.UDPAddr:
		ip = a.IP
	case *net.TCPAddr:
		ip = a.IP
		proto = model.ProtoTCP
	}

	clientID := ""
	if cs, ok := w.(dns.ConnectionStater); ok && cs.ConnectionState() != nil {
		proto = model.ProtoDoT
		clientID = extractClientID(cs.ConnectionState().ServerName, s.store.Get().TLS.Domain)
	}

	req := &model.Request{
		ClientIP:  ip,
		ClientID:  clientID,
		Protocol:  proto,
		Req:       msg,
		StartTime: time.Now(),
	}

	reply := s.executeSafe(context.Background(), req)
	if reply != nil {
		_ = w.WriteMsg(reply)
	}
}

func (s *Server) executeSafe(ctx context.Context, req *model.Request) (reply *dns.Msg) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[dns] recovered panic: %v", r)
			fail := new(dns.Msg)
			fail.SetRcode(req.Req, dns.RcodeServerFailure)
			reply = fail
		}
	}()

	if len(req.Req.Question) != 1 {
		fail := new(dns.Msg)
		fail.SetRcode(req.Req, dns.RcodeFormatError)
		return fail
	}

	resp, err := s.chain.Resolve(ctx, req)
	if errors.Is(err, model.ErrRateLimited) {
		return nil
	}
	if err != nil || resp == nil || resp.Res == nil {
		fail := new(dns.Msg)
		fail.SetRcode(req.Req, dns.RcodeServerFailure)
		return fail
	}
	return resp.Res
}

func extractClientID(serverName, baseDomain string) string {
	if serverName == "" || baseDomain == "" || strings.EqualFold(serverName, baseDomain) {
		return ""
	}
	suffix := "." + strings.ToLower(baseDomain)
	lower := strings.ToLower(serverName)
	if strings.HasSuffix(lower, suffix) {
		return strings.TrimSuffix(lower, suffix)
	}
	return ""
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(dashboardHTML)
}

func (s *Server) handleSetupInfo(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Get()
	clientIP, _, _ := net.SplitHostPort(r.RemoteAddr)
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		clientIP = strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	host := r.Host
	dohURL := "http://" + host + "/dns-query"
	if cfg.TLS.Domain != "" {
		dohURL = "https://" + cfg.TLS.Domain + "/dns-query"
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"dot_hostname": cfg.TLS.Domain,
		"dot_port":     cfg.ListenDoT,
		"dns_port":     cfg.ListenDNS,
		"doh_url":      dohURL,
		"server_host":  strings.Split(host, ":")[0],
		"client_ip":    clientIP,
		"tls_mode":     cfg.TLS.Mode,
	})
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.store.Get())
}

func (s *Server) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	var next config.Config
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&next); err != nil {
		http.Error(w, "invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.store.Replace(next); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "applied_live"})
}

func (s *Server) handleGetStats(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.stats.Snapshot())
}

func (s *Server) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	offset, _ := strconv.Atoi(q.Get("offset"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 50
	}
	afterTS, _ := strconv.ParseInt(q.Get("after"), 10, 64)

	page := s.stats.QueryLogs(offset, limit, q.Get("filter"), q.Get("q"), q.Get("device"), afterTS)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(page)
}

func (s *Server) handleGetAnalytics(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	rangeKey := q.Get("range")
	if rangeKey == "" {
		rangeKey = "24h"
	}
	device := q.Get("device")

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.stats.Analytics(rangeKey, device))
}

func (s *Server) handleResetAnalytics(w http.ResponseWriter, r *http.Request) {
	_ = s.stats.Reset()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "reset"})
}

func (s *Server) handleBlockingStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.blocking.Status())
}

func (s *Server) handleBlockingRefresh(w http.ResponseWriter, r *http.Request) {
	s.blocking.RefreshNow(context.Background())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "refresh_started"})
}

func (s *Server) handleCacheStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.caching.Status())
}

func (s *Server) handleCacheFlush(w http.ResponseWriter, r *http.Request) {
	s.caching.Flush()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "flushed"})
}

func (s *Server) handleDoH(w http.ResponseWriter, r *http.Request) {
	var raw []byte
	var err error

	switch r.Method {
	case http.MethodGet:
		b64 := r.URL.Query().Get("dns")
		raw, err = base64.RawURLEncoding.DecodeString(b64)
	case http.MethodPost:
		raw, err = io.ReadAll(io.LimitReader(r.Body, dns.MaxMsgSize+1))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err != nil || len(raw) == 0 || len(raw) > dns.MaxMsgSize {
		http.Error(w, "invalid dns message", http.StatusBadRequest)
		return
	}

	msg := new(dns.Msg)
	if err := msg.Unpack(raw); err != nil {
		http.Error(w, "unpack failed", http.StatusBadRequest)
		return
	}

	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	req := &model.Request{
		ClientIP:  net.ParseIP(host),
		Protocol:  model.ProtoDoH,
		Req:       msg,
		StartTime: time.Now(),
	}

	reply := s.executeSafe(r.Context(), req)
	if reply == nil {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}

	out, err := reply.Pack()
	if err != nil {
		http.Error(w, "pack failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(out)
}

func acceptUDPQuery(dh dns.Header) dns.MsgAcceptAction {
	action := dns.DefaultMsgAcceptFunc(dh)
	if action == dns.MsgAccept {
		growQueryStack()
	}
	return action
}

//go:noinline
func growQueryStack() {
	var buf [8192]byte
	runtime.KeepAlive(&buf)
}
