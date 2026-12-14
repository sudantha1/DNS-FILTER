package server

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"runtime"
	"strings"
	"time"

	"fluxdns/internal/config"
	"fluxdns/internal/model"
	"fluxdns/internal/resolver"
	"github.com/miekg/dns"
)

//go:embed index.html
var dashboardHTML []byte

type Server struct {
	store      *config.Store
	chain      resolver.ChainedResolver
	stats      *resolver.StatsResolver
	blocking   *resolver.BlockingResolver
	caching    *resolver.CachingResolver
	dnsServers []*dns.Server
	webServer  *http.Server
	tlsBundle  *TLSBundle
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
	httpMux.HandleFunc("GET /{$}", s.withAuth(s.handleDashboard))
	httpMux.HandleFunc("GET /api/config", s.withAuth(s.handleGetConfig))
	httpMux.HandleFunc("PUT /api/config", s.withAuth(s.handlePutConfig))
	httpMux.HandleFunc("GET /api/stats", s.withAuth(s.handleGetStats))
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

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := s.store.Get().Auth
		if auth.Password == "" {
			next(w, r)
			return
		}
		user, pass, ok := r.BasicAuth()
		expectedUser := auth.Username
		if expectedUser == "" {
			expectedUser = "admin"
		}
		userOK := subtle.ConstantTimeCompare([]byte(user), []byte(expectedUser)) == 1
		passOK := subtle.ConstantTimeCompare([]byte(pass), []byte(auth.Password)) == 1
		if !ok || !userOK || !passOK {
			w.Header().Set("WWW-Authenticate", `Basic realm="FluxDNS"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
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
	_, _ = w.Write(dashboardHTML)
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
