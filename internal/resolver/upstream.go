package resolver

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"fluxdns/internal/config"
	"fluxdns/internal/model"
	"github.com/miekg/dns"
)

const (
	dohContentType = "application/dns-message"
	udpBufferFloor = 1232
	dohMaxAttempts = 3
)

type upstreamEndpoint struct {
	raw        string
	kind       string // "udp", "dot", "doh"
	addr       string
	httpClient *http.Client
	udpClient  *dns.Client
	tcpClient  *dns.Client
	dotClient  *dns.Client
	lastErr    atomic.Int64
}

type upstreamPool struct {
	strategy  string
	timeout   time.Duration
	endpoints []*upstreamEndpoint
}

type UpstreamResolver struct {
	pool atomic.Pointer[upstreamPool]
}

func NewUpstreamResolver(store *config.Store) *UpstreamResolver {
	u := &UpstreamResolver{}
	u.reload(store.Get())
	store.OnChange(u.reload)
	return u
}

func (u *UpstreamResolver) Name() string { return "upstream" }

func (u *UpstreamResolver) reload(cfg *config.Config) {
	timeout := time.Duration(cfg.Upstreams.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	endpoints := make([]*upstreamEndpoint, 0, len(cfg.Upstreams.Servers))
	for _, raw := range cfg.Upstreams.Servers {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if ep := buildEndpoint(raw, timeout); ep != nil {
			endpoints = append(endpoints, ep)
		}
	}

	u.pool.Store(&upstreamPool{
		strategy:  cfg.Upstreams.Strategy,
		timeout:   timeout,
		endpoints: endpoints,
	})
}

func buildEndpoint(raw string, timeout time.Duration) *upstreamEndpoint {
	switch {
	case strings.HasPrefix(raw, "https://"):
		dialer := &net.Dialer{
			Timeout:   timeout,
			KeepAlive: 30 * time.Second,
		}
		tr := &http.Transport{
			DialContext:         dialer.DialContext,
			MaxIdleConns:        64,
			MaxIdleConnsPerHost: 32,
			IdleConnTimeout:     60 * time.Second,
			TLSHandshakeTimeout: timeout,
			ForceAttemptHTTP2:   true,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				ClientSessionCache: tls.NewLRUClientSessionCache(0),
			},
		}
		return &upstreamEndpoint{
			raw:        raw,
			kind:       "doh",
			addr:       raw,
			httpClient: &http.Client{Transport: tr, Timeout: timeout},
		}

	case strings.HasPrefix(raw, "tls://"):
		parsed, err := url.Parse(raw)
		if err != nil {
			return nil
		}
		host := parsed.Hostname()
		port := parsed.Port()
		if port == "" {
			port = "853"
		}
		return &upstreamEndpoint{
			raw:  raw,
			kind: "dot",
			addr: net.JoinHostPort(host, port),
			dotClient: &dns.Client{
				Net:     "tcp-tls",
				Timeout: timeout,
				TLSConfig: &tls.Config{
					ServerName:         host,
					MinVersion:         tls.VersionTLS12,
					ClientSessionCache: tls.NewLRUClientSessionCache(0),
				},
			},
		}

	default:
		addr := raw
		if _, _, err := net.SplitHostPort(addr); err != nil {
			addr = net.JoinHostPort(addr, "53")
		}
		return &upstreamEndpoint{
			raw:       raw,
			kind:      "udp",
			addr:      addr,
			udpClient: &dns.Client{Net: "udp", Timeout: timeout},
			tcpClient: &dns.Client{Net: "tcp", Timeout: timeout},
		}
	}
}

func (u *UpstreamResolver) Resolve(ctx context.Context, req *model.Request) (*model.Response, error) {
	pool := u.pool.Load()
	if pool == nil || len(pool.endpoints) == 0 {
		return nil, errors.New("no upstream servers configured")
	}

	if len(pool.endpoints) == 1 {
		return pool.endpoints[0].query(ctx, req.Req, pool.timeout)
	}

	count := 2
	if pool.strategy == "random" {
		count = 1
	}

	chosen := pickWeighted(pool.endpoints, count)
	if len(chosen) == 1 {
		resp, err := chosen[0].query(ctx, req.Req, pool.timeout)
		if err == nil && resp.Res.Rcode != dns.RcodeServerFailure {
			return resp, nil
		}
		fallback := weightedRandom(pool.endpoints, chosen)
		if fallback != nil {
			return fallback.query(ctx, req.Req, pool.timeout)
		}
		return resp, err
	}

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		resp *model.Response
		err  error
	}
	ch := make(chan result, len(chosen))

	for _, ep := range chosen {
		msgCopy := req.Req.Copy()
		go func(e *upstreamEndpoint) {
			r, err := e.query(raceCtx, msgCopy, pool.timeout)
			ch <- result{resp: r, err: err}
		}(ep)
	}

	var firstFail *model.Response
	var errs []error
	for range len(chosen) {
		res := <-ch
		if res.err != nil {
			errs = append(errs, res.err)
			continue
		}
		if res.resp.Res.Rcode == dns.RcodeServerFailure {
			if firstFail == nil {
				firstFail = res.resp
			}
			continue
		}
		return res.resp, nil
	}

	if firstFail != nil {
		return firstFail, nil
	}
	return nil, errors.Join(errs...)
}

func (e *upstreamEndpoint) query(ctx context.Context, msg *dns.Msg, timeout time.Duration) (*model.Response, error) {
	qCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		resp *dns.Msg
		err  error
	)

	switch e.kind {
	case "doh":
		resp, err = e.exchangeDoH(qCtx, msg)
	case "dot":
		resp, _, err = e.dotClient.ExchangeContext(qCtx, msg, e.addr)
	default:
		resp, err = e.exchangeUDPWithFallback(qCtx, msg)
	}

	if err != nil {
		if !errors.Is(err, context.Canceled) {
			e.lastErr.Store(time.Now().UnixNano())
		}
		return nil, fmt.Errorf("%s: %w", e.raw, err)
	}
	if resp.Rcode == dns.RcodeServerFailure {
		e.lastErr.Store(time.Now().UnixNano())
	}

	return &model.Response{
		Res:    resp,
		RType:  model.ResponseResolved,
		Reason: "RESOLVED (" + e.raw + ")",
	}, nil
}

func (e *upstreamEndpoint) exchangeUDPWithFallback(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	sendMsg := msg
	addedOpt := false
	if opt := msg.IsEdns0(); opt == nil {
		sendMsg = msg.Copy()
		sendMsg.SetEdns0(udpBufferFloor, false)
		addedOpt = true
	} else if opt.UDPSize() < udpBufferFloor {
		sendMsg = msg.Copy()
		sendMsg.IsEdns0().SetUDPSize(udpBufferFloor)
	}

	resp, _, err := e.udpClient.ExchangeContext(ctx, sendMsg, e.addr)
	if err != nil || resp == nil || resp.Truncated || resp.Rcode == dns.RcodeServerFailure {
		tcpResp, _, tcpErr := e.tcpClient.ExchangeContext(ctx, msg, e.addr)
		if tcpErr == nil && tcpResp != nil {
			resp, err = tcpResp, nil
		}
	}
	if err != nil {
		return nil, err
	}

	if addedOpt {
		stripOPT(resp)
	}
	return resp, nil
}

// exchangeDoH retries transparently when a reused keep-alive HTTP/2 connection was closed by upstream.
func (e *upstreamEndpoint) exchangeDoH(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	packed, err := msg.Pack()
	if err != nil {
		return nil, err
	}
	if len(packed) < 2 {
		return nil, errors.New("short packed DNS message")
	}
	packed[0], packed[1] = 0, 0

	var httpResp *http.Response
	for attempt := range dohMaxAttempts {
		if attempt > 0 {
			e.httpClient.CloseIdleConnections()
		}

		var reused atomic.Bool
		traceCtx := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) { reused.Store(info.Reused) },
		})

		req, reqErr := http.NewRequestWithContext(traceCtx, http.MethodPost, e.addr, bytes.NewReader(packed))
		if reqErr != nil {
			return nil, reqErr
		}
		req.Header.Set("Content-Type", dohContentType)
		req.Header.Set("Accept", dohContentType)

		httpResp, err = e.httpClient.Do(req)
		if err == nil || !reused.Load() || ctx.Err() != nil || isTimeoutErr(err) {
			break
		}
		if httpResp != nil {
			_ = httpResp.Body.Close()
		}
	}
	if err != nil {
		return nil, err
	}

	defer func() {
		_, _ = io.CopyN(io.Discard, httpResp.Body, dns.MaxMsgSize)
		_ = httpResp.Body.Close()
	}()

	if httpResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh http status %d", httpResp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(httpResp.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > dns.MaxMsgSize {
		return nil, errors.New("doh response exceeds max DNS size")
	}

	reply := new(dns.Msg)
	if err := reply.Unpack(body); err != nil {
		return nil, err
	}
	reply.Id = msg.Id
	return reply, nil
}

func isTimeoutErr(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func stripOPT(m *dns.Msg) {
	n := 0
	for _, rr := range m.Extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			m.Extra[n] = rr
			n++
		}
	}
	m.Extra = m.Extra[:n]
}

func pickWeighted(all []*upstreamEndpoint, n int) []*upstreamEndpoint {
	chosen := make([]*upstreamEndpoint, 0, n)
	for range n {
		if pick := weightedRandom(all, chosen); pick != nil {
			chosen = append(chosen, pick)
		}
	}
	return chosen
}

func weightedRandom(all, exclude []*upstreamEndpoint) *upstreamEndpoint {
	const baseWeight = 60.0
	var (
		selected *upstreamEndpoint
		total    int
	)

outer:
	for _, ep := range all {
		for _, ex := range exclude {
			if ep == ex {
				continue outer
			}
		}

		w := baseWeight
		if ts := ep.lastErr.Load(); ts > 0 {
			since := time.Since(time.Unix(0, ts))
			if since < time.Hour {
				w = math.Max(1, baseWeight-(baseWeight-since.Minutes()))
			}
		}

		wi := int(w)
		total += wi
		if rand.IntN(total) < wi {
			selected = ep
		}
	}
	return selected
}
