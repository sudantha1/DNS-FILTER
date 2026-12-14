package resolver

import (
	"context"
	"net"
	"strings"
	"sync/atomic"

	"fluxdns/internal/config"
	"fluxdns/internal/model"
	"github.com/miekg/dns"
)

type CustomDNSResolver struct {
	NextResolver
	mapping atomic.Pointer[map[string]net.IP]
}

func NewCustomDNSResolver(store *config.Store) *CustomDNSResolver {
	r := &CustomDNSResolver{}
	r.reload(store.Get())
	store.OnChange(r.reload)
	return r
}

func (r *CustomDNSResolver) Name() string { return "custom-dns" }

func (r *CustomDNSResolver) reload(cfg *config.Config) {
	m := make(map[string]net.IP, len(cfg.CustomDNS))
	for domain, ipStr := range cfg.CustomDNS {
		d := strings.ToLower(strings.Trim(strings.TrimSpace(domain), "."))
		ip := net.ParseIP(strings.TrimSpace(ipStr))
		if d != "" && ip != nil {
			m[d] = ip
		}
	}
	r.mapping.Store(&m)
}

func (r *CustomDNSResolver) Resolve(ctx context.Context, req *model.Request) (*model.Response, error) {
	if len(req.Req.Question) != 1 {
		return r.next.Resolve(ctx, req)
	}

	q := req.Req.Question[0]
	domain := strings.ToLower(strings.TrimSuffix(q.Name, "."))
	m := *r.mapping.Load()

	ip, found := m[domain]
	if !found {
		return r.next.Resolve(ctx, req)
	}

	msg := new(dns.Msg)
	msg.SetReply(req.Req)
	msg.RecursionAvailable = true

	if q.Qtype == dns.TypeA && ip.To4() != nil {
		msg.Answer = append(msg.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   ip.To4(),
		})
	} else if q.Qtype == dns.TypeAAAA && ip.To4() == nil {
		msg.Answer = append(msg.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300},
			AAAA: ip,
		})
	}

	return &model.Response{
		Res:    msg,
		RType:  model.ResponseCustomDNS,
		Reason: "CUSTOM DNS (" + ip.String() + ")",
	}, nil
}
