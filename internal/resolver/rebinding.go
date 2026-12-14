package resolver

import (
	"context"
	"net"

	"fluxdns/internal/config"
	"fluxdns/internal/model"
	"github.com/miekg/dns"
)

type RebindingResolver struct {
	NextResolver
	store *config.Store
}

func NewRebindingResolver(store *config.Store) *RebindingResolver {
	return &RebindingResolver{store: store}
}

func (r *RebindingResolver) Name() string { return "rebinding" }

func (r *RebindingResolver) Resolve(ctx context.Context, req *model.Request) (*model.Response, error) {
	if !r.store.Get().Security.RebindingProtection {
		return r.next.Resolve(ctx, req)
	}

	resp, err := r.next.Resolve(ctx, req)
	if err != nil || resp == nil || resp.Res == nil {
		return resp, err
	}

	// Only inspect upstream-derived answers (resolved, cached, or stale); skip CustomDNS / Blocked.
	if resp.RType != model.ResponseResolved && resp.RType != model.ResponseCached && resp.RType != model.ResponseStale {
		return resp, nil
	}

	if hasNonPublicIP(resp.Res) {
		msg := new(dns.Msg)
		msg.SetReply(req.Req)
		msg.RecursionAvailable = true
		msg.Rcode = dns.RcodeSuccess
		return &model.Response{
			Res:    msg,
			RType:  model.ResponseRebind,
			Reason: "REBIND (non-public IP blocked)",
		}, nil
	}

	return resp, nil
}

func hasNonPublicIP(msg *dns.Msg) bool {
	for _, section := range [][]dns.RR{msg.Answer, msg.Extra, msg.Ns} {
		for _, rr := range section {
			switch v := rr.(type) {
			case *dns.A:
				if isNonPublic(v.A) {
					return true
				}
			case *dns.AAAA:
				if isNonPublic(v.AAAA) {
					return true
				}
			case *dns.HTTPS:
				if hasNonPublicHint(v.Value) {
					return true
				}
			case *dns.SVCB:
				if hasNonPublicHint(v.Value) {
					return true
				}
			}
		}
	}
	return false
}

func hasNonPublicHint(values []dns.SVCBKeyValue) bool {
	for _, kv := range values {
		switch h := kv.(type) {
		case *dns.SVCBIPv4Hint:
			for _, ip := range h.Hint {
				if isNonPublic(ip) {
					return true
				}
			}
		case *dns.SVCBIPv6Hint:
			for _, ip := range h.Hint {
				if isNonPublic(ip) {
					return true
				}
			}
		}
	}
	return false
}

func isNonPublic(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}
