package resolver

import (
	"context"
	"net"
	"strconv"
	"strings"

	"fluxdns/internal/config"
	"fluxdns/internal/model"
	"github.com/miekg/dns"
)

type ECSResolver struct {
	NextResolver
	store *config.Store
}

func NewECSResolver(store *config.Store) *ECSResolver {
	return &ECSResolver{store: store}
}

func (r *ECSResolver) Name() string { return "ecs" }

func (r *ECSResolver) Resolve(ctx context.Context, req *model.Request) (*model.Response, error) {
	// Strip client-to-server hop-by-hop EDNS0 options (Cookies, Padding, Keepalive, NSID)
	hadEDNS := req.Req.IsEdns0() != nil
	stripHopByHopEDNS(req.Req)

	cfg := r.store.Get().ECS
	if cfg.Enabled {
		if ip := pickECSIP(cfg, req.ClientIP); ip != nil {
			subnet := formatMaskedSubnet(ip, cfg.IPv4Mask, cfg.IPv6Mask)
			if subnet != "" {
				req.ECSSubnet = subnet
				AttachECS(req.Req, subnet)
			}
		}
	}

	resp, err := r.next.Resolve(ctx, req)
	if err != nil || resp == nil || resp.Res == nil {
		return resp, err
	}

	// Do not leak an OPT record back to a client that did not request EDNS0
	if !hadEDNS {
		stripOPTForCache(resp.Res)
	}
	return resp, nil
}

func pickECSIP(cfg config.ECSConfig, clientIP net.IP) net.IP {
	if custom := strings.TrimSpace(cfg.CustomIP); custom != "" {
		// Allow either "112.134.0.0" or "112.134.0.0/24"
		if idx := strings.IndexByte(custom, '/'); idx != -1 {
			custom = custom[:idx]
		}
		if ip := net.ParseIP(custom); ip != nil && !isNonPublic(ip) {
			return ip
		}
	}
	if clientIP != nil && !isNonPublic(clientIP) {
		return clientIP
	}
	return nil
}

func formatMaskedSubnet(ip net.IP, v4Mask, v6Mask uint8) string {
	if v4 := ip.To4(); v4 != nil {
		if v4Mask == 0 || v4Mask > 32 {
			v4Mask = 24
		}
		masked := v4.Mask(net.CIDRMask(int(v4Mask), 32))
		return masked.String() + "/" + strconv.Itoa(int(v4Mask))
	}
	if len(ip) == net.IPv6len {
		if v6Mask == 0 || v6Mask > 128 {
			v6Mask = 56
		}
		masked := ip.Mask(net.CIDRMask(int(v6Mask), 128))
		return masked.String() + "/" + strconv.Itoa(int(v6Mask))
	}
	return ""
}

// AttachECS attaches an RFC 7871 EDNS0 Client Subnet option to msg.
func AttachECS(msg *dns.Msg, subnetCIDR string) bool {
	if subnetCIDR == "" {
		return false
	}
	ip, ipNet, err := net.ParseCIDR(subnetCIDR)
	if err != nil {
		return false
	}

	ones, bits := ipNet.Mask.Size()
	var family uint16
	if bits == 32 {
		family = 1
		ip = ip.To4()
	} else if bits == 128 {
		family = 2
	} else {
		return false
	}

	opt := msg.IsEdns0()
	if opt == nil {
		msg.SetEdns0(1232, false)
		opt = msg.IsEdns0()
	} else if opt.UDPSize() < 1232 {
		opt.SetUDPSize(1232)
	}

	// Replace any existing ECS option so we never send duplicates
	kept := opt.Option[:0]
	for _, o := range opt.Option {
		if o.Option() != dns.EDNS0SUBNET {
			kept = append(kept, o)
		}
	}
	opt.Option = append(kept, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        family,
		SourceNetmask: uint8(ones),
		SourceScope:   0,
		Address:       ip,
	})
	return true
}

func stripHopByHopEDNS(msg *dns.Msg) {
	opt := msg.IsEdns0()
	if opt == nil || len(opt.Option) == 0 {
		return
	}
	kept := opt.Option[:0]
	for _, o := range opt.Option {
		switch o.Option() {
		case dns.EDNS0COOKIE, dns.EDNS0PADDING, dns.EDNS0TCPKEEPALIVE, dns.EDNS0NSID:
			continue
		default:
			kept = append(kept, o)
		}
	}
	opt.Option = kept
}
