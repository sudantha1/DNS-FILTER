package model

import (
	"errors"
	"net"
	"time"

	"github.com/miekg/dns"
)

type ResponseType string

const (
	ResponseResolved  ResponseType = "RESOLVED"
	ResponseCached    ResponseType = "CACHED"
	ResponseBlocked   ResponseType = "BLOCKED"
	ResponseCustomDNS ResponseType = "CUSTOMDNS"
	ResponseRebind    ResponseType = "REBIND"
)

type Protocol string

const (
	ProtoUDP Protocol = "UDP"
	ProtoTCP Protocol = "TCP"
	ProtoDoT Protocol = "DoT"
	ProtoDoH Protocol = "DoH"
)

var ErrRateLimited = errors.New("client rate-limited")

type Request struct {
	ClientIP  net.IP
	ClientID  string // Extracted from DoT SNI or DoH path (e.g. "pixel")
	Protocol  Protocol
	Req       *dns.Msg
	StartTime time.Time
}

type Response struct {
	Res    *dns.Msg
	RType  ResponseType
	Reason string
}
