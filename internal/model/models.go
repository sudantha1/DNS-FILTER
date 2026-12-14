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
	ResponseStale     ResponseType = "STALE"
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
	ClientID  string
	ECSSubnet string // Anonymized client subnet e.g. "103.21.164.0/24"
	Protocol  Protocol
	Req       *dns.Msg
	StartTime time.Time
}

type Response struct {
	Res    *dns.Msg
	RType  ResponseType
	Reason string
}
