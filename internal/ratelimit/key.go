package ratelimit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
)

// KeyExtractor derives the rate-limit key from an incoming request.
type KeyExtractor interface {
	// Extract returns the key for r. clientIP is the client address resolved
	// by the caller (trusted-proxy aware); this package does not read it from
	// the request itself.
	Extract(r *http.Request, clientIP string) (string, error)
}

// IPExtractor keys on the client IP passed by the caller.
type IPExtractor struct{}

func (e IPExtractor) Extract(_ *http.Request, clientIP string) (string, error) {
	return normalizeIP(clientIP), nil
}

// normalizeIP keys an IPv4 client by its address and an IPv6 client by its
// /64 prefix, so one subscriber cannot take a fresh budget per address.
func normalizeIP(s string) string {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	p, err := addr.Prefix(64)
	if err != nil {
		return s
	}
	return p.String()
}

// maxKeyLen is the longest key stored as is; a longer one is replaced by its
// SHA-256 hex digest so a header value cannot make entries arbitrarily large.
const maxKeyLen = 64

func boundKey(k string) string {
	if len(k) <= maxKeyLen {
		return k
	}
	sum := sha256.Sum256([]byte(k))
	return hex.EncodeToString(sum[:])
}

// HeaderExtractor reads the key from a specific HTTP header. When the header
// is absent, it falls back to the client IP and logs a warning — the proxy
// is responsible for supplying a trustworthy value.
type HeaderExtractor struct {
	Header string
}

func (e HeaderExtractor) Extract(r *http.Request, clientIP string) (string, error) {
	val := r.Header.Get(e.Header)
	if val == "" {
		slog.WarnContext(r.Context(),
			"rate-limit: configured header absent, falling back to client IP",
			"header", e.Header,
			"client_ip", clientIP,
		)
		return normalizeIP(clientIP), nil
	}
	return boundKey(val), nil
}

// NewExtractor constructs the KeyExtractor described by cfg.
func NewExtractor(cfg SourceConfig) (KeyExtractor, error) {
	switch cfg.Type {
	case SourceTypeIP:
		return IPExtractor{}, nil
	case SourceTypeHeader:
		return HeaderExtractor{Header: cfg.Key}, nil
	default:
		return nil, fmt.Errorf("unknown source type %q", cfg.Type)
	}
}
