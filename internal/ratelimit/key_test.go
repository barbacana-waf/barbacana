package ratelimit

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIPExtractor_UsesClientIP(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "172.16.0.1:1234"
	got, err := IPExtractor{}.Extract(r, "203.0.113.7")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "203.0.113.7" {
		t.Errorf("got %q, want the client IP passed in", got)
	}
}

func TestHeaderExtractor_ReturnsHeader(t *testing.T) {
	e := HeaderExtractor{Header: "CF-Connecting-IP"}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("CF-Connecting-IP", "10.0.0.1")
	r.RemoteAddr = "172.16.0.1:1234"

	got, err := e.Extract(r, "172.16.0.1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "10.0.0.1" {
		t.Errorf("got %q, want %q", got, "10.0.0.1")
	}
}

func TestHeaderExtractor_FallsBackToClientIP(t *testing.T) {
	e := HeaderExtractor{Header: "CF-Connecting-IP"}
	r := httptest.NewRequest("GET", "/", nil)
	// Header is absent: must fall back to the client IP.
	got, err := e.Extract(r, "172.16.0.5")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "172.16.0.5" {
		t.Errorf("got %q, want %q", got, "172.16.0.5")
	}
}

// An IPv6 client is keyed by its /64, an IPv4 client by its address.
func TestIPExtractor_IPv6Prefix(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	cases := map[string]string{
		"2001:db8:1:2:aaaa:bbbb:cccc:dddd": "2001:db8:1:2::/64",
		"2001:db8:1:2::1":                  "2001:db8:1:2::/64",
		"2001:db8:1:3::1":                  "2001:db8:1:3::/64",
		"::ffff:192.0.2.1":                 "192.0.2.1",
		"192.0.2.1":                        "192.0.2.1",
		"not-an-ip":                        "not-an-ip",
	}
	for in, want := range cases {
		got, _ := IPExtractor{}.Extract(r, in)
		if got != want {
			t.Errorf("Extract(%q) = %q, want %q", in, got, want)
		}
	}
}

// A header value longer than 64 bytes is replaced by its SHA-256 hex digest.
func TestHeaderExtractor_LongValueHashed(t *testing.T) {
	e := HeaderExtractor{Header: "X-Api-Key"}
	r := httptest.NewRequest("GET", "/", nil)
	long := strings.Repeat("a", 10000)
	r.Header.Set("X-Api-Key", long)
	got, _ := e.Extract(r, "192.0.2.1")
	sum := sha256.Sum256([]byte(long))
	if want := hex.EncodeToString(sum[:]); got != want {
		t.Errorf("long key = %q, want its SHA-256 hex digest", got)
	}
	r.Header.Set("X-Api-Key", strings.Repeat("b", 64))
	if got, _ := e.Extract(r, "192.0.2.1"); got != strings.Repeat("b", 64) {
		t.Errorf("a 64-byte key must be kept as is, got %q", got)
	}
}
