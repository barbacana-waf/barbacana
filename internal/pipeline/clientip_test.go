//go:build integration

package pipeline

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/barbacana-waf/barbacana/internal/ratelimit"
)

// The audit entry and the rate-limit key use the client address Caddy
// computed (caddyhttp.ClientIPVarKey): the forwarded client when the peer is
// trusted, the peer when it is not.
func TestClientIPFromCaddy(t *testing.T) {
	cases := []struct {
		name     string
		clientIP any // value Caddy stored; nil = unset
		want     string
	}{
		{"trusted peer, forwarded client", "203.0.113.7", "203.0.113.7"},
		{"untrusted peer", "198.51.100.9", "198.51.100.9"},
		{"unset falls back to remote addr", nil, "198.51.100.9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			buf := captureAuditLogs(t)
			res := testResolved("clientip", false, nil)
			res.RateLimit = &ratelimit.Config{
				Requests: 1, Window: time.Minute,
				Source:  ratelimit.SourceConfig{Type: ratelimit.SourceTypeIP},
				Backend: ratelimit.BackendConfig{Type: ratelimit.BackendTypeMemory, MaxKeys: 10, TTL: time.Minute},
			}
			h := provisionHandler(t, res)

			send := func(peerPort string) int {
				r := httptest.NewRequest("GET", "http://example.com/", nil)
				r.Header.Set("Host", "example.com")
				r.Header.Set("User-Agent", "Mozilla/5.0")
				r.Header.Set("Accept", "*/*")
				r.RemoteAddr = "198.51.100.9:" + peerPort
				vars := map[string]any{}
				if tc.clientIP != nil {
					vars[caddyhttp.ClientIPVarKey] = tc.clientIP
				}
				r = r.WithContext(context.WithValue(r.Context(), caddyhttp.VarsCtxKey, vars))
				w := httptest.NewRecorder()
				_ = h.ServeHTTP(w, r, upstreamHandler)
				return w.Code
			}
			if c := send("1111"); c != http.StatusOK {
				t.Fatalf("first request = %d", c)
			}
			if c := send("2222"); c != http.StatusTooManyRequests {
				t.Fatalf("second request = %d, want 429", c)
			}
			entries := parseAuditEntries(buf)
			if len(entries) == 0 {
				t.Fatal("no audit entry")
			}
			if got := entries[len(entries)-1]["source_ip"]; got != tc.want {
				t.Errorf("audit source_ip = %v, want %s", got, tc.want)
			}
			// The limiter key is the client address: probe it directly.
			if ok, _ := h.rateLimiter.Allow(context.Background(), tc.want); ok {
				t.Errorf("limiter has no entry for %s", tc.want)
			}
		})
	}
}
