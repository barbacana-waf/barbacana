//go:build integration

package pipeline

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// OpenAPI validation must not change the request that goes upstream. The
// validator reads the body and, for a spec with defaults, fills them in; the
// upstream must still get the client's body, query and a Content-Length that
// matches the body, or the proxy sends a truncated request or fails.
func TestIntegration_OpenAPIDoesNotChangeForwardedRequest(t *testing.T) {
	big := `{"name":"` + strings.Repeat("x", 5000) + `"}`
	tests := []struct {
		name       string
		detectOnly bool
		maxBody    int64
		body       string
		framing    string
	}{
		{name: "spec defaults, declared length", body: `{"name":"a"}`, framing: "declared"},
		{name: "spec defaults, chunked", body: `{"name":"a"}`, framing: "chunked"},
		{name: "body over max_body_size in detect_only, declared length", detectOnly: true, maxBody: 100, body: big, framing: "declared"},
		{name: "body over max_body_size in detect_only, chunked", detectOnly: true, maxBody: 100, body: big, framing: "chunked"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			strict := true
			res := openAPIResolved("openapi-forward-test", tt.detectOnly, strict)
			res.OpenAPI.Spec = "../protections/openapi/testdata/specs/defaults.yaml"
			if tt.maxBody > 0 {
				res.Accept.MaxBodySize = tt.maxBody
			}
			h := provisionHandler(t, res)

			r := httptest.NewRequest("POST", "http://example.com/items", strings.NewReader(tt.body))
			r.Header.Set("Host", "example.com")
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("User-Agent", "Mozilla/5.0")
			r.ContentLength = int64(len(tt.body))
			if tt.framing == "chunked" {
				r.ContentLength = -1
			}
			rec := httptest.NewRecorder()

			reached := false
			upstream := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
				reached = true
				got, _ := io.ReadAll(r.Body)
				if string(got) != tt.body {
					t.Errorf("upstream body = %d bytes, want the client's %d bytes", len(got), len(tt.body))
				}
				if r.ContentLength != -1 && r.ContentLength != int64(len(got)) {
					t.Errorf("upstream Content-Length = %d, but the body is %d bytes", r.ContentLength, len(got))
				}
				if r.GetBody != nil {
					rb, err := r.GetBody()
					if err != nil {
						t.Fatalf("GetBody: %v", err)
					}
					again, _ := io.ReadAll(rb)
					if string(again) != tt.body {
						t.Errorf("GetBody replays %d bytes, want the client's %d bytes", len(again), len(tt.body))
					}
				}
				if r.URL.RawQuery != "" {
					t.Errorf("upstream query = %q, want none: the spec default must not be added", r.URL.RawQuery)
				}
				w.WriteHeader(http.StatusOK)
				return nil
			})
			h.ServeHTTP(rec, r, upstream)
			if !reached {
				t.Fatalf("upstream not reached: status %d, body %s", rec.Code, rec.Body.String())
			}
		})
	}
}
