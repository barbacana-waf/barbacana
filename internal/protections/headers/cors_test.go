package headers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/barbacana-waf/barbacana/internal/config"
)

func corsCfg(origins []string, credentials bool) *config.CORSCfg {
	return &config.CORSCfg{
		AllowOrigins:     origins,
		AllowMethods:     []string{"GET", "POST"},
		AllowHeaders:     []string{"Authorization", "Content-Type"},
		AllowCredentials: &credentials,
	}
}

func TestPreflightAllowed(t *testing.T) {
	ch := NewCORSHandler(corsCfg([]string{"https://app.example.com"}, false))
	r := httptest.NewRequest("OPTIONS", "/api", nil)
	r.Header.Set("Origin", "https://app.example.com")
	r.Header.Set("Access-Control-Request-Method", "POST")
	w := httptest.NewRecorder()

	handled := ch.HandlePreflight(w, r)
	if !handled {
		t.Fatal("should handle preflight")
	}
	if w.Code != 204 {
		t.Errorf("status = %d, want 204", w.Code)
	}
	if w.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Errorf("ACAO = %q", w.Header().Get("Access-Control-Allow-Origin"))
	}
	if w.Header().Get("Access-Control-Allow-Methods") == "" {
		t.Error("missing ACAM header")
	}
}

func TestPreflightBlockedOrigin(t *testing.T) {
	ch := NewCORSHandler(corsCfg([]string{"https://app.example.com"}, false))
	r := httptest.NewRequest("OPTIONS", "/api", nil)
	r.Header.Set("Origin", "https://evil.com")
	r.Header.Set("Access-Control-Request-Method", "POST")
	w := httptest.NewRecorder()

	handled := ch.HandlePreflight(w, r)
	if !handled {
		t.Fatal("should handle preflight")
	}
	if w.Code != 403 {
		t.Errorf("status = %d, want 403", w.Code)
	}
}

func TestCORSResponseHeaders(t *testing.T) {
	ch := NewCORSHandler(corsCfg([]string{"https://app.example.com"}, false))
	r := httptest.NewRequest("GET", "/api", nil)
	r.Header.Set("Origin", "https://app.example.com")
	w := httptest.NewRecorder()

	ch.SetCORSHeaders(w, r)
	if w.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Errorf("ACAO = %q", w.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestCORSBlockedOriginNoHeaders(t *testing.T) {
	ch := NewCORSHandler(corsCfg([]string{"https://app.example.com"}, false))
	r := httptest.NewRequest("GET", "/api", nil)
	r.Header.Set("Origin", "https://evil.com")
	w := httptest.NewRecorder()

	ch.SetCORSHeaders(w, r)
	if w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("should not set ACAO for blocked origin")
	}
}

func TestCORSCredentialsNoWildcard(t *testing.T) {
	ch := NewCORSHandler(corsCfg([]string{"https://app.example.com"}, true))
	r := httptest.NewRequest("GET", "/api", nil)
	r.Header.Set("Origin", "https://app.example.com")
	w := httptest.NewRecorder()

	ch.SetCORSHeaders(w, r)
	if w.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Error("missing credentials header")
	}
	if w.Header().Get("Access-Control-Allow-Origin") == "*" {
		t.Error("should never reflect * with credentials")
	}
}

func TestNilCORSHandler(t *testing.T) {
	ch := NewCORSHandler(nil)
	if ch != nil {
		t.Error("nil config should produce nil handler")
	}
	// Nil handler methods should not panic.
	w := httptest.NewRecorder()
	r := httptest.NewRequest("OPTIONS", "/", nil)
	handled := (*CORSHandler)(nil).HandlePreflight(w, r)
	if handled {
		t.Error("nil should not handle")
	}
	(*CORSHandler)(nil).SetCORSHeaders(w, r)
}

func corsReq(origin string) *http.Request {
	r := httptest.NewRequest("GET", "/api", nil)
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	return r
}

func TestCORSDisallowedOriginDropsUpstreamHeaders(t *testing.T) {
	ch := NewCORSHandler(corsCfg([]string{"https://app.example.com"}, false))
	w := httptest.NewRecorder()
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Credentials", "true")
	w.Header().Set("Access-Control-Expose-Headers", "X-Secret")
	ch.SetCORSHeaders(w, corsReq("https://evil.com"))
	for k := range w.Header() {
		if strings.HasPrefix(k, "Access-Control-") {
			t.Errorf("upstream header %s survived: %q", k, w.Header().Get(k))
		}
	}
}

func TestCORSUpstreamCredentialsDoNotSurvive(t *testing.T) {
	ch := NewCORSHandler(corsCfg([]string{"https://app.example.com"}, false))
	w := httptest.NewRecorder()
	w.Header().Set("Access-Control-Allow-Credentials", "true")
	ch.SetCORSHeaders(w, corsReq("https://app.example.com"))
	if got := w.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Errorf("ACAC = %q, want empty", got)
	}
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
		t.Errorf("ACAO = %q", got)
	}
}

func TestCORSVaryPreserved(t *testing.T) {
	ch := NewCORSHandler(corsCfg([]string{"https://app.example.com"}, false))
	w := httptest.NewRecorder()
	w.Header().Add("Vary", "Accept-Encoding")
	ch.SetCORSHeaders(w, corsReq("https://app.example.com"))
	ch.SetCORSHeaders(w, corsReq("https://app.example.com"))
	got := strings.Join(w.Header().Values("Vary"), ",")
	if got != "Accept-Encoding,Origin" {
		t.Errorf("Vary = %q, want Accept-Encoding,Origin", got)
	}
}

func TestCORSNilHandlerLeavesUpstreamHeaders(t *testing.T) {
	var ch *CORSHandler
	w := httptest.NewRecorder()
	w.Header().Set("Access-Control-Allow-Origin", "*")
	ch.SetCORSHeaders(w, corsReq("https://evil.com"))
	if w.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Error("route without cors block must pass upstream headers through")
	}
}

// Responses on a route with a cors block vary by Origin even when no CORS
// header is set: no Origin, or an origin that is not allowed.
func TestCORSVaryOriginOnEveryResponse(t *testing.T) {
	ch := NewCORSHandler(corsCfg([]string{"https://app.example.com"}, false))
	for name, origin := range map[string]string{"no origin": "", "origin not allowed": "https://evil.example"} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			if origin != "" {
				r.Header.Set("Origin", origin)
			}
			w := httptest.NewRecorder()
			ch.SetCORSHeaders(w, r)
			if w.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Fatalf("unexpected Access-Control-Allow-Origin")
			}
			if got := strings.Join(w.Header().Values("Vary"), ","); got != "Origin" {
				t.Errorf("Vary = %q, want Origin", got)
			}
		})
	}
}
