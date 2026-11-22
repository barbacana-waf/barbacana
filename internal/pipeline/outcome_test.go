//go:build integration

package pipeline

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/barbacana-waf/barbacana/internal/config"
	"github.com/barbacana-waf/barbacana/internal/metrics"
)

func requestsTotal(route string) float64 {
	var n float64
	for _, a := range []string{"allowed", "detected", "blocked"} {
		n += testutil.ToFloat64(metrics.RequestsTotal.WithLabelValues(route, a))
	}
	return n
}

func openAPIResolved(id string, detectOnly bool, strict bool) config.Resolved {
	res := testResolved(id, detectOnly, nil)
	res.OpenAPI = &config.OpenAPIRoute{
		Spec:   "../protections/openapi/testdata/specs/petstore.yaml",
		Strict: &strict,
	}
	return res
}

// run serves one request through h and returns the recorder and whether
// the upstream was reached.
func run(t *testing.T, h *Handler, path string, next caddyhttp.HandlerFunc) (*httptest.ResponseRecorder, bool) {
	t.Helper()
	reached := false
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", path, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Accept", "*/*")
	err := h.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		reached = true
		return next(w, r)
	}))
	if err != nil && !errors.Is(err, errUpstreamTest) {
		t.Fatalf("ServeHTTP: %v", err)
	}
	return rec, reached
}

var errUpstreamTest = errors.New("upstream down")

func TestOutcome_OpenAPIViolationNotBlockingIsCountedAndAudited(t *testing.T) {
	cases := []struct {
		name       string
		detectOnly bool
		strict     bool
	}{
		{"detect_only", true, true},
		{"strict_false", false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			id := "oa-" + c.name
			h := provisionHandler(t, openAPIResolved(id, c.detectOnly, c.strict))
			logs := captureAuditLogs(t)
			failBefore := testutil.ToFloat64(metrics.OpenAPIValidationTotal.WithLabelValues(id, "fail"))

			rec, reached := run(t, h, "/unknown", func(w http.ResponseWriter, r *http.Request) error {
				w.WriteHeader(http.StatusOK)
				return nil
			})
			if !reached || rec.Code != http.StatusOK {
				t.Fatalf("request not forwarded: reached=%v code=%d", reached, rec.Code)
			}
			if got := testutil.ToFloat64(metrics.OpenAPIValidationTotal.WithLabelValues(id, "fail")); got != failBefore+1 {
				t.Errorf("openapi fail = %v, want %v", got, failBefore+1)
			}
			entries := parseAuditEntries(logs)
			if len(entries) != 1 || entries[0]["action"] != "detected" {
				t.Fatalf("audit entries = %v, want one detected", entries)
			}
			if p, _ := entries[0]["matched_protections"].([]any); len(p) != 1 || p[0] != "openapi-path-not-in-spec" {
				t.Errorf("matched_protections = %v", entries[0]["matched_protections"])
			}
		})
	}
}

func TestOutcome_OpenAPIViolationBlocksWhenStrictAndBlocking(t *testing.T) {
	h := provisionHandler(t, openAPIResolved("oa-block", false, true))
	rec, reached := run(t, h, "/unknown", func(w http.ResponseWriter, r *http.Request) error { return nil })
	if reached || rec.Code != http.StatusNotFound {
		t.Errorf("reached=%v code=%d, want blocked 404", reached, rec.Code)
	}
}

func TestOutcome_ResponseOnlyDetectionInDetectOnlyIsAudited(t *testing.T) {
	h := provisionHandler(t, testResolved("resp-detect", true, nil))
	logs := captureAuditLogs(t)
	before := requestsTotal("resp-detect")

	rec, _ := run(t, h, "/x", leakNext(200, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("detect_only must forward the response, got %d", rec.Code)
	}
	entries := parseAuditEntries(logs)
	if len(entries) != 1 || entries[0]["action"] != "detected" {
		t.Fatalf("audit entries = %v, want one detected", entries)
	}
	if got := testutil.ToFloat64(metrics.RequestsTotal.WithLabelValues("resp-detect", "detected")); got != 1 {
		t.Errorf("detected = %v, want 1", got)
	}
	if got := requestsTotal("resp-detect") - before; got != 1 {
		t.Errorf("requests_total grew by %v, want 1", got)
	}
}

func TestOutcome_EveryPathCountsOnceAndAuditsAtMostOnce(t *testing.T) {
	cases := []struct {
		name      string
		detect    bool
		path      string
		next      caddyhttp.HandlerFunc
		wantCode  int
		wantAudit int
		wantLabel string
	}{
		{"allowed", false, "/ok", func(w http.ResponseWriter, r *http.Request) error { w.WriteHeader(200); return nil }, 200, 0, "allowed"},
		{"request_detected", true, "/ok?q=%3Cscript%3Ealert(1)%3C/script%3E", func(w http.ResponseWriter, r *http.Request) error { w.WriteHeader(200); return nil }, 200, 1, "detected"},
		{"early_block", false, "/ok?q=%3Cscript%3Ealert(1)%3C/script%3E", func(w http.ResponseWriter, r *http.Request) error { w.WriteHeader(200); return nil }, 403, 1, "blocked"},
		{"response_block", false, "/ok", leakNext(200, nil), 0, 1, "blocked"},
		{"upstream_error", false, "/ok", func(w http.ResponseWriter, r *http.Request) error { return errUpstreamTest }, 200, 0, "allowed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			id := "once-" + c.name
			h := provisionHandler(t, testResolved(id, c.detect, nil))
			logs := captureAuditLogs(t)
			rec, _ := run(t, h, c.path, c.next)
			if c.wantCode != 0 && rec.Code != c.wantCode {
				t.Errorf("code = %d, want %d", rec.Code, c.wantCode)
			}
			if got := requestsTotal(id); got != 1 {
				t.Errorf("waf_requests_total grew by %v, want 1", got)
			}
			if got := testutil.ToFloat64(metrics.RequestsTotal.WithLabelValues(id, c.wantLabel)); got != 1 {
				t.Errorf("%s = %v, want 1", c.wantLabel, got)
			}
			if got := len(parseAuditEntries(logs)); got != c.wantAudit {
				t.Errorf("audit lines = %d, want %d", got, c.wantAudit)
			}
		})
	}
}

// The reverse proxy aborts the handler with a panic when the client goes away
// mid-response. The request must still be counted.
func TestOutcome_UpstreamAbortIsStillCounted(t *testing.T) {
	h := provisionHandler(t, testResolved("abort", false, nil))
	before := requestsTotal("abort")
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Accept", "*/*")
	func() {
		defer func() {
			if r := recover(); r != http.ErrAbortHandler {
				t.Fatalf("recovered %v, want http.ErrAbortHandler", r)
			}
		}()
		_ = h.ServeHTTP(httptest.NewRecorder(), req, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			panic(http.ErrAbortHandler)
		}))
	}()
	if got := requestsTotal("abort"); got != before+1 {
		t.Errorf("waf_requests_total grew by %v, want 1", got-before)
	}
}
