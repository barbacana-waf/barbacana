//go:build integration

package pipeline

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/barbacana-waf/barbacana/internal/metrics"
	"github.com/barbacana-waf/barbacana/internal/protections/crs"
)

// serveThrough runs a provisioned handler behind a real HTTP server so the
// test observes what a client receives and when.
func serveThrough(t *testing.T, h *Handler, next caddyhttp.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := h.ServeHTTP(w, r, next); err != nil {
			t.Errorf("ServeHTTP: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// firstLine reads one line from a response body and fails if it does not
// arrive within the timeout.
func firstLine(t *testing.T, resp *http.Response, timeout time.Duration) string {
	t.Helper()
	ch := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(resp.Body).ReadString('\n')
		ch <- line
	}()
	select {
	case l := <-ch:
		return l
	case <-time.After(timeout):
		t.Fatal("no data reached the client while the upstream was still sending")
		return ""
	}
}

// streamingUpstream writes one chunk, flushes, then waits for release.
func streamingUpstream(contentType string, release <-chan struct{}) caddyhttp.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: one\n\n")
		_ = http.NewResponseController(w).Flush()
		select {
		case <-release:
		case <-time.After(5 * time.Second):
		}
		_, _ = io.WriteString(w, "data: two\n\n")
		return nil
	}
}

func TestResponsePath_EventStreamFlowsBeforeUpstreamFinishes(t *testing.T) {
	h := provisionHandler(t, testResolved("sse-flow", false, nil))
	release := make(chan struct{})
	defer close(release)
	srv := serveThrough(t, h, streamingUpstream("text/event-stream", release))

	resp, err := http.Get(srv.URL + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := firstLine(t, resp, 2*time.Second); got != "data: one\n" {
		t.Errorf("first line = %q", got)
	}
}

func TestResponsePath_NoResponseLeavesMeansNoBuffering(t *testing.T) {
	h := provisionHandler(t, testResolved("no-resp-leaves", false, crs.ResponseLeaves()))
	release := make(chan struct{})
	defer close(release)
	srv := serveThrough(t, h, streamingUpstream("application/json", release))

	resp, err := http.Get(srv.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := firstLine(t, resp, 2*time.Second); got != "data: one\n" {
		t.Errorf("first line = %q", got)
	}
}

func TestResponsePath_StatusHeadersAndBytesPreserved(t *testing.T) {
	h := provisionHandler(t, testResolved("preserve", false, nil))
	for name, size := range map[string]int{"small": 100, "large": 300 * 1024} {
		t.Run(name, func(t *testing.T) {
			payload := strings.Repeat("a", size)
			srv := serveThrough(t, h, func(w http.ResponseWriter, r *http.Request) error {
				w.Header().Set("Content-Type", "text/plain")
				w.Header().Set("X-Upstream", "yes")
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, payload)
				return nil
			})
			resp, err := http.Get(srv.URL + "/x")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusCreated || resp.Header.Get("X-Upstream") != "yes" {
				t.Errorf("status %d header %q", resp.StatusCode, resp.Header.Get("X-Upstream"))
			}
			if !bytes.Equal(body, []byte(payload)) {
				t.Errorf("body len %d, want %d", len(body), size)
			}
		})
	}
}

func respSkipped(route, reason string) float64 {
	return testutil.ToFloat64(metrics.ResponseInspectionSkippedTotal.WithLabelValues(route, reason))
}

// leakNext answers with a database error message (CRS 951230) at the start of
// a body padded to total bytes.
func leakNext(total int, headers map[string]string) caddyhttp.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "text/html")
		}
		w.WriteHeader(http.StatusOK)
		body := "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"
		_, _ = io.WriteString(w, body+strings.Repeat(" ", total-len(body)))
		return nil
	}
}

func TestResponsePath_LeakInPrefixOfOversizedResponseBlocked(t *testing.T) {
	h := provisionHandler(t, testResolved("overflow-leak", false, nil))
	srv := serveThrough(t, h, leakNext(300*1024, nil))
	before := respSkipped("overflow-leak", "overflow")

	resp, err := http.Get(srv.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusOK || bytes.Contains(body, []byte("SQL syntax")) {
		t.Errorf("leak in the first bytes of a large response was released: status %d, %d bytes", resp.StatusCode, len(body))
	}
	if got := respSkipped("overflow-leak", "overflow"); got != before+1 {
		t.Errorf("overflow skipped = %v, want %v", got, before+1)
	}
}

// The response window is max_response_inspect_size, not max_inspect_size:
// a leak past the default 32KB is released, and widening the window catches
// it without touching the request window.
func TestResponsePath_ResponseWindowIsItsOwnSetting(t *testing.T) {
	leakAt := func(offset, total int) caddyhttp.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) error {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			leak := "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"
			_, _ = io.WriteString(w, strings.Repeat(" ", offset)+leak+strings.Repeat(" ", total-offset-len(leak)))
			return nil
		}
	}
	cases := []struct {
		name      string
		window    int64
		wantBlock bool
	}{
		{"default window misses a leak at 40KB", 32 * 1024, false},
		{"wider window catches it", 128 * 1024, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := testResolved("resp-window", false, nil)
			res.Inspection.MaxResponseInspectSize = c.window
			h := provisionHandler(t, res)
			srv := serveThrough(t, h, leakAt(40*1024, 64*1024))
			resp, err := http.Get(srv.URL + "/x")
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if blocked := resp.StatusCode != http.StatusOK; blocked != c.wantBlock {
				t.Errorf("status %d, want blocked=%v", resp.StatusCode, c.wantBlock)
			}
		})
	}
}

func TestResponsePath_SkipReasonsCounted(t *testing.T) {
	h := provisionHandler(t, testResolved("skip-reasons", false, nil))
	cases := []struct {
		name, reason string
		next         caddyhttp.HandlerFunc
	}{
		{"overflow", "overflow", leakNext(300*1024, map[string]string{"Content-Type": "text/plain"})},
		{"encoded", "encoded", leakNext(100, map[string]string{"Content-Encoding": "gzip"})},
		{"not_inspectable", "not_inspectable", leakNext(100, map[string]string{"Content-Type": "image/png"})},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := serveThrough(t, h, c.next)
			before := respSkipped("skip-reasons", c.reason)
			resp, err := http.Get(srv.URL + "/x")
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if got := respSkipped("skip-reasons", c.reason); got != before+1 {
				t.Errorf("%s = %v, want %v", c.reason, got, before+1)
			}
		})
	}
}

// A gzip response is decompressed for evaluation: asking for compression must
// not switch response-body inspection off.
func TestResponsePath_LeakInGzipResponseBlocked(t *testing.T) {
	h := provisionHandler(t, testResolved("gzip-leak", false, nil))
	var upstreamAE string
	srv := serveThrough(t, h, func(w http.ResponseWriter, r *http.Request) error {
		upstreamAE = r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		zw := gzip.NewWriter(w)
		_, _ = io.WriteString(zw, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version")
		return zw.Close()
	})
	req, _ := http.NewRequest("GET", srv.URL+"/x", nil)
	req.Header.Set("Accept-Encoding", "br, gzip")
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Errorf("leak in a gzip response was released: status %d", resp.StatusCode)
	}
	if upstreamAE != "gzip" {
		t.Errorf("upstream saw Accept-Encoding %q, want gzip", upstreamAE)
	}
}
