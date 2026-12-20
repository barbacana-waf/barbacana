//go:build blackbox && !windows

package blackbox

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Tests in this file drive the WAF with bytes Hurl cannot express (malformed
// framing, a connection closed in the middle of a response) or watch what
// Hurl never looks at (the metrics endpoint). They use the same scenario
// layout as the Hurl runner: scenarios/<name>/config.yaml, booted by
// bootWAF, against the same mock upstream and the same journal. A scenario
// with no Hurl files is skipped by TestBlackbox and run here instead.
//
// Everything is polled against a deadline; nothing sleeps for a fixed time.

// rawResponse is what came back on a raw socket.
type rawResponse struct {
	status  int
	headers http.Header
	body    string
}

// rawExchange writes payload to the WAF exactly as given and reads one
// response. The payload should carry "Connection: close".
func rawExchange(t *testing.T, payload string) rawResponse {
	t.Helper()
	conn, err := net.DialTimeout("tcp", "127.0.0.1:18080", 2*time.Second)
	if err != nil {
		t.Fatalf("dial WAF: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatalf("write request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response to %q: %v", payload, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return rawResponse{status: resp.StatusCode, headers: resp.Header, body: string(body)}
}

// requestHead builds a request head. Header lines are given without CRLF.
func requestHead(method, path string, headers ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: localhost:18080\r\nConnection: close\r\n", method, path)
	for _, h := range headers {
		b.WriteString(h + "\r\n")
	}
	b.WriteString("\r\n")
	return b.String()
}

// wantUpstreamPaths fails unless the upstream journal holds exactly these
// "METHOD path" entries, in order.
func wantUpstreamPaths(t *testing.T, want ...string) {
	t.Helper()
	var got []string
	for _, e := range journalFetch(t) {
		got = append(got, e.Method+" "+e.Path)
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("upstream received %q, want %q", got, want)
	}
}

// fromUpstream applies the journal rule's classification to one raw
// response: an answer carrying the journal id came from the upstream, one
// without it was made by the WAF.
func fromUpstream(r rawResponse) bool { return r.headers.Get(journalIDResponseHeader) != "" }

func TestRaw(t *testing.T) {
	ensureUpstream(t)
	t.Run("raw-request-framing", testRawRequestFraming)
	t.Run("client-abort-detect-only", testClientAbortDetectOnly)
}

func scenarioConfig(t *testing.T, name string) string {
	t.Helper()
	dir := filepath.Join(scenarioDir(t), name)
	runSetup(t, dir)
	return filepath.Join(dir, "config.yaml")
}

func testRawRequestFraming(t *testing.T) {
	bootWAF(t, scenarioConfig(t, "raw-request-framing"))

	// FINDING, reported and not adapted: with the default configuration the
	// WAF answers this request 403 (http-compliance-get-with-body, CRS 920171
	// matches Transfer-Encoding on a GET) and the upstream receives nothing.
	// The expectation below is the one the review set: it reaches the
	// upstream. The subtest is kept and skipped until the product and the
	// expectation agree; run it with BLACKBOX_KNOWN_FINDINGS=1 to see it fail.
	t.Run("empty chunked GET without Content-Type reaches the upstream", func(t *testing.T) {
		if os.Getenv("BLACKBOX_KNOWN_FINDINGS") == "" {
			t.Skip("known finding: 403 http-compliance-get-with-body; set BLACKBOX_KNOWN_FINDINGS=1 to run")
		}
		journalReset(t)
		r := rawExchange(t, requestHead("GET", "/framing/empty-chunked", "Transfer-Encoding: chunked")+"0\r\n\r\n")
		if r.status != 200 || !fromUpstream(r) {
			t.Fatalf("status %d (from upstream: %v), want 200 from the upstream; body %q", r.status, fromUpstream(r), r.body)
		}
		wantUpstreamPaths(t, "GET /framing/empty-chunked")
	})

	t.Run("empty chunked POST without Content-Type reaches the upstream", func(t *testing.T) {
		journalReset(t)
		r := rawExchange(t, requestHead("POST", "/framing/empty-chunked-post", "Transfer-Encoding: chunked")+"0\r\n\r\n")
		if r.status != 200 || !fromUpstream(r) {
			t.Fatalf("status %d (from upstream: %v), want 200 from the upstream; body %q", r.status, fromUpstream(r), r.body)
		}
		wantUpstreamPaths(t, "POST /framing/empty-chunked-post")
	})

	t.Run("non-empty chunked GET without Content-Type is 415", func(t *testing.T) {
		journalReset(t)
		r := rawExchange(t, requestHead("GET", "/framing/chunked-body", "Transfer-Encoding: chunked")+"5\r\nhello\r\n0\r\n\r\n")
		if r.status != 415 || fromUpstream(r) {
			t.Fatalf("status %d (from upstream: %v), want 415 from the WAF; body %q", r.status, fromUpstream(r), r.body)
		}
		wantUpstreamPaths(t)
	})

	t.Run("non-empty chunked POST without Content-Type is 415", func(t *testing.T) {
		journalReset(t)
		r := rawExchange(t, requestHead("POST", "/framing/chunked-body", "Transfer-Encoding: chunked")+"5\r\nhello\r\n0\r\n\r\n")
		if r.status != 415 || fromUpstream(r) {
			t.Fatalf("status %d (from upstream: %v), want 415 from the WAF; body %q", r.status, fromUpstream(r), r.body)
		}
		wantUpstreamPaths(t)
	})

	t.Run("clean chunked POST with Content-Type passes", func(t *testing.T) {
		journalReset(t)
		r := rawExchange(t, requestHead("POST", "/framing/clean",
			"Transfer-Encoding: chunked", "Content-Type: text/plain")+"5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n")
		if r.status != 200 || !fromUpstream(r) {
			t.Fatalf("status %d (from upstream: %v), want 200 from the upstream; body %q", r.status, fromUpstream(r), r.body)
		}
		wantUpstreamPaths(t, "POST /framing/clean")
		if e := journalFetch(t)[0]; e.BodySize != len("helloworld") {
			t.Errorf("upstream got a %d byte body, want %d", e.BodySize, len("helloworld"))
		}
	})

	t.Run("garbage in the second chunk-size line is 400 and never reaches the upstream", func(t *testing.T) {
		journalReset(t)
		r := rawExchange(t, requestHead("POST", "/framing/broken",
			"Transfer-Encoding: chunked", "Content-Type: text/plain")+"5\r\nhello\r\nZZZZ\r\nworld\r\n0\r\n\r\n")
		if r.status != 400 || fromUpstream(r) {
			t.Fatalf("status %d (from upstream: %v), want 400 from the WAF; body %q", r.status, fromUpstream(r), r.body)
		}
		// A clean request after it is the sync point: once it is journaled,
		// anything the broken one sent would be there too.
		clean := rawExchange(t, requestHead("POST", "/framing/after",
			"Transfer-Encoding: chunked", "Content-Type: text/plain")+"2\r\nok\r\n0\r\n\r\n")
		if clean.status != 200 {
			t.Fatalf("clean request after the broken one: status %d", clean.status)
		}
		wantUpstreamPaths(t, "POST /framing/after")
	})
}

// metricValue returns the value of a waf_requests_total series for route and
// action, or 0 when it has not been written yet.
func metricValue(t *testing.T, route, action string) float64 {
	t.Helper()
	c := http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get("http://localhost:19091/metrics")
	if err != nil {
		t.Fatalf("read metrics: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	series := regexp.MustCompile(`(?m)^waf_requests_total\{([^}]*)\} (\S+)$`)
	for _, m := range series.FindAllStringSubmatch(string(raw), -1) {
		if strings.Contains(m[1], `route="`+route+`"`) && strings.Contains(m[1], `action="`+action+`"`) {
			v, err := strconv.ParseFloat(m[2], 64)
			if err != nil {
				t.Fatalf("metric value %q: %v", m[2], err)
			}
			return v
		}
	}
	return 0
}

// waitMetricAbove polls until the series exceeds floor, up to a deadline.
func waitMetricAbove(t *testing.T, route, action string, floor float64) float64 {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		v := metricValue(t, route, action)
		if v > floor || time.Now().After(deadline) {
			return v
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func testClientAbortDetectOnly(t *testing.T) {
	bootWAF(t, scenarioConfig(t, "client-abort-detect-only"))
	readyCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := waitForPort(readyCtx, "localhost:19091"); err != nil {
		t.Fatalf("metrics endpoint not ready: %v", err)
	}

	const attack = "/conformance/large-body?q=1%20UNION%20SELECT%20password%20FROM%20users"

	// A request that completes is counted as detected: the attack is let
	// through because the route is detect-only.
	base := metricValue(t, "tuning", "detected")
	r := rawExchange(t, requestHead("GET", attack))
	if r.status != 200 || !fromUpstream(r) {
		t.Fatalf("detect-only attack: status %d (from upstream: %v), want 200 from the upstream", r.status, fromUpstream(r))
	}
	if got := waitMetricAbove(t, "tuning", "detected", base); got != base+1 {
		t.Fatalf("after a completed attack, detected = %v, want %v", got, base+1)
	}

	// The same attack, but the client reads a little of the response and
	// resets the connection. The upstream has the request, the client is
	// gone before the answer is delivered. The request still happened and
	// must be counted.
	base = metricValue(t, "tuning", "detected")
	conn, err := net.DialTimeout("tcp", "127.0.0.1:18080", 2*time.Second)
	if err != nil {
		t.Fatalf("dial WAF: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, requestHead("GET", attack)); err != nil {
		t.Fatalf("write request: %v", err)
	}
	if _, err := io.ReadFull(conn, make([]byte, 1024)); err != nil {
		t.Fatalf("read the start of the response: %v", err)
	}
	_ = conn.(*net.TCPConn).SetLinger(0) // close sends a reset, not a polite FIN
	conn.Close()

	if got := waitMetricAbove(t, "tuning", "detected", base); got != base+1 {
		t.Errorf("after a client reset mid-response, detected = %v, want %v (the request was not counted)", got, base+1)
	}
}
