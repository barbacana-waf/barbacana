package pipeline

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// TestFlushBufferedNoStatusCaptured pins the fix for a panic where
// runResponsePhase always allocates rw.buf up front and calls
// flushBuffered on any upstream/proxy error (see stages.go
// runResponsePhase). If the proxy errored before ever calling
// WriteHeader — e.g. dial refused — bufStatus is still its zero value
// and flushBuffered must not forward that to the underlying
// ResponseWriter: WriteHeader(0) is not a valid HTTP status and
// net/http (and httptest.ResponseRecorder) panic on it. flushBuffered
// must recognize "nothing was ever captured" and become a no-op so the
// caller's error can propagate and Caddy can emit its own error
// response.
func TestFlushBufferedNoStatusCaptured(t *testing.T) {
	rec := httptest.NewRecorder()
	rm := &responseModifier{
		ResponseWriter: rec,
		buf:            &bytes.Buffer{},
		// bufStatus intentionally left at its zero value: WriteHeader
		// was never called because the upstream dial failed.
	}

	rm.flushBuffered() // must not panic

	if rec.Code != 200 {
		t.Errorf("recorder Code = %d, want unchanged default 200 (no WriteHeader call)", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("recorder Body = %q, want empty (nothing to flush)", rec.Body.String())
	}
	if rm.buf != nil {
		t.Errorf("rm.buf = %v, want nil after flushBuffered", rm.buf)
	}
}

// TestFlushBufferedWithCapturedStatus is the companion case: once a
// real status was captured, flushBuffered must still emit it and the
// buffered body as before the fix.
func TestFlushBufferedWithCapturedStatus(t *testing.T) {
	rec := httptest.NewRecorder()
	buf := &bytes.Buffer{}
	buf.WriteString("hello")
	rm := &responseModifier{
		ResponseWriter: rec,
		buf:            buf,
		bufStatus:      201,
	}

	rm.flushBuffered()

	if rec.Code != 201 {
		t.Errorf("recorder Code = %d, want 201", rec.Code)
	}
	if got := rec.Body.String(); got != "hello" {
		t.Errorf("recorder Body = %q, want %q", got, "hello")
	}
	if rm.buf != nil {
		t.Errorf("rm.buf = %v, want nil after flushBuffered", rm.buf)
	}
}

func TestRestrictAcceptEncoding(t *testing.T) {
	cases := map[string]string{
		"gzip, deflate, br, zstd": "gzip",
		"br;q=1.0, GZIP;q=0.8":    "gzip",
		"*":                       "gzip",
		"br, zstd":                "",
		"gzip;q=0, br":            "",
		"gzip; q=0.000":           "",
		"identity":                "",
	}
	for in, want := range cases {
		h := http.Header{"Accept-Encoding": {in}}
		restrictAcceptEncoding(h)
		if got := h.Get("Accept-Encoding"); got != want {
			t.Errorf("Accept-Encoding %q -> %q, want %q", in, got, want)
		}
	}
}

// An explicit gzip preference wins over the * wildcard, in either order.
func TestRestrictAcceptEncodingExplicitGzipBeatsWildcard(t *testing.T) {
	cases := map[string]string{
		"gzip;q=0, *;q=1": "",
		"*, gzip;q=0":     "",
		"*;q=0, gzip":     "gzip",
		"*;q=0":           "",
		"br, *;q=0.5":     "gzip",
	}
	for in, want := range cases {
		h := http.Header{"Accept-Encoding": {in}}
		restrictAcceptEncoding(h)
		if got := h.Get("Accept-Encoding"); got != want {
			t.Errorf("Accept-Encoding %q -> %q, want %q", in, got, want)
		}
	}
}

func TestGunzipWindow(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	// Text that does not compress to a handful of bytes, so that half of the
	// stream still holds whole blocks.
	var plain strings.Builder
	for i := 0; plain.Len() < 64<<10; i++ {
		plain.WriteString(strconv.Itoa(i * 7919))
	}
	_, _ = zw.Write([]byte(plain.String()))
	_ = zw.Close()
	if got := gunzipWindow(buf.Bytes(), 100); len(got) != 100 {
		t.Errorf("window of 100: got %d bytes", len(got))
	}
	// A cut-off stream still yields the bytes before the cut.
	if got := gunzipWindow(buf.Bytes()[:buf.Len()/2], 1<<20); len(got) == 0 {
		t.Error("truncated stream produced nothing")
	}
	if got := gunzipWindow([]byte("not gzip"), 100); got != nil {
		t.Errorf("non-gzip input: got %q, want nil", got)
	}
}
