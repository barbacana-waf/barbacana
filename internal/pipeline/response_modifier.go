package pipeline

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"strings"

	"github.com/barbacana-waf/barbacana/internal/metrics"
	"github.com/barbacana-waf/barbacana/internal/protections/crs"
)

// responseModifier intercepts the upstream response so the pipeline can
//   - inject and strip security response headers (always),
//   - buffer status/headers/body up to the route's MaxResponseInspectSize so the
//     WAF response phase can run on the result before any bytes leave
//     the box.
//
// Buffering happens only when the route has an enabled response-phase
// leaf (the pipeline leaves buf nil otherwise) and only for responses
// whose Content-Type the engine inspects (decided in WriteHeader).
// Everything else, event streams included, passes straight through.
//
// Buffering is bounded: once the body exceeds MaxResponseInspectSize the
// modifier hands the captured prefix to onOverflow, which evaluates it
// and may replace the response, and otherwise flushes it and switches to
// direct passthrough. The rest of the body is not inspected. The window is
// separate from the request one (max_inspect_size) and smaller by default,
// because rules over a response body cost CPU on every response served.
type responseModifier struct {
	http.ResponseWriter
	handler     *Handler
	request     *http.Request
	wroteHeader bool

	// lastStatus is the status code passed to WriteHeader, captured
	// regardless of buffering mode. Used by post-proxy code paths
	// (e.g. upstream-error classification) that need the upstream's
	// status whether or not the route opted into buffered inspection.
	lastStatus int

	// Buffering state — present only while the response is being held for
	// inspection. nil-buf means passthrough.
	buf             *bytes.Buffer
	bufStatus       int
	bufHeader       http.Header
	bufLimit        int
	overflowFlushed bool

	// gzipped is true when the response is Content-Encoding: gzip: the
	// buffered bytes are decompressed for evaluation and forwarded as they
	// came. encoded is true for any other encoding except identity: that
	// body is not evaluated, status and headers only.
	gzipped bool
	encoded bool

	// onOverflow evaluates the buffered window when the body outgrows it
	// and reports whether it replaced the response with a block, after
	// which the rest of the body is discarded.
	onOverflow func() (blocked bool)
	blocked    bool
}

func (rm *responseModifier) WriteHeader(code int) {
	if rm.wroteHeader {
		return
	}

	// 1xx informational responses (notably 101 Switching Protocols for
	// WebSocket/h2c upgrades) are not the final response and are never
	// buffered for response-phase WAF inspection. A protocol-upgrade
	// handler hijacks the raw connection immediately after this call and
	// never returns through the normal flushBuffered path, so buffering
	// here would silently drop the status line and headers. This does
	// not set wroteHeader: a real final status still follows.
	//
	// Fingerprinting-header stripping still applies here (it only
	// mutates rm.ResponseWriter.Header(), which is safe before
	// WriteHeader): an upstream can leak Server/X-Powered-By etc. on a
	// 101 handshake just as easily as on a final response. Security
	// header injection and CORS are skipped — they're meaningless on an
	// informational response and CORS in particular assumes a final
	// response is being produced.
	if code >= 100 && code < 200 {
		rm.handler.headerStripper.StripHeaders(rm.ResponseWriter, rm.handler.resolved.Disable)
		rm.ResponseWriter.WriteHeader(code)
		return
	}

	rm.wroteHeader = true
	rm.lastStatus = code

	// Strip headers from upstream.
	rm.handler.headerStripper.StripHeaders(rm.ResponseWriter, rm.handler.resolved.Disable)
	// Inject security headers.
	rm.handler.headerInjector.InjectHeaders(rm.ResponseWriter, rm.handler.resolved.Disable)
	// CORS headers for non-preflight requests.
	if rm.handler.corsHandler != nil {
		rm.handler.corsHandler.SetCORSHeaders(rm.ResponseWriter, rm.request)
	}

	if rm.buf != nil && !crs.InspectableContentType(rm.ResponseWriter.Header().Get("Content-Type")) {
		// Not a type the engine inspects (event streams, downloads,
		// images): release immediately instead of holding it.
		rm.buf = nil
		metrics.ResponseInspectionSkippedTotal.WithLabelValues(rm.handler.resolved.ID, "not_inspectable").Inc()
	}
	if rm.buf != nil {
		switch strings.ToLower(strings.TrimSpace(rm.ResponseWriter.Header().Get("Content-Encoding"))) {
		case "", "identity":
		case "gzip", "x-gzip":
			rm.gzipped = true
		default:
			rm.encoded = true
		}
		// Snapshot the resulting header map at the moment of WriteHeader
		// so the response-phase pass sees exactly what the client would
		// receive. The clone protects against later mutations to
		// rm.ResponseWriter.Header() between Write calls.
		rm.bufStatus = code
		rm.bufHeader = rm.ResponseWriter.Header().Clone()
		return
	}
	rm.ResponseWriter.WriteHeader(code)
}

func (rm *responseModifier) Write(b []byte) (int, error) {
	if !rm.wroteHeader {
		rm.WriteHeader(http.StatusOK)
	}
	if rm.blocked {
		return len(b), nil
	}
	if rm.buf == nil || rm.overflowFlushed {
		return rm.ResponseWriter.Write(b)
	}
	if rm.buf.Len()+len(b) > rm.bufLimit {
		// Body too large to buffer whole. Fill the window, evaluate it
		// (status, headers and, unless encoded, the prefix), then either
		// replace the response or release the prefix and stream the rest
		// uninspected.
		fill := rm.bufLimit - rm.buf.Len()
		rm.buf.Write(b[:fill])
		if !rm.encoded {
			metrics.ResponseInspectionSkippedTotal.WithLabelValues(rm.handler.resolved.ID, "overflow").Inc()
		}
		if rm.onOverflow != nil && rm.onOverflow() {
			rm.blocked = true
			rm.buf = nil
			return len(b), nil
		}
		rm.flushBuffered()
		rm.overflowFlushed = true
		n, err := rm.ResponseWriter.Write(b[fill:])
		return fill + n, err
	}
	return rm.buf.Write(b)
}

// FlushError makes flush behaviour explicit instead of leaking through
// Unwrap: nothing is sent while the response is buffered, and once it is in
// passthrough the flush is forwarded. http.ResponseController prefers this
// method over the one on the underlying writer.
func (rm *responseModifier) FlushError() error {
	if rm.buf != nil {
		return nil
	}
	if !rm.wroteHeader {
		rm.WriteHeader(http.StatusOK)
		if rm.buf != nil {
			return nil
		}
	}
	return http.NewResponseController(rm.ResponseWriter).Flush()
}

func (rm *responseModifier) Unwrap() http.ResponseWriter {
	return rm.ResponseWriter
}

// flushBuffered emits the buffered status, headers (already written to
// rm.ResponseWriter.Header() at WriteHeader time), and body to the
// underlying writer. Used both on overflow and on response-phase pass.
func (rm *responseModifier) flushBuffered() {
	if rm.buf == nil {
		return
	}
	if rm.bufStatus == 0 {
		// Nothing was ever captured: the upstream/proxy errored before
		// WriteHeader was ever called (e.g. dial refused), so there is
		// no status/headers/body to flush. WriteHeader(0) is an invalid
		// HTTP status and net/http panics on it ("invalid WriteHeader
		// code"); returning here lets the caller's error propagate so
		// Caddy can emit its own error response instead.
		rm.buf = nil
		return
	}
	rm.ResponseWriter.WriteHeader(rm.bufStatus)
	if rm.buf.Len() > 0 {
		_, _ = rm.ResponseWriter.Write(rm.buf.Bytes())
	}
	rm.buf = nil
}

// gunzipWindow decompresses up to limit bytes of a buffered gzip body for
// inspection. data may be a prefix of the stream (overflow), so a read that
// ends early still returns what it produced. It returns nil when data is not
// gzip at all.
func gunzipWindow(data []byte, limit int) []byte {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil
	}
	defer func() { _ = zr.Close() }()
	out, _ := io.ReadAll(io.LimitReader(zr, int64(limit)))
	return out
}

// restrictAcceptEncoding narrows the request's Accept-Encoding to what the
// response phase can read back: gzip when the client offered it, otherwise
// nothing. Without this the client picks an encoding the WAF cannot inspect
// (br, zstd) and so switches response-body inspection off for itself.
func restrictAcceptEncoding(h http.Header) {
	// An explicit gzip entry decides; * applies only when gzip is not
	// named (RFC 9110 §12.5.3), so "gzip;q=0, *" refuses gzip.
	explicit, explicitOK, wildcardOK := false, false, false
	for _, v := range h.Values("Accept-Encoding") {
		for _, part := range strings.Split(v, ",") {
			coding, params, _ := strings.Cut(part, ";")
			coding = strings.ToLower(strings.TrimSpace(coding))
			if coding != "gzip" && coding != "x-gzip" && coding != "*" {
				continue
			}
			// q=0 (in any spelling: 0, 0.0, 0.000) means "not acceptable".
			q := strings.ReplaceAll(strings.ToLower(params), " ", "")
			ok := true
			if v, found := strings.CutPrefix(q, "q="); found && strings.Trim(v, "0.") == "" {
				ok = false
			}
			if coding == "*" {
				wildcardOK = wildcardOK || ok
				continue
			}
			explicit = true
			explicitOK = explicitOK || ok
		}
	}
	if explicitOK || (!explicit && wildcardOK) {
		h.Set("Accept-Encoding", "gzip")
		return
	}
	h.Del("Accept-Encoding")
}
