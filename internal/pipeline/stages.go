package pipeline

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/barbacana-waf/barbacana/internal/config"
	"github.com/barbacana-waf/barbacana/internal/metrics"
	"github.com/barbacana-waf/barbacana/internal/protections"
	"github.com/barbacana-waf/barbacana/internal/protections/request"
)

// readBody buffers the request body for stages that need to inspect it.
//
// The read is capped at maxBodySize+1 bytes for every framing, so memory per
// request is bounded whatever the mode and whether or not
// request-validation-max-body-size is enabled. rest is nil when the whole body
// was read. When the cap was hit, rest is the unread remainder: the caller
// either refuses the request (body-size-guard in handler.go) or inspects the
// bytes read and forwards them followed by rest, which is streamed, never
// buffered.
// r.ContentLength is left untouched: for chunked bodies it stays -1 on
// purpose, as CRS's protocol rules (920180/920181) reason about it.
//
// A read error (for example an invalid chunk-size line) is returned: the
// message is broken, so the handler answers 400 in every mode and the request
// goes no further. It is logged and counted (waf_body_inspection_skipped_total).
func (h *Handler) readBody(ctx context.Context, r *http.Request) (body []byte, rest io.Reader, err error) {
	if r.Body == nil || r.ContentLength == 0 {
		return nil, nil, nil
	}
	maxBodySize := h.resolved.Accept.MaxBodySize
	orig := r.Body

	body, err = io.ReadAll(io.LimitReader(orig, maxBodySize+1))
	if err != nil {
		slog.WarnContext(ctx, "request body could not be read; rejecting the request", "err", err.Error())
		metrics.BodyInspectionSkippedTotal.WithLabelValues(h.resolved.ID).Inc()
		return nil, nil, err
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	if int64(len(body)) > maxBodySize {
		return body, orig, nil
	}
	return body, nil, nil
}

// runBodyUnreadable answers 400 for a body that could not be read, whatever the
// mode and even with the leaf disabled: it is a broken message that can be
// neither inspected nor forwarded. It is reported under the catalog's
// malformed-body leaf, the closest canonical name.
func (h *Handler) runBodyUnreadable(ctx context.Context, w http.ResponseWriter, r *http.Request, body []byte, ac *auditCollector) stageOutcome {
	d := protections.Decision{
		Block:      true,
		Protection: request.MalformedBody,
		Reason:     "request body could not be read",
		Status:     http.StatusBadRequest,
	}
	ac.addDecision(d)
	return stageOutcome{block: d}
}

func (h *Handler) blockingMode() bool { return h.resolved.Mode != config.ModeDetect }

// runRateLimit enforces the per-route (or global-default) sliding-window rate
// limit. It is a no-op when no rate_limit block is configured for the route.
// Rate limiting is a config-driven feature, not a catalog-managed protection:
// activation is controlled by the presence of a rate_limit: block, not by the
// enable/disable lists, so h.resolved.Disable is intentionally not consulted.
func (h *Handler) runRateLimit(ctx context.Context, _ http.ResponseWriter, r *http.Request, _ []byte, ac *auditCollector) stageOutcome {
	if h.rateLimiter == nil {
		return stageOutcome{}
	}
	// Extract and Allow are interface methods that may error in future
	// backends (e.g. Redis); current memory backend and extractors never do.
	key, _ := h.rateExtractor.Extract(r, ac.clientIP)
	allowed, _ := h.rateLimiter.Allow(ctx, key)
	if allowed {
		return stageOutcome{}
	}
	d := protections.Decision{
		Block:      true,
		Protection: "rate-limit",
		Reason:     "rate limit exceeded",
		Status:     http.StatusTooManyRequests,
		CWE:        []string{"CWE-400", "CWE-770"},
	}
	ac.addDecision(d)
	if h.blockingMode() {
		return stageOutcome{block: d}
	}
	slog.DebugContext(ctx, "detect-only: rate limit exceeded", "protection", d.Protection, "reason", d.Reason)
	return stageOutcome{}
}

// runRequestValidation enforces method allow-list, host header, URL/header
// size limits, and content-type gating against the route's `accept` config.
func (h *Handler) runRequestValidation(ctx context.Context, w http.ResponseWriter, r *http.Request, body []byte, ac *auditCollector) stageOutcome {
	d := h.reqValidator.ValidateRequest(ctx, r)
	if !d.Block {
		return stageOutcome{}
	}
	ac.addDecision(d)
	if h.blockingMode() {
		return stageOutcome{block: d}
	}
	slog.DebugContext(ctx, "detect-only: request validation", "protection", d.Protection, "reason", d.Reason)
	return stageOutcome{}
}

// runUndeclaredBody applies require-content-type to a body of undeclared
// length, which runRequestValidation cannot judge before the body is read.
func (h *Handler) runUndeclaredBody(ctx context.Context, w http.ResponseWriter, r *http.Request, body []byte, ac *auditCollector) stageOutcome {
	d := h.reqValidator.ValidateUndeclaredBody(r, body)
	if !d.Block {
		return stageOutcome{}
	}
	ac.addDecision(d)
	if h.blockingMode() {
		return stageOutcome{block: d}
	}
	slog.DebugContext(ctx, "detect-only: request validation", "protection", d.Protection, "reason", d.Reason)
	return stageOutcome{}
}

// runBodySizeGuard fires when readBody reports the body hit its cap. For a
// declared Content-Length, runRequestValidation has already refused the
// request in blocking mode; this guard covers undeclared lengths (chunked
// Transfer-Encoding), which that check (gated on ContentLength > 0) cannot
// see. Reuses the request-validation-max-body-size canonical name: this is
// the same protection closing the gap its ContentLength-based check leaves,
// not a separate one.
//
// In blocking mode with the leaf enabled the request is refused with 413. In
// detect_only the decision is recorded and the request goes on; with the leaf
// disabled nothing is recorded. Either way the stages then inspect only the
// first max_body_size bytes, marked with protections.WithBodyCut, and the
// handler streams the rest to the upstream without reading it, so memory stays
// bounded and nothing is blocked that the operator did not ask to block.
func (h *Handler) runBodySizeGuard(ctx context.Context, w http.ResponseWriter, r *http.Request, body []byte, ac *auditCollector) stageOutcome {
	if protections.IsDisabled(request.MaxBodySize, h.resolved.Disable) {
		return stageOutcome{}
	}
	d := protections.Decision{
		Block:      true,
		Protection: request.MaxBodySize,
		Reason:     fmt.Sprintf("body exceeds max_body_size (%d bytes)", h.resolved.Accept.MaxBodySize),
	}
	ac.addDecision(d)
	if h.blockingMode() {
		return stageOutcome{block: d}
	}
	slog.DebugContext(ctx, "detect-only: body over max_body_size; inspecting its first bytes and streaming the rest",
		"protection", d.Protection, "max_body_size", h.resolved.Accept.MaxBodySize)
	return stageOutcome{}
}

// runProtocolChecks runs the native protocol-hardening checks (path
// normalization, smuggling, CRLF, null-byte, method-override) in order.
// Native decisions go through addNativeDecision so the CWE is sourced from
// the Protection itself rather than the canonical-name catalog.
func (h *Handler) runProtocolChecks(ctx context.Context, w http.ResponseWriter, r *http.Request, body []byte, ac *auditCollector) stageOutcome {
	for _, p := range h.protocolChecks {
		if protections.IsDisabled(p.Name(), h.resolved.Disable) {
			continue
		}
		d := p.Evaluate(ctx, r)
		if !d.Block {
			continue
		}
		ac.addNativeDecision(d, p)
		if h.blockingMode() {
			return stageOutcome{block: d}
		}
		slog.DebugContext(ctx, "detect-only: protocol hardening", "protection", d.Protection, "reason", d.Reason)
	}
	return stageOutcome{}
}

// runDecompression enforces the gzip/deflate decompression-ratio limit on
// compressed request bodies. No-op for other encodings or empty bodies.
func (h *Handler) runDecompression(ctx context.Context, w http.ResponseWriter, r *http.Request, body []byte, ac *auditCollector) stageOutcome {
	enc := strings.ToLower(r.Header.Get("Content-Encoding"))
	if (enc != "gzip" && enc != "deflate") || len(body) == 0 {
		return stageOutcome{}
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	rd := h.resourceVal.CheckDecompression(ctx, r)
	r.Body = io.NopCloser(bytes.NewReader(body))
	if !rd.Block {
		return stageOutcome{}
	}
	ac.addDecision(rd)
	// DecompressionRejectedTotal fires on any block, regardless of mode.
	metrics.DecompressionRejectedTotal.WithLabelValues(h.resolved.ID).Inc()
	if h.blockingMode() {
		return stageOutcome{block: rd}
	}
	slog.DebugContext(ctx, "detect-only: decompression limit", "reason", rd.Reason)
	return stageOutcome{}
}

// runJSONXMLBody enforces JSON depth/key and XML depth/entity limits on the
// buffered raw body, gated on Content-Type.
func (h *Handler) runJSONXMLBody(ctx context.Context, w http.ResponseWriter, r *http.Request, body []byte, ac *auditCollector) stageOutcome {
	if len(body) == 0 {
		return stageOutcome{}
	}
	kind := protections.ClassifyMediaType(r.Header.Get("Content-Type"))
	if kind == protections.MediaJSON {
		if d := h.reqValidator.ValidateJSONBody(ctx, body); d.Block {
			ac.addDecision(d)
			if h.blockingMode() {
				return stageOutcome{block: d}
			}
			slog.DebugContext(ctx, "detect-only: JSON body", "protection", d.Protection, "reason", d.Reason)
		}
	}
	if kind == protections.MediaXML {
		if d := h.reqValidator.ValidateXMLBody(ctx, body); d.Block {
			ac.addDecision(d)
			if h.blockingMode() {
				return stageOutcome{block: d}
			}
			slog.DebugContext(ctx, "detect-only: XML body", "protection", d.Protection, "reason", d.Reason)
		}
	}
	return stageOutcome{}
}

// runMultipart enforces multipart upload limits (file count, per-file size,
// double-extension detection). Active only when the route is configured to
// parse multipart and the request actually carries multipart/form-data.
func (h *Handler) runMultipart(ctx context.Context, w http.ResponseWriter, r *http.Request, body []byte, ac *auditCollector) stageOutcome {
	if !h.resolved.RunMultipartParser || len(body) == 0 {
		return stageOutcome{}
	}
	if protections.ClassifyMediaType(r.Header.Get("Content-Type")) != protections.MediaMultipart {
		return stageOutcome{}
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	d := h.multipartVal.Validate(ctx, r)
	r.Body = io.NopCloser(bytes.NewReader(body))
	if !d.Block {
		return stageOutcome{}
	}
	ac.addDecision(d)
	if h.blockingMode() {
		return stageOutcome{block: d}
	}
	slog.DebugContext(ctx, "detect-only: multipart", "protection", d.Protection, "reason", d.Reason)
	return stageOutcome{}
}

// runCORSPreflight handles OPTIONS preflight requests, writing the 204 +
// Access-Control-Allow-* response itself and short-circuiting the pipeline.
// Not a block — no audit, no metric. Must run between the body stages and
// OpenAPI so preflights skip OpenAPI validation (which would otherwise
// reject them).
func (h *Handler) runCORSPreflight(ctx context.Context, w http.ResponseWriter, r *http.Request, body []byte, ac *auditCollector) stageOutcome {
	if h.corsHandler == nil {
		return stageOutcome{}
	}
	if h.corsHandler.HandlePreflight(w, r) {
		return stageOutcome{shortCircuited: true}
	}
	return stageOutcome{}
}

// runOpenAPI validates the request against the route's loaded OpenAPI spec
// (path, method, params, body, content-type). Bumps the pass/fail counter
// every request, regardless of mode.
func (h *Handler) runOpenAPI(ctx context.Context, w http.ResponseWriter, r *http.Request, body []byte, ac *auditCollector) stageOutcome {
	if h.openAPIVal == nil {
		return stageOutcome{}
	}
	// The validator reads the body and sets ContentLength and GetBody from
	// what it read, which for a body over max_body_size is only the
	// buffered part. It works on a copy so the request forwarded upstream
	// keeps the client's body, framing, URL and headers.
	vr := r.Clone(ctx)
	vr.GetBody = nil
	vr.Body = http.NoBody
	if len(body) > 0 {
		vr.Body = io.NopCloser(bytes.NewReader(body))
	}
	d := h.openAPIVal.Validate(ctx, vr)
	if !d.Block {
		metrics.OpenAPIValidationTotal.WithLabelValues(h.resolved.ID, "pass").Inc()
		return stageOutcome{}
	}
	ac.addDecision(d)
	metrics.OpenAPIValidationTotal.WithLabelValues(h.resolved.ID, "fail").Inc()
	// The validator reports every finding; the mode and the route's
	// `strict` setting decide whether it blocks.
	if h.blockingMode() && h.openAPIVal.Strict() {
		return stageOutcome{block: d}
	}
	slog.DebugContext(ctx, "detect-only: openapi", "protection", d.Protection, "reason", d.Reason)
	return stageOutcome{}
}

// runBase64Decoding scans the request for base64-encoded payloads and
// writes any successful decodes to the InspectionArgs attached to ctx.
// CRS will read those synthetic ARGS in the next stage. The stage only
// emits a blocking decision when the per-request decode budget trips
// (base64-decoding-flood); otherwise it accumulates state and falls
// through.
func (h *Handler) runBase64Decoding(ctx context.Context, w http.ResponseWriter, r *http.Request, body []byte, ac *auditCollector) stageOutcome {
	if h.base64Stage == nil {
		return stageOutcome{}
	}
	// The stage sees what Coraza sees: within max_inspect_size and, for a
	// multipart body, without the file contents Coraza is not given.
	view := h.crsEngine.InspectionBody(r.Header.Get("Content-Type"), body, protections.BodyCut(ctx))
	d := h.base64Stage.Evaluate(ctx, r, view)
	if !d.Block {
		return stageOutcome{}
	}
	ac.addDecision(d)
	if h.blockingMode() {
		return stageOutcome{block: d}
	}
	slog.DebugContext(ctx, "detect-only: base64 decoding", "protection", d.Protection, "reason", d.Reason)
	return stageOutcome{}
}

// runCRS evaluates the Coraza WAF (CRS rules) against the request. Produces
// zero or more decisions in one Evaluate call: blocking mode halts on the
// first blocking decision; detect-only accumulates every blocking and every
// non-blocking-but-named match. The anomaly histogram and ac.anomalyScore
// are recorded every request, even when nothing matched.
//
// A child span "coraza.evaluate" wraps the call so traces show the WAF
// step distinctly from the parent request span. Each matched rule fires
// as a span event rather than a span-per-rule (CRS rules can fire 5-50
// times per request, so spans-per-rule explodes trace cardinality).
func (h *Handler) runCRS(ctx context.Context, w http.ResponseWriter, r *http.Request, body []byte, ac *auditCollector) stageOutcome {
	if len(body) > 0 {
		r.Body = io.NopCloser(bytes.NewReader(body))
	}

	ctx, span := startCorazaSpan(ctx)
	defer span.End()

	res := h.crsEngine.Evaluate(ctx, r)
	ac.anomalyScore = res.AnomalyScore
	metrics.AnomalyScoreHistogram.WithLabelValues(h.resolved.ID).Observe(float64(res.AnomalyScore))

	// IsRecording is the standard guard for skipping span work on a
	// no-op span; tracingEnabled.Load was already checked inside
	// startCorazaSpan, so this gates only the (unreachable when
	// disabled) attribute construction path.
	if span.IsRecording() {
		span.SetAttributes(attribute.Int("waf.score", res.AnomalyScore))
		recordRuleMatchEvents(span, res.Decisions)
	}

	for _, d := range res.Decisions {
		if d.Block {
			ac.addDecision(d)
			slog.DebugContext(ctx, "block: CRS", "protection", d.Protection, "reason", d.Reason)
			if h.blockingMode() {
				if span.IsRecording() {
					span.SetAttributes(attribute.String("waf.action", "block"))
				}
				return stageOutcome{block: d}
			}
			continue
		}
		if d.Protection != "" {
			ac.addDecision(d)
		}
	}
	return stageOutcome{}
}

// recordRuleMatchEvents emits one span event per (decision, rule_id)
// pair. Each event carries the protection name as the rule category
// and the integer rule ID — sufficient to correlate a span back to a
// CRS rule in dashboards. Severity is intentionally not emitted: it
// is not on the Decision and would require a per-rule lookup the
// catalog does not expose.
func recordRuleMatchEvents(span trace.Span, decisions []protections.Decision) {
	for _, d := range decisions {
		if d.Protection == "" {
			continue
		}
		for _, rid := range d.MatchedRules {
			span.AddEvent("waf.rule.match",
				trace.WithAttributes(
					attribute.Int("waf.rule.id", rid),
					attribute.String("waf.rule.category", d.Protection),
				),
			)
		}
	}
}

// upstreamSpanAttrs builds the HTTP-semconv attribute set the upstream
// span starts with: method, full URL, server.address/port. Parsing the
// configured upstream string per request is a few microseconds — small
// next to a CRS pass and not worth caching on Handler.
func upstreamSpanAttrs(r *http.Request, upstream string) []attribute.KeyValue {
	attrs := []attribute.KeyValue{
		attribute.String("http.request.method", r.Method),
	}
	u, err := url.Parse(upstream)
	if err != nil {
		// Malformed upstream is a config bug, not a runtime concern;
		// emit the raw string so the operator sees what was attempted.
		attrs = append(attrs, attribute.String("url.full", upstream+r.URL.RequestURI()))
		return attrs
	}
	attrs = append(attrs,
		attribute.String("url.full", u.Scheme+"://"+u.Host+r.URL.RequestURI()),
		attribute.String("server.address", u.Hostname()),
	)
	if port := u.Port(); port != "" {
		attrs = append(attrs, attribute.String("server.port", port))
	}
	return attrs
}

// classifyUpstreamError buckets a proxy-side error into one of the
// labels used by waf_upstream_errors_total. The dashboard relies on
// these labels to answer "WAF blocked vs upstream broken" without
// reading log lines, so the classification rules are deliberately
// conservative — known signals first, "other" as the catch-all.
func classifyUpstreamError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	// Connection refused commonly arrives wrapped in *net.OpError →
	// *os.SyscallError → syscall.Errno. Falling back to a substring
	// match catches the cases where the proxy library has rewrapped
	// the error and Errno comparison no longer works.
	s := err.Error()
	if strings.Contains(s, "connection refused") {
		return "connection_refused"
	}
	if strings.Contains(s, "deadline exceeded") || strings.Contains(s, "timeout") {
		return "timeout"
	}
	return "other"
}

// runResponsePhase wraps the upstream response, runs response-phase WAF
// against the buffered status/headers/body, and either flushes the
// captured response or replaces it with a block.
//
// It is the post-pipeline counterpart to the request stages above:
// it owns response-phase evaluation and block emission, and reports the
// outcome through ro; ServeHTTP's finalize does the request accounting.
func (h *Handler) runResponsePhase(ctx context.Context, w http.ResponseWriter, r *http.Request, reqID string, ac *auditCollector, next caddyhttp.Handler, upstreamElapsed *time.Duration, ro *responseOutcome) error {
	rw := &responseModifier{
		ResponseWriter: w,
		handler:        h,
		request:        r,
		wroteHeader:    false,
		bufLimit:       int(h.resolved.Inspection.MaxResponseInspectSize),
	}
	// Hold the response for inspection only if a response-phase leaf is on.
	if h.crsEngine.InspectsResponses() {
		rw.buf = &bytes.Buffer{}
		rw.onOverflow = func() bool { return h.inspectResponse(ctx, w, r, reqID, ac, rw, ro) }
		// Ask the upstream only for an encoding the response phase can
		// read back. On routes that do not inspect responses the client's
		// Accept-Encoding is forwarded unchanged.
		restrictAcceptEncoding(r.Header)
	}
	upstreamStart := time.Now()
	upstreamCtx, upstreamSpan := startUpstreamSpan(r.Context(), upstreamSpanAttrs(r, h.resolved.Upstream)...)
	err := next.ServeHTTP(rw, r.WithContext(upstreamCtx))
	*upstreamElapsed = time.Since(upstreamStart)
	if err != nil {
		// Upstream/proxy error before flush: pass-through what was
		// captured so the client sees the proxy's error response.
		metrics.UpstreamErrorsTotal.WithLabelValues(h.resolved.ID, classifyUpstreamError(err)).Inc()
		upstreamSpan.SetStatus(codes.Error, err.Error())
		upstreamSpan.End()
		rw.flushBuffered()
		return err
	}
	// Successful proxy call — but the upstream may have returned 5xx.
	// Count those separately so the dashboard can attribute "broken
	// app" vs "broken WAF" without inspecting log lines.
	if rw.wroteHeader && rw.lastStatus >= 500 && rw.lastStatus < 600 {
		metrics.UpstreamErrorsTotal.WithLabelValues(h.resolved.ID, "5xx").Inc()
	}
	if rw.wroteHeader {
		upstreamSpan.SetAttributes(attribute.Int("http.response.status_code", rw.lastStatus))
	}
	upstreamSpan.End()

	// If the writer never produced anything (Caddy short-circuited with
	// no Write/WriteHeader), there is nothing to inspect.
	if !rw.wroteHeader {
		return nil
	}
	if !ro.blocked {
		ro.status = rw.lastStatus
	}

	if rw.buf == nil || rw.blocked || rw.overflowFlushed {
		// Passed through, blocked on overflow, or already evaluated.
		return nil
	}
	if h.inspectResponse(ctx, w, r, reqID, ac, rw, ro) {
		return nil
	}
	rw.flushBuffered()
	return nil
}

// inspectResponse evaluates the buffered response (status and headers
// always; the body unless it has an encoding other than gzip) and, when a
// blocking decision results, replaces it with the WAF block. It reports
// whether the response was replaced.
func (h *Handler) inspectResponse(ctx context.Context, w http.ResponseWriter, r *http.Request, reqID string, ac *auditCollector, rw *responseModifier, ro *responseOutcome) bool {
	var body []byte
	hdr := rw.bufHeader
	switch {
	case rw.encoded:
		metrics.ResponseInspectionSkippedTotal.WithLabelValues(h.resolved.ID, "encoded").Inc()
	case rw.gzipped:
		// Evaluate the decompressed bytes; the client still receives the
		// upstream's compressed body.
		if body = gunzipWindow(rw.buf.Bytes(), rw.bufLimit); body == nil {
			metrics.ResponseInspectionSkippedTotal.WithLabelValues(h.resolved.ID, "encoded").Inc()
		} else {
			// The rules are given plain bytes, so describe them as such:
			// they leave the body alone when it is declared compressed.
			hdr = hdr.Clone()
			hdr.Del("Content-Encoding")
			hdr.Del("Content-Length")
		}
	default:
		body = rw.buf.Bytes()
	}
	res := h.crsEngine.EvaluateResponse(ctx, r, rw.bufStatus, hdr, body)
	for _, d := range res.Decisions {
		if !d.Block {
			if d.Protection != "" {
				ac.addDecision(d)
			}
			continue
		}
		ac.addDecision(d)
		if !h.blockingMode() {
			slog.DebugContext(ctx, "detect-only: response phase", "protection", d.Protection, "reason", d.Reason)
			continue
		}
		// Blocking: replace the buffered response with the WAF block.
		code := protections.StatusFor(d.Protection)
		*ro = responseOutcome{blocked: true, protection: d.Protection, status: code}
		// Discard the buffered upstream response and reset the
		// outbound header map. Without the reset the upstream's
		// Content-Length / Content-Type carry over and corrupt the
		// WAF block payload (length mismatch, wrong type) — the
		// writer's underlying connection has not been written to yet,
		// so a clean reset here is safe.
		rw.buf = nil
		hdrs := w.Header()
		for k := range hdrs {
			delete(hdrs, k)
		}
		h.writeBlock(w, reqID, code)
		// On overflow the upstream is still sending, and Caddy does not
		// flush a fixed-length response by itself: flush so the client
		// gets the block now, not when the upstream finishes.
		if err := http.NewResponseController(w).Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
			slog.DebugContext(ctx, "flush block response", "err", err)
		}
		return true
	}
	return false
}
