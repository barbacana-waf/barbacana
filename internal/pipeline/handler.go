package pipeline

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.opentelemetry.io/otel/trace"

	"github.com/barbacana-waf/barbacana/internal/audit"
	"github.com/barbacana-waf/barbacana/internal/config"
	"github.com/barbacana-waf/barbacana/internal/metrics"
	"github.com/barbacana-waf/barbacana/internal/protections"
	"github.com/barbacana-waf/barbacana/internal/protections/base64decode"
	"github.com/barbacana-waf/barbacana/internal/protections/crs"
	"github.com/barbacana-waf/barbacana/internal/protections/headers"
	"github.com/barbacana-waf/barbacana/internal/protections/openapi"
	"github.com/barbacana-waf/barbacana/internal/protections/protocol"
	"github.com/barbacana-waf/barbacana/internal/protections/request"
	"github.com/barbacana-waf/barbacana/internal/ratelimit"
)

func init() {
	caddy.RegisterModule(Handler{})
}

// Handler is the Caddy middleware that evaluates all barbacana protections.
type Handler struct {
	RouteID string `json:"route_id,omitempty"`

	resolved       *config.Resolved
	reqValidator   *request.Validator
	multipartVal   *request.MultipartValidator
	resourceVal    *request.ResourceValidator
	crsEngine      *crs.Engine
	openAPIVal     *openapi.Validator
	corsHandler    *headers.CORSHandler
	headerInjector *headers.Injector
	headerStripper *headers.Stripper
	protocolChecks []protections.Protection
	base64Stage    *base64decode.Stage
	rateLimiter    ratelimit.Limiter
	rateExtractor  ratelimit.KeyExtractor
}

func (Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.barbacana",
		New: func() caddy.Module { return new(Handler) },
	}
}

func (h *Handler) Provision(ctx caddy.Context) error {
	// Caddy's HTTP metrics module (caddy_http_*) registers on the
	// per-context registry, which is created fresh on every config
	// load. Bridge it into the metrics package so /metrics serves
	// caddy_http_* alongside waf_* and go_*. Safe to call once per
	// route — the registry is the same across modules in this load.
	metrics.SetCaddyGatherer(ctx.GetMetricsRegistry())

	res := GetConfig(h.RouteID)
	if res == nil {
		return fmt.Errorf("no resolved config for route %q", h.RouteID)
	}
	h.resolved = res

	h.reqValidator = request.NewValidator(*res)
	h.multipartVal = request.NewMultipartValidator(*res)
	h.resourceVal = request.NewResourceValidator(*res)
	h.corsHandler = headers.NewCORSHandler(res.CORS)
	h.headerInjector = headers.NewInjector(*res)
	h.headerStripper = headers.NewStripper(*res)

	h.protocolChecks = []protections.Protection{
		// Normalization runs first: DoubleEncode uses RawPath before PathNorm clears it.
		protocol.DoubleEncode{},
		protocol.PathNorm{},
		protocol.UnicodeNorm{},
		protocol.Smuggling{},
		protocol.CRLF{},
		protocol.NullByte{},
		protocol.MethodOverrideStrip{},
	}

	engine, err := crs.NewEngine(*res)
	if err != nil {
		return fmt.Errorf("create CRS engine for route %q: %w", h.RouteID, err)
	}
	h.crsEngine = engine

	if res.OpenAPI != nil && res.OpenAPI.Spec != "" {
		val, err := openapi.NewValidator(res.OpenAPI.Spec, *res)
		if err != nil {
			return fmt.Errorf("create OpenAPI validator for route %q: %w", h.RouteID, err)
		}
		h.openAPIVal = val
	}

	h.base64Stage = base64decode.New(res.Disable)

	if res.RateLimit != nil {
		l, err := ratelimit.NewMemoryLimiter(*res.RateLimit)
		if err != nil {
			return fmt.Errorf("create rate limiter for route %q: %w", h.RouteID, err)
		}
		h.rateLimiter = l
		h.rateExtractor, err = ratelimit.NewExtractor(res.RateLimit.Source)
		if err != nil {
			return fmt.Errorf("create rate key extractor for route %q: %w", h.RouteID, err)
		}
	}

	return nil
}

func (h *Handler) Validate() error { return nil }

// ServeHTTP runs the request through the pipeline as a top-down stage table.
// Each stage owns its own evaluation, audit accumulation, and stage-specific
// metrics; the runner handles the common block path (metrics, audit emit,
// response write) so the body of this function reads as the pipeline.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	// Capacity gauge — released via defer so panic recovery still
	// brings it back to zero. Must precede every other tracking step
	// for the "stuck pipeline" detection signal to be honest.
	metrics.RequestsInFlight.Inc()
	defer metrics.RequestsInFlight.Dec()

	// Open the request span first so the trace context is the outermost
	// layer of ctx. Tracing is off by default — the global TracerProvider
	// is the no-op when disabled, so Start/End are essentially free. The
	// helper also injects `traceparent`/`tracestate` back into r.Header
	// so Caddy's reverse_proxy forwards them to the upstream.
	ctx, reqSpan, r := startRequestSpan(r)
	defer reqSpan.End()

	// Attach a mutable InspectionPath to the request context. Normalization
	// stages (path-normalization, unicode-normalization) write to it; CRS
	// reads from it. r.URL is never mutated, so Caddy's reverse proxy
	// forwards the client's original path bytes unchanged.
	ctx = protections.WithInspectionPath(ctx, protections.NewInspectionPath(r))
	// Attach a mutable InspectionArgs alongside it. The base64-decoding
	// stage appends synthetic ARGS here; the CRS engine reads them when
	// it evaluates the request, so the original body and URL stay
	// untouched on the way to the upstream.
	ctx = protections.WithInspectionArgs(ctx, protections.NewInspectionArgs())
	r = r.WithContext(ctx)

	reqID := getRequestID(r)
	ac := newAuditCollector()
	ac.clientIP = clientIPOf(r)
	startTime := time.Now()
	// Upstream round-trip time, populated by runResponsePhase when the
	// request reaches the proxy hop. Stays zero for requests blocked
	// before the hop, so the deferred observation reduces to pure WAF
	// time in that case too.
	var upstreamElapsed time.Duration
	defer func() {
		// waf_request_duration_overhead_seconds is the WAF-only cost:
		// total wall-clock minus the upstream round-trip. The metric
		// must not include time spent talking to the backend, otherwise
		// it tracks total request duration and is meaningless next to
		// caddy_http_request_duration_seconds.
		metrics.RequestDurationOverhead.WithLabelValues(h.resolved.ID).Observe(
			(time.Since(startTime) - upstreamElapsed).Seconds(),
		)
	}()

	stages := []stage{
		{name: "rate-limit", run: h.runRateLimit},
		{name: "request-validation", run: h.runRequestValidation},
		{name: "protocol-hardening", run: h.runProtocolChecks},
		{name: "body-decompression", run: h.runDecompression, needsBody: true},
		{name: "body-json-xml", run: h.runJSONXMLBody, needsBody: true},
		{name: "multipart", run: h.runMultipart, needsBody: true},
		{name: "cors-preflight", run: h.runCORSPreflight},
		{name: "openapi", run: h.runOpenAPI},
		{name: "base64-decoding", run: h.runBase64Decoding, needsBody: true},
		{name: "crs", run: h.runCRS, needsBody: true},
	}
	var body []byte
	// bodyRest is the unread remainder of a body over max_body_size that is
	// let through; it follows body to the upstream.
	var bodyRest io.Reader
	bodyBuffered := false
	for _, s := range stages {
		if s.needsBody && !bodyBuffered {
			var err error
			body, bodyRest, err = h.readBody(ctx, r)
			bodyBuffered = true
			if err != nil {
				h.runStage(ctx, w, r, reqID, ac, nil, stage{name: "request-validation", run: h.runBodyUnreadable})
				return nil
			}
			// A body over the cap, declared or chunked: refused in blocking
			// mode; otherwise the stages inspect the part that was read.
			if bodyRest != nil {
				if h.runStage(ctx, w, r, reqID, ac, body, stage{name: "body-size-guard", run: h.runBodySizeGuard}) {
					return nil
				}
				ctx = protections.WithBodyCut(ctx)
				r = r.WithContext(ctx)
			}
			if h.runStage(ctx, w, r, reqID, ac, body, stage{name: "request-validation", run: h.runUndeclaredBody}) {
				return nil
			}
		}
		if h.runStage(ctx, w, r, reqID, ac, body, s) {
			return nil
		}
	}

	// Restore body for the reverse proxy, followed by whatever was not read.
	switch {
	case bodyRest != nil:
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body), bodyRest))
	case len(body) > 0:
		r.Body = io.NopCloser(bytes.NewReader(body))
	}

	// Deferred: the reverse proxy aborts the handler with a panic when the
	// client goes away mid-response, and the request must still be counted
	// and audited.
	var ro responseOutcome
	defer func() { h.finalize(ctx, r, reqID, ac, reqSpan, ro) }()
	return h.runResponsePhase(ctx, w, r, reqID, ac, next, &upstreamElapsed, &ro)
}

// responseOutcome is what the response phase tells finalize: whether it
// replaced the response with a block, and the status the client saw.
type responseOutcome struct {
	blocked    bool
	protection string
	status     int
}

// finalize is the one place a request that reached the response phase is
// accounted for: one waf_requests_total increment, the per-protection
// counters and one audit entry, whatever the request and response phases
// found. Requests refused before the upstream hop are accounted for by
// runStage, which also runs exactly once.
func (h *Handler) finalize(ctx context.Context, r *http.Request, reqID string, ac *auditCollector, reqSpan trace.Span, ro responseOutcome) {
	route := h.resolved.ID
	switch {
	case ro.blocked:
		metrics.RequestsTotal.WithLabelValues(route, "blocked").Inc()
		metrics.RequestsBlockedTotal.WithLabelValues(route, ro.protection).Inc()
	case ac.hasMatches():
		// Detect-mode matches do not bump RequestsBlockedTotal (nothing
		// was blocked).
		metrics.RequestsTotal.WithLabelValues(route, "detected").Inc()
		recordDetectedOnSpan(reqSpan, ac.protections)
	default:
		metrics.RequestsTotal.WithLabelValues(route, "allowed").Inc()
		return
	}
	// Each matched protection bumps DetectedThreatsTotal, the same counter
	// the runner bumps for an early block, so per-protection threat counts
	// are mode-independent.
	for _, p := range ac.protections {
		metrics.DetectedThreatsTotal.WithLabelValues(route, p).Inc()
	}
	if ro.blocked {
		h.emitAudit(ctx, r, reqID, ac, "blocked", ro.status)
		return
	}
	status := ro.status
	if status == 0 {
		status = http.StatusOK
	}
	h.emitAudit(ctx, r, reqID, ac, "detected", status)
}

// auditCollector accumulates matched protections, rule IDs, and CWEs across
// pipeline stages for a single request.
type auditCollector struct {
	protections  []string
	rules        []int
	cwes         map[string]bool
	seenProt     map[string]bool
	anomalyScore int
	// clientIP is the client address computed once per request: Caddy's
	// client IP (the forwarded client when the peer is a trusted proxy),
	// else the connection's remote address.
	clientIP string
}

func newAuditCollector() *auditCollector {
	return &auditCollector{
		cwes:     map[string]bool{},
		seenProt: map[string]bool{},
	}
}

// addDecision records a decision whose CWEs are sourced from the
// canonical catalog (CRS-mapped or request-side protections), or from
// the Decision itself when it carries pre-formatted CWE entries (used
// by config-driven features like rate limiting that are not in the
// catalog).
//
// Phase 4: CWEForProtection now reads from protections.Catalog and
// returns []string, so a leaf with multiple CWE entries (e.g.
// http-attacks-header-crlf-injection → CWE-93, CWE-113) gets all of
// them attributed.
func (ac *auditCollector) addDecision(d protections.Decision) {
	if !ac.seenProt[d.Protection] {
		ac.seenProt[d.Protection] = true
		ac.protections = append(ac.protections, d.Protection)
		cwes := d.CWE
		if cwes == nil {
			cwes = protections.CWEForProtection(d.Protection)
		}
		for _, cwe := range cwes {
			ac.cwes[cwe] = true
		}
	}
	ac.rules = append(ac.rules, d.MatchedRules...)
}

// addNativeDecision records a decision from a native Protection. Both
// the catalog's CWE list (post-phase-4: source of truth) and the
// Protection's self-declared CWE are merged into the audit set, so the
// union-equality property holds across stage orderings: the resulting
// cwes set is independent of whether native or CRS fired first.
func (ac *auditCollector) addNativeDecision(d protections.Decision, p protections.Protection) {
	if !ac.seenProt[d.Protection] {
		ac.seenProt[d.Protection] = true
		ac.protections = append(ac.protections, d.Protection)
		for _, cwe := range protections.CWEForProtection(d.Protection) {
			ac.cwes[cwe] = true
		}
		if cwe := p.CWE(); cwe != "" {
			ac.cwes[cwe] = true
		}
	}
}

func (ac *auditCollector) cweList() []string {
	if len(ac.cwes) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(ac.cwes))
	for c := range ac.cwes {
		out = append(out, c)
	}
	return out
}

func (ac *auditCollector) hasMatches() bool { return len(ac.protections) > 0 }

// emitAudit writes a structured audit log entry for the request.
// Trace correlation is added inside audit.Emit by reading the active
// span context from ctx, so this function does not need to look up
// the trace ID itself.
func (h *Handler) emitAudit(ctx context.Context, r *http.Request, reqID string, ac *auditCollector, action string, responseCode int) {
	sourceIP := ac.clientIP
	// The peer's port belongs to the peer, not to a forwarded client.
	sourcePort := 0
	if peer, portStr, err := net.SplitHostPort(r.RemoteAddr); err == nil && peer == sourceIP {
		if p, err := strconv.Atoi(portStr); err == nil {
			sourcePort = p
		}
	}

	matchedRules := ac.rules
	if matchedRules == nil {
		matchedRules = []int{}
	}
	matchedProtections := ac.protections
	if matchedProtections == nil {
		matchedProtections = []string{}
	}

	ev := audit.EventFromRequest(r, h.resolved.ID, reqID, time.Now())
	ev.SourceIP = sourceIP
	ev.SourcePort = sourcePort
	ev.Protections = matchedProtections
	ev.RuleIDs = matchedRules
	ev.CWE = ac.cweList()
	ev.AnomalyScore = ac.anomalyScore
	ev.Action = action
	ev.ResponseCode = responseCode
	audit.Emit(ctx, ev)
}

// writeBlock writes a generic block response, honouring a route's custom
// error template if configured.
func (h *Handler) writeBlock(w http.ResponseWriter, reqID string, statusCode int) {
	if h.resolved.ErrorTemplate != nil {
		protections.WriteCustomBlockResponse(w, reqID, statusCode, h.resolved.ErrorTemplate)
		return
	}
	protections.WriteBlockResponse(w, reqID, statusCode)
}

func getRequestID(r *http.Request) string {
	if id := r.Header.Get("X-Request-Id"); id != "" {
		return id
	}
	if v, ok := r.Context().Value(caddyhttp.VarsCtxKey).(map[string]any); ok {
		if uuid, exists := v["uuid"]; exists {
			return fmt.Sprint(uuid)
		}
	}
	return fmt.Sprintf("%p", r)
}

var _ caddyhttp.MiddlewareHandler = (*Handler)(nil)

// clientIPOf returns the client address Caddy computed from trusted_proxies
// (caddyhttp.ClientIPVarKey), falling back to the connection's remote address.
func clientIPOf(r *http.Request) string {
	if ip, ok := caddyhttp.GetVar(r.Context(), caddyhttp.ClientIPVarKey).(string); ok && ip != "" {
		return ip
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}
