package config

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/barbacana-waf/barbacana/internal/protections"
	"github.com/barbacana-waf/barbacana/internal/ratelimit"
)

func validate(c *Config) error {
	var errs []string
	add := func(msg string) { errs = append(errs, msg) }

	if !isSupportedVersion(c.Version) {
		add(fmt.Sprintf("version: expected one of %s, got %q", supportedVersionsList(), c.Version))
	}
	validateDeploymentMode(c, &errs)
	validatePorts(c, &errs)
	validateTrustedProxies(c, &errs)
	validateDataDir(c.DataDir, usesAutoTLS(c), &errs)
	// routes_dir is reserved for routes.d/*.yaml loading, which is not
	// implemented. Accepting it would validate fine and then load none of
	// the routes the operator put there.
	if c.RoutesDir != "" {
		add("routes_dir: not supported yet; define every route under routes:")
	}
	if len(c.Routes) == 0 {
		add("routes: at least one route is required")
	}

	allNames := protections.ConfigNames()
	validateMode(c.Global.Mode, "global.mode", &errs)
	validateDisableList(c.Global.Disable, "global", allNames, &errs)
	validateEnableList(c.Global.Enable, "global", allNames, &errs)
	validateNoSameLevelConflict(c.Global.Disable, c.Global.Enable, "global", &errs)
	validateAccept(&c.Global.Accept, "global", &errs)
	validateInspection(&c.Global.Inspection, "global", &errs)
	validateMultipart(&c.Global.Multipart, "global", &errs)
	validateProtocol(&c.Global.Protocol, "global", &errs)
	validateResponseHeaders(&c.Global.ResponseHeaders, "global", allNames, &errs)
	validateRateLimit(c.Global.RateLimit, "global", &errs)
	validateTracing(&c.Tracing, &errs)
	validateAuditLog(&c.AuditLog, &errs)

	seenIDs := map[string]bool{}
	effective := map[string]int{}
	for i, r := range c.Routes {
		prefix := fmt.Sprintf("routes[%d]", i)
		if r.ID != "" {
			prefix = fmt.Sprintf("route %q", r.ID)
		}
		validateRoute(i, r, prefix, allNames, seenIDs, &errs)
		// Routes that share an effective ID would share one policy. Two
		// explicit duplicates are already reported by validateRoute.
		id := EffectiveID(r)
		if j, dup := effective[id]; dup {
			if r.ID == "" || c.Routes[j].ID == "" {
				add(fmt.Sprintf("routes[%d] and routes[%d] both resolve to route id %q; set an explicit id on the routes", j, i, id))
			}
		} else {
			effective[id] = i
		}
	}

	validateRouteShadowing(c.Routes, &errs)

	if len(errs) == 0 {
		return nil
	}
	return fmt.Errorf("%s", strings.Join(errs, "\n"))
}

func validateRoute(i int, r Route, prefix string, allNames map[string]bool, seenIDs map[string]bool, errs *[]string) {
	add := func(msg string) { *errs = append(*errs, fmt.Sprintf("%s: %s", prefix, msg)) }

	if r.ID != "" {
		if seenIDs[r.ID] {
			add("duplicate route id")
		}
		seenIDs[r.ID] = true
		for _, ch := range r.ID {
			if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '-' {
				add("id must match ^[a-z0-9][a-z0-9-]*$")
				break
			}
		}
	}

	if r.Upstream == "" {
		add("upstream is required")
	} else {
		u, err := url.Parse(r.Upstream)
		if err != nil {
			add(fmt.Sprintf("upstream: %v", err))
		} else {
			if u.Scheme != "http" && u.Scheme != "https" {
				add(fmt.Sprintf("upstream: scheme must be http or https, got %q", u.Scheme))
			}
			if u.Host == "" {
				add("upstream: missing host")
			}
			if u.User != nil {
				add("upstream: user info is not allowed")
			}
			if u.Path != "" && u.Path != "/" {
				add("upstream: path is not allowed (use rewrite to change the upstream path)")
			}
			if u.RawQuery != "" || u.ForceQuery {
				add("upstream: query is not allowed")
			}
			if u.Fragment != "" {
				add("upstream: fragment is not allowed")
			}
		}
	}

	if r.UpstreamTimeout != "" {
		d, err := time.ParseDuration(r.UpstreamTimeout)
		if err != nil {
			add(fmt.Sprintf("upstream_timeout: %v", err))
		} else if d < time.Second || d > 600*time.Second {
			add("upstream_timeout must be >= 1s and <= 600s")
		}
	}

	if r.Match != nil {
		if len(r.Match.Hosts) == 0 && len(r.Match.Paths) == 0 {
			add("match: at least one of hosts or paths must be set")
		}
		for _, h := range r.Match.Hosts {
			if !isValidHostname(h) {
				add(fmt.Sprintf("match.hosts: %q is not a valid hostname", h))
			}
		}
		for _, p := range r.Match.Paths {
			if !strings.HasPrefix(p, "/") {
				add(fmt.Sprintf("match.paths: %q must start with /", p))
			}
		}
	}

	if r.Rewrite != nil {
		validateRewrite(r.Rewrite, prefix, errs)
	}

	if r.Mode != nil {
		validateMode(*r.Mode, prefix+".mode", errs)
	}

	validateDisableList(r.Disable, prefix, allNames, errs)
	validateEnableList(r.Enable, prefix, allNames, errs)
	validateNoSameLevelConflict(r.Disable, r.Enable, prefix, errs)

	if r.Accept != nil {
		validateAccept(r.Accept, prefix, errs)
	}
	if r.Inspection != nil {
		validateInspection(r.Inspection, prefix, errs)
	}
	if r.Multipart != nil {
		validateMultipart(r.Multipart, prefix, errs)
	}
	if r.ResponseHeaders != nil {
		validateResponseHeaders(r.ResponseHeaders, prefix, allNames, errs)
	}
	if r.CORS != nil {
		validateCORS(r.CORS, prefix, errs)
	}
	if r.OpenAPI != nil {
		validateOpenAPI(r.OpenAPI, prefix, allNames, errs)
	}
	validateRateLimit(r.RateLimit, prefix, errs)
}

func validateRateLimit(rl *RateLimitCfg, prefix string, errs *[]string) {
	if rl == nil {
		return
	}
	add := func(msg string) { *errs = append(*errs, fmt.Sprintf("%s: rate_limit.%s", prefix, msg)) }
	if rl.Requests < 1 {
		add("requests must be >= 1")
	}
	if rl.Window == "" {
		add("window is required (e.g. \"1s\", \"1m\")")
	} else {
		d, err := time.ParseDuration(rl.Window)
		if err != nil {
			add(fmt.Sprintf("window: %v", err))
		} else if d < time.Second {
			add("window must be >= 1s")
		}
	}
	switch rl.Source.Type {
	case ratelimit.SourceTypeIP:
	case ratelimit.SourceTypeHeader:
		if rl.Source.Key == "" {
			add(fmt.Sprintf("source.key is required when source.type is %q", ratelimit.SourceTypeHeader))
		}
	case "":
		add("source.type is required")
	default:
		add(fmt.Sprintf("source.type must be %q or %q, got %q", ratelimit.SourceTypeIP, ratelimit.SourceTypeHeader, rl.Source.Type))
	}
	if rl.Backend != nil {
		if rl.Backend.Type != "" && rl.Backend.Type != ratelimit.BackendTypeMemory {
			add(fmt.Sprintf("backend.type must be %q, got %q", ratelimit.BackendTypeMemory, rl.Backend.Type))
		}
		if rl.Backend.MaxKeys != nil && *rl.Backend.MaxKeys < 1 {
			add("backend.max_keys must be >= 1")
		}
		if rl.Backend.TTL != "" {
			slog.Warn("rate_limit.backend.ttl is deprecated and ignored: an entry now lives as long as the rate_limit window", "scope", prefix)
			d, err := time.ParseDuration(rl.Backend.TTL)
			if err != nil {
				add(fmt.Sprintf("backend.ttl: %v", err))
			} else if d < time.Second {
				add("backend.ttl must be >= 1s")
			}
		}
	}
}

func validateRewrite(rw *RewriteCfg, prefix string, errs *[]string) {
	add := func(msg string) { *errs = append(*errs, fmt.Sprintf("%s: rewrite.%s", prefix, msg)) }
	if rw.StripPrefix != "" && !strings.HasPrefix(rw.StripPrefix, "/") {
		add("strip_prefix must start with /")
	}
	if rw.AddPrefix != "" && !strings.HasPrefix(rw.AddPrefix, "/") {
		add("add_prefix must start with /")
	}
	if rw.Path != "" && !strings.HasPrefix(rw.Path, "/") {
		add("path must start with /")
	}
}

func validateAccept(a *AcceptCfg, prefix string, errs *[]string) {
	add := func(msg string) { *errs = append(*errs, fmt.Sprintf("%s: accept.%s", prefix, msg)) }

	for _, m := range a.Methods {
		if !isValidMethod(m) {
			add(fmt.Sprintf("invalid HTTP method %q", m))
		}
	}
	for _, ct := range a.ContentTypes {
		if !isValidMIME(ct) {
			add(fmt.Sprintf("invalid MIME type %q in content_types", ct))
		}
	}
	if a.MaxBodySize != "" {
		bs, err := parseByteSize(a.MaxBodySize)
		if err != nil {
			add(fmt.Sprintf("max_body_size: %v", err))
		} else if bs <= 0 || bs > 1024*1024*1024 {
			add("max_body_size must be > 0 and <= 1GB")
		}
	}
	if a.MaxURLLength != 0 && (a.MaxURLLength < 512 || a.MaxURLLength > 65536) {
		add("max_url_length must be >= 512 and <= 65536")
	}
	if a.MaxHeaderSize != "" {
		hs, err := parseByteSize(a.MaxHeaderSize)
		if err != nil {
			add(fmt.Sprintf("max_header_size: %v", err))
		} else if hs < 4*1024 || hs > 1024*1024 {
			add("max_header_size must be >= 4KB and <= 1MB")
		}
	}
	if a.MaxHeaderCount != 0 && (a.MaxHeaderCount < 10 || a.MaxHeaderCount > 1000) {
		add("max_header_count must be >= 10 and <= 1000")
	}
}

func validateInspection(ins *InspectionCfg, prefix string, errs *[]string) {
	add := func(msg string) { *errs = append(*errs, fmt.Sprintf("%s: inspection.%s", prefix, msg)) }

	if ins.EvaluationTimeout != "" {
		d, err := time.ParseDuration(ins.EvaluationTimeout)
		if err != nil {
			add(fmt.Sprintf("evaluation_timeout: %v", err))
		} else if d < 10*time.Millisecond {
			add("evaluation_timeout must be >= 10ms")
		}
	}
	if ins.MaxInspectSize != "" {
		v, err := parseByteSize(ins.MaxInspectSize)
		if err != nil {
			add(fmt.Sprintf("max_inspect_size: %v", err))
		} else if v <= 0 || v > 10*1024*1024 {
			add("max_inspect_size must be > 0 and <= 10MB")
		}
	}
	if ins.MaxResponseInspectSize != "" {
		v, err := parseByteSize(ins.MaxResponseInspectSize)
		if err != nil {
			add(fmt.Sprintf("max_response_inspect_size: %v", err))
		} else if v <= 0 || v > 10*1024*1024 {
			add("max_response_inspect_size must be > 0 and <= 10MB")
		}
	}
	if ins.MaxMemoryBuffer != "" {
		v, err := parseByteSize(ins.MaxMemoryBuffer)
		if err != nil {
			add(fmt.Sprintf("max_memory_buffer: %v", err))
		} else if v <= 0 || v > 10*1024*1024 {
			add("max_memory_buffer must be > 0 and <= 10MB")
		}
	}
	if ins.DecompressionRatioLimit != nil && *ins.DecompressionRatioLimit < 1 {
		add("decompression_ratio_limit must be >= 1")
	}
	if ins.JSONDepth != nil && (*ins.JSONDepth < 1 || *ins.JSONDepth > 1000) {
		add("json_depth must be >= 1 and <= 1000")
	}
	if ins.JSONKeys != nil && (*ins.JSONKeys < 1 || *ins.JSONKeys > 100000) {
		add("json_keys must be >= 1 and <= 100000")
	}
	if ins.XMLDepth != nil && (*ins.XMLDepth < 1 || *ins.XMLDepth > 1000) {
		add("xml_depth must be >= 1 and <= 1000")
	}
	if ins.XMLEntities != nil && (*ins.XMLEntities < 0 || *ins.XMLEntities > 10000) {
		add("xml_entities must be >= 0 and <= 10000")
	}
}

func validateMultipart(m *MultipartCfg, prefix string, errs *[]string) {
	add := func(msg string) { *errs = append(*errs, fmt.Sprintf("%s: multipart.%s", prefix, msg)) }
	if m.FileLimit != nil && *m.FileLimit < 1 {
		add("file_limit must be >= 1")
	}
	if m.FileSize != "" {
		v, err := parseByteSize(m.FileSize)
		if err != nil {
			add(fmt.Sprintf("file_size: %v", err))
		} else if v <= 0 {
			add("file_size must be > 0")
		}
	}
	for _, t := range m.AllowedTypes {
		if !isValidMIME(t) {
			add(fmt.Sprintf("invalid MIME type %q in allowed_types", t))
		}
	}
}

func validateProtocol(p *ProtocolCfg, prefix string, errs *[]string) {
	add := func(msg string) { *errs = append(*errs, fmt.Sprintf("%s: protocol.%s", prefix, msg)) }
	if p.SlowRequestHeaderTimeout != "" {
		d, err := time.ParseDuration(p.SlowRequestHeaderTimeout)
		if err != nil {
			add(fmt.Sprintf("slow_request_header_timeout: %v", err))
		} else if d < time.Second {
			add("slow_request_header_timeout must be >= 1s")
		}
	}
	if p.SlowRequestMinRateBPS != nil && *p.SlowRequestMinRateBPS < 0 {
		add("slow_request_min_rate_bps must be >= 0")
	}
	if p.HTTP2MaxConcurrentStreams != nil && *p.HTTP2MaxConcurrentStreams < 1 {
		add("http2_max_concurrent_streams must be >= 1")
	}
	if p.HTTP2MaxContinuationFrames != nil && *p.HTTP2MaxContinuationFrames < 1 {
		add("http2_max_continuation_frames must be >= 1")
	}
	if p.HTTP2MaxDecodedHeaderBytes != nil && *p.HTTP2MaxDecodedHeaderBytes < 4096 {
		add("http2_max_decoded_header_bytes must be >= 4096")
	}
}

func validateResponseHeaders(rh *ResponseHeaderCfg, prefix string, allNames map[string]bool, errs *[]string) {
	add := func(msg string) { *errs = append(*errs, fmt.Sprintf("%s: response_headers.%s", prefix, msg)) }
	for k := range rh.Inject {
		if !strings.HasPrefix(k, "response-headers-add-") {
			add(fmt.Sprintf("inject key %q must be a canonical response-headers-add-* name", k))
		} else if !allNames[k] {
			add(fmt.Sprintf("inject key %q is not a known protection name", k))
		}
	}
}

func validateCORS(cors *CORSCfg, prefix string, errs *[]string) {
	add := func(msg string) { *errs = append(*errs, fmt.Sprintf("%s: cors.%s", prefix, msg)) }
	if len(cors.AllowOrigins) == 0 {
		add("allow_origins is required when cors is configured")
	}
	if cors.AllowCredentials != nil && *cors.AllowCredentials {
		for _, o := range cors.AllowOrigins {
			if o == "*" {
				add("allow_credentials is true but allow_origins contains \"*\"")
				break
			}
		}
	}
	for _, m := range cors.AllowMethods {
		if !isValidMethod(m) {
			add(fmt.Sprintf("invalid HTTP method %q in allow_methods", m))
		}
	}
	if cors.MaxAge != nil && (*cors.MaxAge < 0 || *cors.MaxAge > 86400) {
		add("max_age must be >= 0 and <= 86400")
	}
}

func validateOpenAPI(oa *OpenAPIRoute, prefix string, allNames map[string]bool, errs *[]string) {
	add := func(msg string) { *errs = append(*errs, fmt.Sprintf("%s: openapi.%s", prefix, msg)) }
	if oa.Spec == "" {
		add("spec is required when openapi is configured")
	}
	for _, d := range oa.Disable {
		if !strings.HasPrefix(d, "openapi-") {
			add(fmt.Sprintf("disable entry %q must be an openapi-* sub-protection name", d))
		} else if !allNames[d] {
			add(fmt.Sprintf("disable entry %q is not a known protection name", d))
		}
	}
}

func validateTracing(t *TracingCfg, errs *[]string) {
	add := func(msg string) { *errs = append(*errs, fmt.Sprintf("tracing.%s", msg)) }
	if !t.Enabled {
		// Disabled tracing is a no-op everywhere: the validator skips the
		// rest of the block so a half-filled config (operator drafted a
		// tracing block but flipped enabled back to false) doesn't fail
		// validation.
		return
	}
	switch t.Protocol {
	case "", "grpc", "http", "http/protobuf":
	default:
		add(fmt.Sprintf(`protocol must be "grpc" or "http", got %q`, t.Protocol))
	}
	if t.Timeout != "" {
		d, err := time.ParseDuration(t.Timeout)
		if err != nil {
			add(fmt.Sprintf("timeout: %v", err))
		} else if d < 100*time.Millisecond {
			add("timeout must be >= 100ms")
		}
	}
}

func validateAuditLog(a *AuditCfg, errs *[]string) {
	if a.Format == "" {
		return
	}
	if a.Format != AuditFormatOCSF && a.Format != AuditFormatECS {
		*errs = append(*errs, fmt.Sprintf(
			`audit_log.format must be %q or %q, got %q`,
			AuditFormatOCSF, AuditFormatECS, a.Format))
	}
}

func validateMode(mode string, field string, errs *[]string) {
	if mode == "" {
		return
	}
	if mode != ModeBlocking && mode != ModeDetect {
		*errs = append(*errs, fmt.Sprintf(`%s must be %q or %q, got %q`, field, ModeBlocking, ModeDetect, mode))
	}
}

func validateDisableList(disable []string, prefix string, allNames map[string]bool, errs *[]string) {
	validateNamedList(disable, "disable", prefix, allNames, errs)
}

// validateEnableList checks that every entry in `enable:` is a known
// L1, L2, or leaf ID. Already-on leaves are accepted as a no-op (per
// PLAN.md §2.2 same-level interaction discussion); only unknown names
// raise an error here. The conflict check between disable and enable is
// validateNoSameLevelConflict.
func validateEnableList(enable []string, prefix string, allNames map[string]bool, errs *[]string) {
	validateNamedList(enable, "enable", prefix, allNames, errs)
}

func validateNamedList(list []string, listName, prefix string, allNames map[string]bool, errs *[]string) {
	for _, name := range list {
		if !allNames[name] {
			suggestion := closestName(name, allNames)
			msg := fmt.Sprintf("%s: unknown protection %q in %s list", prefix, name, listName)
			if suggestion != "" {
				msg += fmt.Sprintf(" (did you mean %q?)", suggestion)
			}
			*errs = append(*errs, msg)
		}
	}
}

// validateNoSameLevelConflict errors if the same name appears in both
// the `disable:` and `enable:` lists at the same config layer (global,
// or one route). Cross-layer pairs (global disable + route enable) are
// not conflicts — those are resolved by the more-specific-wins
// precedence rule in resolve.go.
//
// The check is on literal name match only, NOT on ancestry. A user who
// writes `disable: [sql]` and `enable: [sql-injection]` at the same
// layer is using the precedence rule within a single scope, which is a
// legitimate config pattern.
func validateNoSameLevelConflict(disable, enable []string, prefix string, errs *[]string) {
	if len(disable) == 0 || len(enable) == 0 {
		return
	}
	enableSet := make(map[string]bool, len(enable))
	for _, e := range enable {
		enableSet[e] = true
	}
	for _, d := range disable {
		if enableSet[d] {
			*errs = append(*errs, fmt.Sprintf(
				"%s: protection %q appears in both disable and enable lists at the same scope",
				prefix, d))
		}
	}
}

// closestName returns the closest canonical name by Levenshtein distance
// (max 2) or "" if none is close enough.
func closestName(input string, names map[string]bool) string {
	best := ""
	bestDist := 3
	for n := range names {
		d := levenshtein(input, n)
		if d < bestDist {
			bestDist = d
			best = n
		}
	}
	return best
}

func levenshtein(a, b string) int {
	if len(a) == 0 {
		return len(b)
	}
	if len(b) == 0 {
		return len(a)
	}
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	curr := make([]int, len(b)+1)
	for i := 1; i <= len(a); i++ {
		curr[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			curr[j] = min(curr[j-1]+1, min(prev[j]+1, prev[j-1]+cost))
		}
		prev, curr = curr, prev
	}
	return prev[len(b)]
}

func isValidMethod(m string) bool {
	switch m {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT",
		// WebDAV (RFC 4918) and its extensions in use by Nextcloud: the
		// CalDAV/CardDAV sync clients depend on these.
		"PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT":
		return true
	}
	return false
}

// usesAutoTLS reports whether the config selects an auto-TLS deployment mode
// (top-level host, or route-level match.hosts), the only modes that store
// certificates and ACME state in data_dir.
func usesAutoTLS(c *Config) bool {
	if len(c.Hosts) > 0 {
		return true
	}
	for _, r := range c.Routes {
		if r.Match != nil && len(r.Match.Hosts) > 0 {
			return true
		}
	}
	return false
}

// validateDataDir checks data_dir. The "does not exist" warning is only
// emitted when autoTLS is true: plain-HTTP mode keeps no certificates there,
// so a missing directory is irrelevant and the warning would be noise.
func validateDataDir(path string, autoTLS bool, errs *[]string) {
	add := func(msg string) { *errs = append(*errs, fmt.Sprintf("data_dir: %s", msg)) }

	if path == "" {
		return
	}

	info, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		if autoTLS {
			slog.Warn("data_dir does not exist; Caddy will attempt to create it at startup",
				"path", path)
		}
		return
	}
	if err != nil {
		add(fmt.Sprintf("stat %q: %v", path, err))
		return
	}
	if !info.IsDir() {
		add(fmt.Sprintf("%q exists but is not a directory", path))
		return
	}
	f, err := os.CreateTemp(path, ".barbacana-writetest-*")
	if err != nil {
		add(fmt.Sprintf("%q is not writable: %v", path, err))
		return
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
}

// validateDeploymentMode enforces the three-mode invariant documented in
// config-schema.md: host ⇄ port ⇄ route match.hosts are pairwise
// mutually exclusive, and if any route uses match.hosts then all must.
// Error messages name the specific conflicting fields so operators can
// fix the config without guessing which block triggered the error.
func validateDeploymentMode(c *Config, errs *[]string) {
	add := func(msg string) { *errs = append(*errs, msg) }

	validateTopLevelHosts(c.Hosts, errs)

	if len(c.Hosts) > 0 && c.Port != 0 {
		add(`"host" and "port" are mutually exclusive — use "host" for auto-TLS or "port" for plain HTTP behind a load balancer`)
	}

	var routesWith []string
	var routesWithout []string
	for i, r := range c.Routes {
		label := routeIdentifier(i, r)
		if r.Match != nil && len(r.Match.Hosts) > 0 {
			routesWith = append(routesWith, label)
		} else {
			routesWithout = append(routesWithout, label)
		}
	}

	if len(c.Hosts) > 0 {
		for _, label := range routesWith {
			add(fmt.Sprintf(`"host" and "match.hosts" on route %s are mutually exclusive — "host" takes one or more hostnames shared by all routes, while "match.hosts" splits routes across hostnames; use one or the other`, label))
		}
	}

	if c.Port != 0 {
		for _, label := range routesWith {
			add(fmt.Sprintf(`"port" and "match.hosts" on route %s are mutually exclusive — "match.hosts" requires auto-TLS; remove "port" or remove "match.hosts"`, label))
		}
	}

	// Mode-2 integrity: if any route names hosts, every route must.
	if len(routesWith) > 0 && len(routesWithout) > 0 {
		add(fmt.Sprintf(`route %s has no match.hosts but route %s does — add match.hosts to route %s, repeating the host for multiple routes is fine, or add "host" at the top level if all routes share the same hostname(s)`,
			routesWithout[0], routesWith[0], routesWithout[0]))
	}
}

// validateTopLevelHosts validates the top-level `host` list: every entry
// must be a syntactically valid hostname (same check as route
// `match.hosts`), duplicates are rejected because they would provision
// the same certificate twice for no benefit, and empty-string entries
// are rejected explicitly so the error names the real problem instead of
// falling through to the generic "not a valid hostname" message.
func validateTopLevelHosts(hosts HostList, errs *[]string) {
	if len(hosts) == 0 {
		return
	}
	seen := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		if h == "" {
			*errs = append(*errs, `host: entries must not be empty strings`)
			continue
		}
		if !isValidHostname(h) {
			*errs = append(*errs, fmt.Sprintf("host: %q is not a valid hostname", h))
			continue
		}
		if seen[h] {
			*errs = append(*errs, fmt.Sprintf("host: %q is listed more than once", h))
			continue
		}
		seen[h] = true
	}
}

// isValidHostname reports whether s is a syntactically valid DNS
// hostname, optionally with a single leading "*." wildcard label
// (config-schema.md documents match.hosts as accepting suffix wildcards
// like *.example.com). This checks RFC 1123 label shape only, not DNS
// resolvability.
func isValidHostname(s string) bool {
	if s == "" {
		return false
	}
	if rest, ok := strings.CutPrefix(s, "*."); ok {
		s = rest
		if s == "" {
			return false
		}
	}
	if len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if !isValidHostnameLabel(label) {
			return false
		}
	}
	return true
}

func isValidHostnameLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 {
		return false
	}
	for i := 0; i < len(label); i++ {
		ch := label[i]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9':
		case ch == '-':
			if i == 0 || i == len(label)-1 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// validatePorts enforces the port range rules and cross-port uniqueness.
// Port must be 1–65535; MetricsPort and HealthPort accept 0 (disabled)
// through 65535. Non-zero ports must all differ so we don't bind the same
// address twice at startup.
func validatePorts(c *Config, errs *[]string) {
	add := func(msg string) { *errs = append(*errs, msg) }

	if c.Port != 0 && (c.Port < 1 || c.Port > 65535) {
		add(fmt.Sprintf("port must be between 1 and 65535, got %d", c.Port))
	}
	if c.MetricsPort < 0 || c.MetricsPort > 65535 {
		add(fmt.Sprintf("metrics_port must be between 0 and 65535 (0 disables), got %d", c.MetricsPort))
	}
	if c.HealthPort < 0 || c.HealthPort > 65535 {
		add(fmt.Sprintf("health_port must be between 0 and 65535 (0 disables), got %d", c.HealthPort))
	}

	if c.Port != 0 && c.MetricsPort != 0 && c.Port == c.MetricsPort {
		add("port and metrics_port must differ")
	}
	if c.Port != 0 && c.HealthPort != 0 && c.Port == c.HealthPort {
		add("port and health_port must differ")
	}
	if c.MetricsPort != 0 && c.HealthPort != 0 && c.MetricsPort == c.HealthPort {
		add("metrics_port and health_port must differ")
	}
}

// routeIdentifier returns a human-friendly label for a route suitable for
// embedding in validation messages: the ID if set, otherwise the index.
func routeIdentifier(i int, r Route) string {
	if r.ID != "" {
		return fmt.Sprintf("%q", r.ID)
	}
	return fmt.Sprintf("[%d]", i)
}

func isValidMIME(s string) bool {
	parts := strings.SplitN(s, "/", 2)
	if len(parts) != 2 {
		return false
	}
	return parts[0] != "" && parts[1] != ""
}

// validateTrustedProxies checks each trusted_proxies entry is a CIDR range or
// a single IP address, and warns when the deployment is plain HTTP behind a
// load balancer with an IP-keyed rate limit but no trusted proxies: every
// client would then share the balancer's address.
func validateTrustedProxies(c *Config, errs *[]string) {
	for i, p := range c.TrustedProxies {
		if _, err := netip.ParsePrefix(p); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(p); err == nil {
			continue
		}
		*errs = append(*errs, fmt.Sprintf("trusted_proxies[%d]: %q is not a CIDR range or an IP address", i, p))
	}
	if c.Port == 0 || len(c.TrustedProxies) > 0 {
		return
	}
	byIP := func(rl *RateLimitCfg) bool { return rl != nil && rl.Source.Type == ratelimit.SourceTypeIP }
	use := byIP(c.Global.RateLimit)
	for _, r := range c.Routes {
		use = use || byIP(r.RateLimit)
	}
	if use {
		slog.Warn("rate_limit is keyed by IP on a plain-HTTP port and trusted_proxies is empty: behind a load balancer every client shares the balancer's address; set trusted_proxies to the balancer's addresses")
	}
}
