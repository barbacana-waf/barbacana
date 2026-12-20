package config

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Compile turns the validated Config into the JSON blob Caddy consumes.
// Caddy owns only the proxy server; /healthz and /metrics are served by
// plain net/http servers bound to HealthPort and MetricsPort when those
// are non-zero. That separation is intentional — Caddy's metrics handler
// uses an isolated registry that would not see barbacana's metrics
// registered via prometheus/client_golang's default registerer.
//
// A8 emits a minimal middleware chain: reverse_proxy only, with path
// rewriting if configured. Protection handlers slot in during Phase B.
func Compile(c *Config, resolved []Resolved) ([]byte, error) {
	servers := map[string]any{
		"proxy": proxyServer(c, resolved),
	}

	root := map[string]any{
		"admin": map[string]any{"disabled": true},
		"logging": map[string]any{
			"logs": map[string]any{
				"default": map[string]any{
					"level":   "INFO",
					"encoder": map[string]any{"format": "json"},
				},
			},
		},
		"storage": map[string]any{
			"module": "file_system",
			"root":   c.DataDir,
		},
		"apps": map[string]any{
			"http": map[string]any{
				// Empty object enables Caddy's HTTP metrics module
				// (caddy_http_requests_total, caddy_http_request_duration_seconds, ...).
				// PerHost stays off — Host-header cardinality is attacker-controlled.
				"metrics": map[string]any{},
				"servers": servers,
			},
		},
	}

	out, err := json.Marshal(root)
	if err != nil {
		return nil, fmt.Errorf("marshal caddy json: %w", err)
	}
	return out, nil
}

func proxyServer(c *Config, resolved []Resolved) map[string]any {
	// Deployment mode determines the listener shape and whether routes
	// carry a host matcher. Modes are documented in config-schema.md and
	// enforced mutually exclusive by validate.go, so here we can trust
	// the config: at most one of Hosts, Port, or route match.hosts is
	// in play.
	mode1Hosts := []string(c.Hosts)
	mode3 := c.Port != 0

	routes := make([]map[string]any, 0, len(c.Routes))
	for i, r := range c.Routes {
		// Use the resolved route ID (which handles auto-generation from paths).
		routeID := r.ID
		if i < len(resolved) {
			routeID = resolved[i].ID
		}
		cr, err := compileRoute(r, routeID, mode1Hosts)
		if err != nil {
			// Validation has already run; an error here is a programming bug.
			panic(err)
		}
		routes = append(routes, cr)
	}

	// Terminal route: a request that matched no route gets 404. It has no
	// matcher, so Caddy's automatic HTTP->HTTPS redirect routes, which it
	// inserts after the last route with a host matcher, still come before it.
	routes = append(routes, map[string]any{
		"handle": []map[string]any{{
			"handler":     "static_response",
			"status_code": 404,
			"headers":     map[string][]string{"Content-Type": {"application/json"}},
			"body":        `{"error":"not found"}`,
		}},
	})

	var listen []string
	if mode3 {
		listen = []string{":" + strconv.Itoa(c.Port)}
	} else {
		// Modes 1 and 2 use automatic HTTPS. Listen on :443 only: Caddy then
		// builds its own server on :80 for the redirects and ACME challenges.
		// Listening on :80 here too would put plaintext requests through the
		// routes, because Caddy inserts its redirects after the last route
		// that has a host matcher.
		listen = []string{":443"}
	}

	server := map[string]any{
		"listen": listen,
		"routes": routes,
	}

	// Mode 3 is plain HTTP behind a TLS-terminating load balancer — Caddy
	// must not try to provision certificates or bind the standard ports.
	if mode3 {
		server["automatic_https"] = map[string]any{"disable": true}
	}

	// Behind a load balancer: trust X-Forwarded-For from these peers. Caddy
	// then computes the client IP from it and reverse_proxy forwards it.
	// Strict mode reads the header right to left and takes the first address
	// that is not a trusted proxy. The default takes the leftmost value, which
	// is whatever the client put there before the balancer appended to it.
	if len(c.TrustedProxies) > 0 {
		server["trusted_proxies"] = map[string]any{
			"source": "static",
			"ranges": c.TrustedProxies,
		}
		server["trusted_proxies_strict"] = 1
	}

	// Slow-request protection: header read timeout.
	if c.Global.Protocol.SlowRequestHeaderTimeout != "" {
		server["read_header_timeout"] = c.Global.Protocol.SlowRequestHeaderTimeout
	}

	// Slow request bodies: Caddy already cuts a body that stalls for its
	// read_idle_timeout (1m by default); read_min_rate also cuts one whose
	// average rate since the start of the read is below this. 0 disables it.
	if v := c.Global.Protocol.SlowRequestMinRateBPS; v != nil && *v > 0 {
		server["read_min_rate"] = *v
	}

	// Protocols: the auto-TLS modes keep Caddy's default list (HTTP/1.1,
	// HTTP/2 and HTTP/3). Plain-HTTP mode sits behind a load balancer and
	// also accepts cleartext HTTP/2. Caddy has no setting for the HTTP/2
	// stream, header-list or CONTINUATION limits, so the http2_* keys are
	// deprecated and not compiled (see warnDeprecatedProtocolKeys).
	if mode3 {
		server["protocols"] = []string{"h1", "h2", "h2c"}
	}

	return server
}

// compileRoute compiles a single route into its Caddy JSON route object.
// mode1Hosts carries the top-level `host` list (deployment Mode 1); it is
// nil in modes 2 and 3. Every route serves every hostname in mode1Hosts —
// validate.go guarantees mode1Hosts and per-route match.hosts never
// coexist.
func compileRoute(r Route, routeID string, mode1Hosts []string) (map[string]any, error) {
	u, err := url.Parse(r.Upstream)
	if err != nil {
		return nil, fmt.Errorf("route %q upstream: %w", r.ID, err)
	}

	handle := []map[string]any{}

	// Path rewriting: strip_prefix → add_prefix → path (full override).
	// Rewrites run before the barbacana handler so OpenAPI validates
	// against the rewritten path (architecture.md middleware ordering).
	if r.Rewrite != nil {
		if r.Rewrite.Path != "" {
			handle = append(handle, map[string]any{
				"handler": "rewrite",
				"uri":     r.Rewrite.Path,
			})
		} else {
			if r.Rewrite.StripPrefix != "" {
				handle = append(handle, map[string]any{
					"handler":           "rewrite",
					"strip_path_prefix": r.Rewrite.StripPrefix,
				})
			}
			if r.Rewrite.AddPrefix != "" {
				handle = append(handle, map[string]any{
					"handler": "rewrite",
					"uri":     r.Rewrite.AddPrefix + "{http.request.uri}",
				})
			}
		}
	}

	// Barbacana protection handler: runs all protections before the proxy.
	// The handler looks up the resolved config from the pipeline store by
	// route ID. Registered during serve startup, before caddy.Load.
	handle = append(handle, map[string]any{
		"handler":  "barbacana",
		"route_id": routeID,
	})

	// The scheme decides TLS and the default port. https upstreams are
	// dialled with TLS and normal certificate verification; there is no
	// option to skip verification.
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	upstream := map[string]any{"dial": net.JoinHostPort(u.Hostname(), port)}
	transport := map[string]any{
		"protocol":    "http",
		"compression": false,
	}
	// upstream_timeout bounds connecting, the TLS handshake and waiting
	// for the response headers. It does not bound the response body.
	if r.UpstreamTimeout != "" {
		transport["dial_timeout"] = r.UpstreamTimeout
		transport["response_header_timeout"] = r.UpstreamTimeout
	}
	if u.Scheme == "https" {
		tls := map[string]any{}
		// Caddy sets no handshake timeout by default, and neither the
		// dial nor the response-header timeout covers the handshake.
		if r.UpstreamTimeout != "" {
			tls["handshake_timeout"] = r.UpstreamTimeout
		}
		transport["tls"] = tls
	}
	proxy := map[string]any{
		"handler":   "reverse_proxy",
		"upstreams": []map[string]any{upstream},
		// Proxy transparency: the client and upstream negotiate
		// content-encoding directly. Go's http.Transport defaults to
		// DisableCompression=false, which silently adds
		// Accept-Encoding: gzip to upstream requests even when the
		// client sent none — a client that cannot decompress gzip
		// then receives a compressed body it never asked for.
		// Caddy's `compression: false` maps to DisableCompression=true
		// and prevents that injection.
		"transport": transport,
	}
	handle = append(handle, proxy)

	route := map[string]any{"handle": handle}

	matcher := map[string]any{}
	if r.Match != nil {
		if len(r.Match.Hosts) > 0 {
			matcher["host"] = r.Match.Hosts
		}
		if len(r.Match.Paths) > 0 {
			matcher["path"] = r.Match.Paths
		}
	}
	// Mode 1: inject the top-level host list as the match host so every
	// route serves every listed hostname and Caddy's automatic HTTPS knows
	// which names to provision (one certificate per hostname).
	if len(mode1Hosts) > 0 {
		matcher["host"] = mode1Hosts
	}
	if len(matcher) > 0 {
		route["match"] = []map[string]any{matcher}
	}
	return route, nil
}

// Compact returns a single-line JSON representation of the compiled config
// suitable for `barbacana --render-config`. A8 ships Compile; the CLI
// wrapper arrives in C4.
func Compact(b []byte) string {
	return strings.TrimSpace(string(b))
}
