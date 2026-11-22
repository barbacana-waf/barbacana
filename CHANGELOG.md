# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- The same attack request could get different answers: with a form or JSON body that repeats a parameter (a harmless value and an attack value) next to another parameter, the rule engine's transformation cache could give a rule the harmless value in place of the attack, and about one request in ten passed. Coraza is pinned to the upstream commit that fixes the cache (`v3.8.2-0.20261015114736-a66ffcfe27a5`, not yet in a release).
- The base64 decoding stage now reads the values of a urlencoded form after percent-decoding. Before, a base64 value whose `+`, `/` or `=` was percent-encoded, as every standard form encoder does, was cut into pieces and not decoded for inspection. Query values are now decoded in a fixed order, so which values are decoded when the per-request limit is reached no longer varies between identical requests.
- A request body that cannot be read (for example a chunked body with an invalid chunk-size line) is now rejected with 400 in every mode instead of being forwarded without body inspection, and reported as `http-compliance-malformed-body`. `waf_body_inspection_skipped_total` now counts these rejections.
- Content-Type is parsed once and classified case-insensitively by every body check, and a request has a body when its framing says so, whatever the method: `Application/XML` no longer skips the XXE guard, a `DELETE` with a body is subject to `accept.content_types`, and an unparseable Content-Type on a request with a body is rejected with 415.
- A multipart body that does not parse (malformed part, missing boundary or closing boundary) is now blocked under `http-compliance-malformed-body`, natively and by CRS rule 213003, instead of being allowed with the parts after the broken one uninspected.
- `accept.max_body_size` now caps how much of a body is read, whatever its framing. Before, a declared-length body was read whole into memory in detect_only or with `request-validation-max-body-size` disabled, so one request could exhaust memory. Over the cap, blocking mode refuses with 413 as before. In detect_only or with the leaf disabled the request goes through: its first `max_body_size` bytes are inspected and the rest is streamed to the upstream without being read. This also applies to chunked bodies, which until now were refused with 413 in every mode.
- The base64 decoding stage now scans only what Coraza inspects (within `max_inspect_size`, multipart file contents excluded), and with `base64-decoding-flood` disabled stops at 1000 decoded values per request, with a warning in the log, instead of having no limit.
- `global.protocol.slow_request_min_rate_bps` (default 1024, `0` disables) is now applied: it is compiled to the Caddy server's `read_min_rate`, so a request body that averages below that rate is cut off, in addition to Caddy's 1-minute stall timeout. Before, a client could send headers and then drip the body.

- An `https://` upstream is now dialled with TLS and normal certificate verification (before, it was dialled in plaintext), and a URL without a port gets 80 or 443 from its scheme. An upstream URL with user info, a path, a query or a fragment is now a load error.

- OpenAPI violations are now classified by error type instead of message text, and every violation counts: a request is blocked if any violation remains after disabled leaves are removed (reported in the order content type, parameters, body). A method the spec does not declare is now reported as `openapi-method-not-in-spec` (405) instead of `openapi-path-not-in-spec` (404).

- A route whose OpenAPI spec declares `security` no longer blocks every request as a body mismatch, and a spec with a `servers` entry no longer returns 404 on every path: security requirements are satisfied by a no-op (credentials are not evaluated) and `servers` is ignored for matching.

- A request whose decoded path contains a `..` segment (literal, percent-encoded or with backslashes) is now blocked under `local-file-access-dot-dot-paths`; before, the path was only cleaned for inspection and the traversal reached the upstream. `/a/..b/c`, `/a/.../b` and `/file..txt` are not blocked.

- A route with a `cors` block now owns its CORS policy: every `Access-Control-*` header from the upstream is removed before the route's policy is applied (a disallowed origin or a route without credentials no longer inherits the upstream's permissive headers), and `Origin` is added to `Vary` without discarding the upstream's values.

- With `multipart.allowed_types` set, a file part whose Content-Type is missing and cannot be inferred from its filename extension is now rejected under `file-upload-limits-allowed-types` instead of skipping the allowlist.

- JSON key counting now tracks object and array nesting, so only object keys count (before, every string below the top level was counted and the total halved: an object of 1,800 numeric members passed a 1,000-key limit and an array of 2,500 strings was rejected). Analysis stops as soon as the depth or key limit is exceeded, so a document that breaks syntactically after exceeding a limit is rejected for that limit.

- The decompression-ratio check now reads `Content-Encoding: deflate` as zlib (what HTTP specifies), falling back to raw deflate; before, a standard zlib body failed to parse and skipped the check. The catalog now states that compressed request bodies are blocked by default and are not inspected in decompressed form when a route allows them.

### Added

- New `inspection.max_response_inspect_size` (default `32KB`, global or per route): how much of each response body the response-phase rules evaluate. It used to be `max_inspect_size` (128KB), which made every HTML or JSON response of 128KB or more cost about 45ms of CPU once such responses stopped being released unexamined. The smaller default brings that to about 12ms; a leak past the first 32KB of a response is not caught unless the window is raised.

- Rate limiting hardened: memory now follows the requests actually recorded (a key's first request no longer reserves room for `requests` timestamps), IPv6 clients share one budget per /64, header-sourced keys longer than 64 bytes are stored as a SHA-256 digest, and an entry lives one `window` after its last request so quota is never restored mid-window. `rate_limit.backend.ttl` is deprecated and ignored.

- New top-level `trusted_proxies` (CIDR ranges or IPs). Behind a load balancer, the audit log's source address and the IP rate-limit key are now the client taken from `X-Forwarded-For` when the peer is trusted, and the upstream receives the client's `X-Forwarded-For` instead of the balancer's address; a startup warning flags an IP-keyed rate limit on `port` with no trusted proxies.

### Fixed

- Every route now has a unique effective ID: an explicit `id`, else one generated from its first path, else its first host, else `default`. Two routes that end up with the same ID (for example `/admin/*` and `/admin*`, or two host-only routes) used to silently share one policy; they now fail to load, with a message asking for an explicit `id` on both. Configurations that relied on this no longer load.
- Route precedence is now documented and enforced as first match in file order. A route that an earlier route shadows (for example `/*` listed before `/admin/*`) now fails to load, naming both routes; before, the earlier route silently took the traffic. A request that matches no route now gets a 404 with a JSON body instead of an empty 200.
- In the auto-TLS modes (1 and 2) the proxy server now listens on `:443` only. It also listened on `:80`, where Caddy placed its HTTP-to-HTTPS redirects after the last host-matched route, so a plaintext request that matched a route was proxied over HTTP instead of being redirected. Caddy now serves the redirects and ACME challenges from its own `:80` server.
- A route with every response-phase leaf disabled no longer buffers or evaluates responses, and on other routes only inspectable content types (not `text/event-stream`, downloads or images) are buffered. Event streams and other low-volume streams now reach the client as the upstream sends them; before, nothing arrived until 128 KB had accumulated or the upstream closed.
- A response larger than the response window (`inspection.max_response_inspect_size`, see Added) is no longer released unexamined: its status, headers and first `max_response_inspect_size` bytes are evaluated before release and a blocking decision replaces it. On routes that inspect responses, the upstream is asked for gzip only (when the client accepts it) and a gzip response is decompressed for evaluation, so a client's `Accept-Encoding` no longer switches body inspection off; a response in any other encoding is evaluated on status and headers. New metric `waf_response_inspection_skipped_total{route,reason}` counts `overflow`, `encoded` and `not_inspectable` responses.
- An OpenAPI violation in `detect_only` or with `strict: false` is now counted as `fail` in `waf_openapi_validation_total` and audited as `detected`; before, it was counted as `pass` and never audited. A request is now counted in `waf_requests_total` once, after the response phase: a response-phase block no longer adds a second `blocked` count, and a detection found only in the response in `detect_only` is now audited.
- The auto-TLS modes no longer set the server's protocol list, so HTTP/3 is served again and cleartext HTTP/2 is off there; plain-HTTP mode keeps `h1`, `h2` and `h2c`. `http2_max_concurrent_streams`, `http2_max_continuation_frames` and `http2_max_decoded_header_bytes` never took effect and Caddy cannot enforce them: they are deprecated, still accepted, and warn at startup when set.
- `routes[].upstream_timeout` is now applied: it bounds connecting to the upstream and waiting for its response headers (not the body); before, a silent upstream was waited on indefinitely. `evaluation_timeout` is now also checked after the request body phase and in the response phase, where an overrun is counted in `waf_evaluation_timeout_total` without blocking.
- A reload (SIGHUP) that changes `metrics_port`, `health_port`, the `tracing` block or `audit_log.format`, which are read only at startup, now fails as a whole, changes nothing and names the fields that need a restart, instead of logging "config reloaded".

## [0.10.2] - 2026-11-15


### Security

- Bumped the Go toolchain 1.27.3 → 1.27.4, fixing GO-2026-6859 (HTTP/1 server crash due to a `MaxBytesReader` header race in `net/http`), which `govulncheck` reported as reachable.

### Changed

- `--validate` no longer warns about a missing `data_dir` in plain-HTTP mode (no `host`/`match.hosts`), where no certificates are stored. The warning is kept for the auto-TLS modes.
- Bumped Caddy v2.11.7 → v2.11.9 (also in `versions.mk`) and `github.com/getkin/kin-openapi` v0.152.0 → v0.153.0.
- Bumped all other Go modules to the latest releases at least 24 hours old, including `golang.org/x/crypto` v0.59.0 (clears GO-2026-5932). `quic-go`, `go-jose/v4`, `go.step.sm/crypto` and `smallstep/cli-utils` stay one release behind because their newest versions break the build with Caddy v2.11.9 and `smallstep/certificates` v0.30.2.
- Bumped `docker/login-action`, `github/codeql-action`, `sigstore/cosign-installer` and `step-security/harden-runner` in CI.

## [0.10.1] - 2026-11-04

### Security

- Bumped `golang.org/x/net` v0.61.0 → v0.62.0, fixing CVE-2026-97045 and CVE-2026-78661 in the `x/net/html` parser (text-node handling in `childTextNodesAreLiteral`, `addText` and `fosterParent`).

### Changed

- Bumped `github.com/getkin/kin-openapi` v0.151.0 → v0.152.0 and `google.golang.org/grpc` v1.84.0 → v1.85.0.
- Bumped all other Go modules to latest (24 indirect upgrades, including `go-jose/v4` v4.1.8, `cel-go` v0.33.2 and `go.step.sm/crypto` v0.91.1).
- Bumped `github/codeql-action` v4.39.1 → v4.39.2 in CI.
- Bumped test tools: hurl 8.0.1 → 8.1.0, go-ftw v2.6.1 → v2.6.2, gotestwaf v0.5.10 → v0.5.11.
- The FTW regression suite now fails the build when tests fail. The 12 tests where Barbacana answers with a different status than the CRS test corpus expects are listed in `tests/ftw/ftw.yaml` with the reason for each.

### Fixed

- `http-compliance-uri-fragments` missed a fragment in the path (`GET /#x`): the inspection URI was rebuilt from the parsed path, which escaped `#` to `%23`. The raw fragment now reaches the rule engine.
- `http-compliance-malformed-request-line` missed a `CONNECT` target without a port: the rebuilt request line read `CONNECT /`. The authority is now passed through as sent.

## [0.10.0] - 2026-10-25

### Added

- PHP2Shell protections (CVE-2026-109618, CVE-2026-109619): `php-php2shell-session-upload-progress`, `php-php2shell-part-headers`, `php-php2shell-empty-file-controls`.
- `xml-parsing-external-entities`: blocks XXE payloads in XML bodies.
- `http-compliance-malformed-body`: blocks a JSON or XML body that does not parse as its declared type.
- Metric `waf_body_inspection_skipped_total`: requests forwarded without body inspection.
- Config `version: v1beta1`. `v1alpha1` still works but is deprecated.

### Fixed

- Uploads over 128KB were blocked. File contents no longer count against `inspection.max_inspect_size`; other bodies over it get `413` under `resource-limits-max-inspection-size`, which until now did nothing.
- XML and JSON bodies are parsed as XML and JSON. XML with a `<?xml ...?>` prolog (WebDAV, CalDAV, SOAP) and JSON with `\u` escapes are no longer blocked.
- The base64 scan reads the decoded strings of a JSON body, so escaped and URL-encoded payloads are still found.
- `xml-parsing-entity-expansion` now catches entity-expansion bombs.
- `SIGHUP` reload applies route changes, and a failed reload keeps the running config.
- `Expect: 100-continue` is no longer blocked.
- WebDAV methods are accepted, with `If` and `Lock-Token` allowed on routes that accept `LOCK`/`UNLOCK`.
- `--validate` fails on a missing or invalid OpenAPI spec.
- Blocks are reported under the protection that caused them.

### Changed

- `routes_dir` is rejected. It was silently ignored.

### Security

- Chunked request bodies are inspected. Before, an attack sent chunked was not.
- Chunked bodies over `accept.max_body_size` get `413` in every mode. Before, they had no limit.
- The decompression-ratio check no longer expands the body in memory. A 300KB request could use about 600MB.

## [0.9.7] - 2026-10-21

### Security

- Bumped Go toolchain go1.27.2 → go1.27.3, fixing GO-2026-6809 (`crypto/x509`: distrust of compromised intermediate certificates), reachable via `crypto/tls`.

### Changed

- Bumped CRS v4.28.0 → v4.30.0 (tag signature verified; new tarball SHA-256 pinned in `rules/CRS_SHA256`).
- Synced `versions.mk` with `go.mod` and upstream: Caddy v2.11.4 → v2.11.7, Coraza v3.7.0 → v3.8.1, coraza-caddy v2.5.0 → v2.6.2.
- Bumped pinned dev tools: `cosign` v3.1.1 → v3.1.4, `crane` v0.21.7 → v0.22.1, `cyclonedx-gomod` v1.10.0 → v1.12.0, `go-ftw` v2.4.0 → v2.6.1, `gotestwaf` v0.5.8 → v0.5.10.
- Bumped transitive Go dependencies to their latest versions (`quic-go` v0.64.1, `google.golang.org/api` v0.307.0, and others).
- Bumped GitHub Actions: harden-runner v2.22.1 → v2.22.2, codeql-action v4.38.3 → v4.39.1.

## [0.9.6] - 2026-10-17

### Security

- Bumped Go toolchain go1.26.6 → go1.27.2, fixing 13 standard library vulnerabilities (`net/http`, `crypto/tls`, `html/template`, `net/textproto`, `os`; fixed upstream in go1.26.9).
- Bumped `golang.org/x/net` v0.59.0 → v0.61.0 (fixed in v0.60.0).

### Changed

- Bumped Go dependencies:
  - `golang.org/x/crypto` v0.57.0 → v0.58.0
  - `github.com/getkin/kin-openapi` v0.149.0 → v0.151.0
  - `github.com/prometheus/client_golang` v1.24.1 → v1.25.0
  - `golang.org/x/text` v0.42.0 → v0.43.0
  - `golang.org/x/sync` v0.23.0 → v0.24.0
  - transitive dependencies to their latest compatible versions
- Bumped pinned dev tools: `govulncheck` v1.3.0 → v1.9.0, `golangci-lint` v2.12.2 → v2.15.0.
- Bumped GitHub Actions to their latest versions (harden-runner v2.22.1, upload-artifact v7.0.2, download-artifact v8.0.2, codeql-action v4.38.3, goreleaser-action v7.3.0, create-github-app-token v3.3.0, scorecard-action v2.5.0).

## [0.9.5] - 2026-10-03

### Changed

- Bumped Go dependencies:
  - `github.com/caddyserver/caddy/v2` v2.11.4 → v2.11.7
  - `github.com/corazawaf/coraza/v3` v3.7.0 → v3.8.1
  - `go.opentelemetry.io/*` v1.46.0/v0.68-71.0 → v1.47.0/v0.69-72.0
  - transitive dependencies to their latest compatible versions

## [0.9.4] - 2026-09-16

### Changed

- Bumped transitive Go dependencies to their latest compatible versions

## [0.9.3] - 2026-09-11

### Security

- Bumped Go dependency `google.golang.org/grpc` v1.83.1 → v1.83.2, fixing a High-severity xDS server DoS ([GHSA-2v4p-qf9q-27wj](https://github.com/advisories/GHSA-2v4p-qf9q-27wj)).

### Changed

- Bumped Go dependencies:
  - `golang.org/x/text` v0.41.0 → v0.42.0
  - `golang.org/x/mod` v0.40.0 → v0.41.0
  - `golang.org/x/sync` v0.22.0 → v0.23.0

## [0.9.2] - 2026-08-17

### Changed

- Bumped Go dependencies:
  - `golang.org/x/text` v0.40.0 → v0.41.0
  - `golang.org/x/crypto` v0.54.0 → v0.55.0
  - `golang.org/x/net` v0.57.0 → v0.58.0
  - `golang.org/x/mod` v0.37.0 → v0.40.0
  - `golang.org/x/tools` v0.47.0 → v0.49.0
  - `golang.org/x/exp` v0.0.0-20251023183803 → v0.0.0-20260813180055
  - `google.golang.org/protobuf` v1.36.11 → v1.36.12

### Security

- **Bumped Go toolchain 1.26.5 → 1.26.6** to clear reachable vulnerabilities reported by `govulncheck`:
  - [GO-2026-6218](https://pkg.go.dev/vuln/GO-2026-6218)
  - [GO-2026-6091](https://pkg.go.dev/vuln/GO-2026-6091)
  - [GO-2026-6090](https://pkg.go.dev/vuln/GO-2026-6090)
  - [GO-2026-6089](https://pkg.go.dev/vuln/GO-2026-6089)
  - [GO-2026-6088](https://pkg.go.dev/vuln/GO-2026-6088)
  - [GO-2026-5972](https://pkg.go.dev/vuln/GO-2026-5972)
  - [GO-2026-5026](https://pkg.go.dev/vuln/GO-2026-5026)

## [0.9.1] - 2026-07-31

### Changed

- Bumped Go dependency `google.golang.org/grpc` v1.82.0 → v1.83.0.
- Bumped Go dependency `github.com/prometheus/client_golang` v1.23.2 → v1.24.1.
- Bumped pinned GitHub Actions in CI/release workflows: `actions/setup-go` v6.5.0 → v7.0.0, `github/codeql-action` v4.37.0 → v4.37.1.

### Security

- **Bumped Go dependency `github.com/go-chi/chi/v5` v5.2.5 → v5.3.1** (indirect, via caddy), fixing IP-spoofing vulnerabilities in the `RealIP` middleware:
  - [GO-2026-5774](https://pkg.go.dev/vuln/GO-2026-5774)
  - [GO-2026-5775](https://pkg.go.dev/vuln/GO-2026-5775)
  - [GO-2026-5777](https://pkg.go.dev/vuln/GO-2026-5777)

- **Bumped Go dependency `github.com/getkin/kin-openapi` v0.142.0 → v0.145.0**, fixing:
  - [GHSA-r277-6w6q-xmqw](https://github.com/advisories/GHSA-r277-6w6q-xmqw) (critical)
  - [GHSA-jpcw-4wr7-c3vq](https://github.com/advisories/GHSA-jpcw-4wr7-c3vq) — unauthenticated nil-pointer panic in `openapi3filter.ValidateRequest` (medium)

## [0.9.0] - 2026-07-14

### Added

- **Top-level `host` now accepts multiple hostnames.** `host: [example.com, example.io]` serves every route on all listed hostnames, with one TLS certificate provisioned automatically per name — point each DNS record at the instance and you're done. The single-hostname form (`host: example.com`) is unchanged. Use the top-level list when all hostnames are aliases for the same routes; keep per-route `match.hosts` for splitting routes across hostnames.

### Changed

- Bumped Go dependency `github.com/getkin/kin-openapi` v0.141.0 → v0.142.0.
- Bumped tools: `cosign` v3.0.6 → v3.1.1, `ko` v0.18.1 → v0.19.1, `crane` v0.21.6 → v0.21.7.

### Fixed

- **`host` and `match.hosts` entries are validated at startup.** Invalid hostnames, duplicate entries, and an explicitly empty `host: []` are now hard configuration errors instead of silently selecting an unintended deployment mode. Route `match.hosts` values were documented as validated but were not; they are now.

### Security

- **Updated OWASP CRS v4.27.0 → v4.28.0.** — no changes to the curated rule set.

## [0.8.1] - 2026-07-10

### Security

- **Bumped Go toolchain 1.26.4 → 1.26.5** to clear reachable vulnerabilities reported by `govulncheck`:
  - [GO-2026-5856](https://pkg.go.dev/vuln/GO-2026-5856) — Encrypted Client Hello privacy leak in `crypto/tls`
  - [GO-2026-4970](https://pkg.go.dev/vuln/GO-2026-4970) — root escape via symlink plus trailing slash in `os`

## [0.8.0] - 2026-07-05

### Fixed

- **WebSocket (and other protocol-upgrade) connections work again.** The response pipeline buffered every status line for response-phase inspection, so a `101 Switching Protocols` handshake never reached the client before the connection was handed over to the tunnel — breaking every WebSocket upgrade through the proxy. Informational (1xx) statuses now pass straight through to the client. The upgrade handshake itself is still fully inspected as a normal request; traffic inside an established tunnel is not inspected (see the roadmap's protocol-aware inspection entry).
- **Fingerprinting headers no longer leak on upgrade handshakes.** Header stripping (`Server`, `X-Powered-By`, …) now also applies to 1xx responses, so an upstream that identifies itself on the WebSocket handshake no longer bypasses the strip stage.
- **A proxy error before any upstream response no longer drops the connection.** When the upstream failed before producing a response (e.g. connection refused), the pipeline attempted to flush a response that was never captured and panicked, resetting the client connection instead of returning the gateway's error response.

### Changed

- Grafana dashboard for Barbacana WAF — one JSON, one import, one URL to bookmark.
  Designed around the SRE Four Golden Signals so the at-a-glance row reads in under five seconds.
- Bumped Go dependencies:
  - `github.com/getkin/kin-openapi` v0.139.0 → v0.140.0
  - `github.com/jellydator/ttlcache/v3` v3.4.0 → v3.4.1
  - `golang.org/x/text` v0.37.0 → v0.38.0
  - `google.golang.org/grpc` v1.81.1 → v1.82.0
- Bumped pinned GitHub Actions in CI/release workflows:
  - `actions/checkout` v6.0.2 → v7.0.0
  - `actions/setup-go` v6.4.0 → v6.5.0
  - `github/codeql-action` v4.36.0 → v4.36.3
  - `aquasecurity/setup-trivy` v0.2.6 → v0.3.1
  - `docker/login-action` v4.2.0 → v4.4.0
  - `goreleaser/goreleaser-action` v7.2.2 → v7.2.3
  - `ko-build/setup-ko` v0.9 → v0.10

## [0.7.2] - 2026-06-05

### Security

- **Bumped Go toolchain 1.26.3 → 1.26.4** to clear reachable vulnerabilities reported by `govulncheck`:
  - [GO-2026-5039](https://pkg.go.dev/vuln/GO-2026-5039) — arbitrary inputs included in errors without escaping in `net/textproto`
  - [GO-2026-5037](https://pkg.go.dev/vuln/GO-2026-5037) — inefficient candidate hostname parsing in `crypto/x509`
- **Bumped `github.com/caddyserver/caddy/v2` v2.11.2 → v2.11.4** — clears [CVE-2026-45135](https://avd.aquasec.com/nvd/cve-2026-45135) (unsafe Unicode handling in FastCGI `splitPos`).

### Changed

- **Bumped CRS v4.26.0 → v4.27.0.**
- **Bumped `github.com/google/go-containerregistry` (crane) v0.21.5 → v0.21.6.**
- **Bumped `go-ftw` v2.1.1 → v2.4.0.**

## [0.7.1] - 2026-05-26

### Security

- **Bumped `golang.org/x/net` v0.53.0 → v0.55.0 and `golang.org/x/crypto` v0.50.0 → v0.52.0** to clear active vulnerabilities:
  - [GO-2026-5026](https://pkg.go.dev/vuln/GO-2026-5026) — ASCII-only Punycode-encoded labels in idna
  - [GO-2026-5018](https://pkg.go.dev/vuln/GO-2026-5018) — pathological RSA/DSA parameters DoS in ssh

### Changed

- **Bumped `github.com/getkin/kin-openapi` v0.138.0 → v0.139.0** for OpenAPI schema validation improvements.

## [0.7.0] - 2026-05-17

### Added

- **Rate limiting.** New `rate_limit:` block (global or per-route) enforces a sliding-window request budget — `requests` over a configurable `window` (e.g. `requests: 3, window: 1m`) — keyed by IP or a custom header. Blocked requests receive HTTP 429 with a `Retry-After` header derived from the configured window. Route-level config wins over global; detect-only mode observes without blocking.

## [0.6.0] - 2026-05-10

This release focuses on observability. Audit logs now ship in [OCSF v1.2.0](https://github.com/ocsf/ocsf-docs) by default (ECS available as an alternative), and a new opt-in [OpenTelemetry](https://opentelemetry.io/docs/what-is-opentelemetry/) exporter propagates W3C trace context through the WAF into the upstream so requests can be traced end-to-end.

Note: the default audit log schema has changed.

### Fixed

- **Reverted v0.5.1's legacy-tag cosign workaround.** v0.5.1 ran `cosign sign` and `cosign attest` with `--new-bundle-format=false --use-signing-config=false` on the hypothesis that GHCR's "Recent tagged image versions" panel filters tags with `.sig`/`.att` suffixes. That hypothesis was wrong: the panel is chronological, not suffix-filtered, and the legacy flags produced two pollution tags above `latest`/`vX.Y.Z` instead of the one bare `sha256-<digest>` referrers fallback tag cosign v3 defaults produce.

### Added

- **Distributed tracing.** New `tracing:` config block (off by default) ships W3C trace context to an OTLP collector (Jaeger v1.35+, Tempo, etc.). Trace context is propagated to the upstream via `traceparent` header injection, so distributed traces continue past the WAF without transport wrapping. Standard `OTEL_EXPORTER_OTLP_*` env vars are honored; YAML wins when both are set. With the block absent, no exporter is created and no exporter calls are made.
- **`audit_log.format: ocsf` (default) / `ecs`.** Audit logs ship in OCSF v1.2.0 by default (HTTP Activity event class, `class_uid: 4002`); set to `ecs` for Elastic stack users with existing ECS dashboards. Both schemas carry trace correlation IDs (`metadata.trace_id`/`metadata.span_id` for OCSF, native `trace.id`/`span.id` for ECS) when tracing is enabled.

## [0.5.1] - 2026-05-08

### Security

- **Bumped Go toolchain 1.26.2 → 1.26.3 and `golang.org/x/net` v0.52.0 → v0.53.0** to clear all advisories reported by `govulncheck`:
  - [GO-2026-4986](https://pkg.go.dev/vuln/GO-2026-4986)
  - [GO-2026-4982](https://pkg.go.dev/vuln/GO-2026-4982)
  - [GO-2026-4980](https://pkg.go.dev/vuln/GO-2026-4980)
  - [GO-2026-4977](https://pkg.go.dev/vuln/GO-2026-4977)
  - [GO-2026-4971](https://pkg.go.dev/vuln/GO-2026-4971)
  - [GO-2026-4918](https://pkg.go.dev/vuln/GO-2026-4918)

### Fixed

- **GHCR package landing page no longer surfaces an opaque `sha256-<digest>` tag above `latest`.** "Recent tagged image versions" panel ranks ahead of real version tags.

## [0.5.0] - 2026-05-07

This release adds two major features: base64 decoding and a native detector for JavaScript function-call XSS evasions. Both are designed to catch attack patterns that the bundled CRS rule set misses by default, keeping false positives at the same level as before. The release also updates many dependencies to their latest versions. And finally, minor improvements to the CI pipelines, including a new weekly fuzzing and release of binaries with GoReleaser, sha256sum-based checksums, and cosign-signed checksums.

No breaking changes on public API. New rules are added by default and may change behaviour.

### Changed

- Bumped pinned dependency versions:
  - Coraza v3.3.3 → v3.7.0
  - CRS v4.25.0 → v4.26.0
  - golangci-lint v2.11.4 → v2.12.2
  - govulncheck v1.2.0 → v1.3.0
  - cyclonedx-gomod v1.9.0 → v1.10.0
  - Hurl 4.3.0 → 8.0.1
- **Changes in pipelines.**
  - `ci.yml`
    - includes tests, lint and vuln-scan jobs,
    - runs directly only on PRs to `master` branch, ,
    - does not publish images, binaries or signatures, and
    - uses `make` targets, to behave exactly like `make simulate-ci`.
  - `release.yml`
    - publishes images, binaries and signatures,
    - runs manually on `master` branch,
    - triggers `ci.yml`,
    - releases binaries with SLSA3 provenance and cosign-signed checksums, and
    - commits changes only at the end, if the previous steps succeed.
  - **Weekly CI runs on Friday.**
    - `weekly-codeql.yml` check code quality with CodeQL,
    - `weekly-scorecard.yml` checks security best practices with OpenSSF Scorecard, and
    - `weekly-fuzz.yml` runs the Go fuzz corpus against the latest master HEAD for 30 minutes.


### Added

- **Base64 decoding for URL paths, query parameters, and request bodies.**
  Barbacana now decodes base64-shaped values and feeds them to the rule engine as
  additional ARGS, so every existing detection rule evaluates them alongside the
  raw request. The original body and URL are never mutated; the upstream
  receives exactly the bytes the client sent. Four new leaves give per-surface control:
  `base64-decoding-path`, `-parameters`, `-body` (decode each surface
  independently) and `-flood` (per-request cap of 50 successful decodes,
  bounds the work and catches obvious flood attempts).
- **Native detector for JavaScript function-call XSS evasions.** No
  upstream rule at any paranoia level catches `alert.call(null,1)`,
  `alert.apply(null,[1])`, `(alert)(1)`, or `alert?.(...)` — the
  libinjection-based PL1 detector was not trained on these shapes.
  Three small custom rules in the user-defined ID range fill the gap.
  The new leaf `cross-site-scripting-function-call-evasion` is on by default.


## [0.4.0] - 2026-05-04

Predictable defaults, granular control. Every protection is now an
addressable leaf in a three-level catalog, false-positive-prone variants
are opt-in instead of bundled with their cleaner counterparts, and the
response-phase pipeline now actually runs the response-side detections
the catalog has always claimed to ship (web-shell signatures, vendor SQL
data-leakage, language version-info leaks). Request-side detection is
unchanged versus v0.3.0 (GoTestWAF: 86.20% → 86.16%). Full reference:
`barbacana --catalog`.

### Breaking changes

- **Protection names changed (~125 leaves).** Run `barbacana --validate
  ./waf.yaml` — the validator rejects unknown names with a "did you
  mean?" suggestion. For most configs the migration is a single
  search-and-replace. The [v0.4.0 release post](https://barbacana.dev/blog/2026/05/04/v040-from-completeness-to-predictability/)
  has the full rename table.
- **Aggressive rule variants split into opt-in leaves.** False-positive-
  prone variants (e.g. `sql-injection-quotes-in-text`,
  `command-injection-english-words`,
  `cross-site-scripting-angular-templates`) are now separate leaves,
  off by default. Disabling a category to silence one noisy variant no
  longer turns off its cleaner siblings. Turn variants back on per route
  with `enable:`.
- **Eight protections moved from default-on to opt-in.** Six response
  headers (`response-headers-add-csp`, `-coop`, `-coep`, `-corp`,
  `-permissions-policy`, `-cache-control`) had no safe default that
  would not break the app they protect. Two HTTP-compliance checks
  (`http-compliance-accept-header`, `-user-agent-header`) fire on
  legitimate-but-unusual clients (curl, SDKs, service-to-service). Add
  them to `enable:` to keep them on.
- **`response_headers.preset` removed.** The `strict`, `moderate`,
  `api-only`, and `custom` preset names are no longer accepted; configs
  using them fail validation. Header values are now controlled
  exclusively by `response_headers.inject`.

### Added

- **`enable:` list at global and route level**, with more-specific-wins
  precedence (leaf beats L2, route beats global). Documented in
  [docs/design/config-schema.md](docs/design/config-schema.md).
- **Response-phase pipeline.** Default-on response-side leaves
  (`web-shell-detection`, every `sql-data-leakage-*` vendor variant,
  `ruby-data-leakage-version-info`, PHP/Java/IIS version-info leaks) now
  fire as the catalog has always claimed. Audit logs and metrics will
  show new entries after the upgrade — disable any vendor leaf that
  does not match the actual backend (e.g. `sql-data-leakage-mssql` on a
  MySQL-only app).
- **`barbacana --catalog`** prints the full protection tree as markdown.
  **`barbacana --catalog-leaf <id>`** prints one leaf's *what it does,
  why disable, why enable* note — readable at the moment of an alert.


## [0.3.2] - 2026-04-26

### Added

- New integration tests for validating CORS and CSP headers according to the documented page on troubleshooting CORS/CSP issues.
- **Released images are mirrored to Docker Hub.** Every tagged release is published to `docker.io/barbacana/barbacana` alongside `ghcr.io/barbacana-waf/barbacana`. Both registries serve the same digest, the same cosign keyless signature, and the same SBOM attestation — `cosign verify` works against either path without re-signing. Development (`-edge`) builds continue to publish only to ghcr.

### Changed

- **GHCR package page now suggests a usable pull command.** The `:latest` tag is applied after cosign signing/attestation so that it is the most recently pushed entry on the GHCR package page, instead of a `sha256-<digest>.sig` / `.att` artifact. Users who copy the suggested pull command from the package page now get a runnable image. No change to digests or signatures.

### Refactored

- **Single source of truth for protection metadata.** `Catalog()` and `CWEMap()` collapse into one declarative table in `internal/protections/catalog.go`. Stage-1 block bodies switch from per-protection messages to the generic `{"error":"blocked"}` envelope; status codes unchanged.
- **Pipeline handler refactor: extract stage runner from `handler.go`** `ServeHTTP` now reads as a top-down table of the pipeline stages. Each stage evaluation lives in `internal/pipeline/stages.go`; the shared block path (common metrics, audit emit, response write) lives in a small runner in `stage_runner.go`. No behaviour change.
- **Pipeline internals refactor.** The dead `protections.Registry` and every package's unused `Register(reg)` helper were deleted; the `responseModifier` was extracted from `handler.go` into its own file; an unused `coraza-caddy/v2` blank import was removed. A regression test guards the lexicographic position of `curated-rules.conf` in the bundled CRS rules.

### Fixed

- **`waf_requests_blocked_total` metric no longer counts detect-only matches.** The counter previously bumped per matched protection in `detect_only` mode, even though nothing was blocked. It now bumps only in blocking mode, once per blocked request. A new counter, `waf_detected_threats_total{route, protection}`, counts threats per protection in **both** modes — once per matched protection — so threat-by-protection visibility is mode-independent.


## [0.3.0] - 2026-04-24

This release focuses on making Barbacana a more transparent proxy. The upstream now receives requests much closer to what the client actually sent, improving compatibility with applications and frameworks.

This was achieved by creating new ~70 integration tests that verify how the proxy preserves HTTP request features. This new set of tests raised a few bugs that went unnoticed before. Fixing one of this bugs, introduced a breaking change.


### Breaking changes

- **Duplicate query-parameter detection is no longer a separate knob.** Barbacana used to ship its own HTTP Parameter Pollution check alongside the equivalent rules in the bundled rule set, and the two could disagree. The built-in check has been removed; detection of the same attacks continues unchanged through the rule set.

  Migration: if your config has a `parameter_pollution:` entry, delete it. Barbacana will otherwise refuse to start.

### Added

- **Proxy-conformance test suite** — 69 new integration tests covering the HTTP behaviours a reverse proxy must preserve: every standard method (GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD), common content types (JSON, form-urlencoded, multipart, XML, plain text), 19 status codes from 200 to 503, header round-trips, query-parameter preservation, path handling, chunked transfer encoding, gzip negotiation, and request-body integrity. Each test checks that the upstream receives the exact request the client sent, unmodified. The suite surfaced most of the fixes below.

### Fixed

- **PUT, PATCH, and DELETE were silently blocked.** Barbacana never told its rule engine which HTTP methods the route accepted, so the engine fell back to its own default of GET/HEAD/POST/OPTIONS and rejected every other verb with a 403. Any REST API using standard HTTP methods was broken. The rule engine now receives the route's `accept.methods` list.
- **The proxy stopped silently asking the upstream for gzip-compressed responses.** Go's HTTP client was adding `Accept-Encoding: gzip` to every proxied request regardless of what the client sent, so upstreams that honour compression could return gzipped bodies the client never asked for — and couldn't always decode. The proxy now forwards the client's encoding preferences unchanged.
- **Trailing slashes and other path characters were rewritten on the way to the upstream.** Normalization was changing `/api/users/` to `/api/users`, collapsing `//` to `/`, and turning `\` into `/` before the request was forwarded. Frameworks that distinguish those paths (Django, Rails, strict REST routers) routed to the wrong handler. Normalization now applies only to rule-engine inspection — the original path bytes reach the upstream unchanged. Null-byte and CRLF attacks are still blocked outright.
- **`text/plain` POST bodies (and other uncommon-but-legitimate content types) were blocked unnecessarily.** A content-type rule in the bundled rule set rejected these on routes that didn't explicitly list allowed content types — even when Barbacana's own `accept.content_types` setting was deliberately left open. The duplicate check has been turned off; content-type policy is owned solely by `accept.content_types` per route.

### Notes

- The third-party `gotestwaf` benchmark's `rce-urlparam` score moves from 67% to 33%. This is the loss of an accidental detection, not real coverage: the previous block fired because path normalization was mutating the URL in place and the mutated form coincidentally matched an unrelated regex. With the path-transparency fix above, the bundled rule set's actual (weak) coverage for ASP/VBScript payload families is now what the score reflects. Overall gotestwaf score is essentially unchanged (86.35 → 86.24).


## [0.2.0] - 2026-04-23

### Security

- Bump `github.com/jackc/pgx/v5` v5.9.0 → v5.9.2 (indirect, via caddy → smallstep/nosql) to address GHSA-j88v-2chj-qfwx
- Replace GitHub Release SBOM attachment with a cosign keyless attestation bound to the image digest. Consumers retrieve the SBOM from the registry (`cosign download attestation` or `trivy image --sbom-sources oci`) instead of the Release page. This security mechanism is used to cryptographically prove the identity and integrity of the container image.
- Replace SBOM from SPDX to CycloneDX format, this format better describes runtime dependencies and is more widely supported by security tools. The attested SBOM allows users to verify the contents of the image and check for known vulnerabilities (CVEs).

### Breaking changes

- Merge overlapping sub-protections; split ssrf into cloud-metadata / url-scheme
- Manage CRS rules independently of paranoia level (PL) — no more wholesale PL1-PL4 enablement
  - Remove inspection.sensitivity / anomaly_threshold from API
  - CRS PL locked to PL1 + threshold 5
  - Allows adding curated PL2/PL3 rules
  - Collapse gotestwaf PL1-PL4 configs into one; add per-curated-rule blackbox suite

### Added

- New curated rules
  - complement PL1 baseline with CRS PL2/PL3, focus on minimal false positives
  - stored under internal/protections/crs/curated as source of truth for PL2/PL3 promotions
  - fire via SecRuleRemoveById + re-add past skip gates
  - add tests to blackbox suite to verify the new curated rules are effective against real attack payloads
- Replace scripts/fetch-crs.sh with cmd/tools/rules (Go stdlib, offline-resilient)

## [0.1.0] - 2026-04-21

### Breaking changes

The CLI has been collapsed from five subcommands to a single flag-driven entry point that matches the conventions of ko-built images and nginx-style daemons. Bare invocation starts the WAF server; auxiliary modes are selected with mutually exclusive flags.

Migration:

| Old                                   | New                                                                                                                                 |
| ------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| `barbacana serve [--config <cfg>]`    | `barbacana [--config <cfg>]`                                                                                                        |
| `barbacana validate <cfg>`            | `barbacana --config <cfg> --validate`                                                                                               |
| `barbacana debug render-config <cfg>` | `barbacana --config <cfg> --render-config`                                                                                          |
| `barbacana version`                   | `barbacana --version`                                                                                                               |
| `barbacana defaults`                  | Removed. The protection catalog is published on the documentation site (generated directly from `internal/protections/catalog.go`). |

Notes:

- `--config` defaults to `/etc/barbacana/waf.yaml` and is shared by every mode.
- `--validate`, `--render-config`, and `--version` are mutually exclusive. Supplying more than one exits 2 with an error.
- Container images no longer need a `command: ["serve", ...]` override — the default ENTRYPOINT starts the server.

[Unreleased]: https://github.com/barbacana-waf/barbacana/compare/v0.7.2...HEAD
[0.2.0]: https://github.com/barbacana-waf/barbacana/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/barbacana-waf/barbacana/releases/tag/v0.1.0
