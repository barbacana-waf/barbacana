# Architecture

> **When to read**: working on the request pipeline, understanding middleware ordering, designing how a new protection slots in, or debugging why a request was/was not evaluated. **Not needed for**: writing a single protection in isolation (use `internal/protections/catalog.go` + `conventions.md`).

Barbacana is a thin Go module wrapping Caddy. Caddy provides the HTTP server, TLS, HTTP/2, HTTP/3, and reverse proxy. Coraza provides the CRS rule engine. Barbacana provides config compilation, the protection registry, native (non-CRS) protections, header injection/stripping, OpenAPI validation, metrics, and audit logs.

## Request lifecycle

The pipeline is a strict sequence. Every request flows through every stage in order. In `blocking` mode a stage may short-circuit with a block decision; later stages do not run for blocked requests. In `detect_only` mode the decision is recorded but the pipeline continues — see [Detect-only mode](#detect-only-mode) below.

```
┌─────────────────────────────────────────────────────────────────┐
│  1. TLS termination                             (Caddy)         │
│  2. HTTP/2/3 protocol defaults                  (Caddy)         │
│  3. Slow request / read timeouts                (Caddy + cfg)   │
│  4. Request size + URL + header limits          (request pkg)   │
│  5. Input normalization                         (protocol pkg)  │
│       double-encoding → path resolution → unicode NFC           │
│  6. Protocol hardening                          (protocol pkg)  │
│       smuggling → CRLF → null byte → method override            │
│  7. Resource protection                         (request pkg)   │
│       decompression ratio (gzip/deflate)                        │
│  8. Body parsing limits                         (request pkg)   │
│       JSON depth/keys → XML depth/entities                      │
│  9. File upload validation                      (request pkg)   │
│       file count → file size → MIME types → double extensions   │
│ 10. CORS preflight (if OPTIONS)                 (cors handler)  │
│ 11. OpenAPI request validation                  (openapi pkg)   │
│       path → method → params → content-type → body              │
│ 12. CRS evaluation (request phases 1-2)         (crs pkg)       │
│       with evaluation timeout + max-inspection-size             │
│ 13. Reverse proxy to upstream                   (Caddy)         │
│ 14. Security header stripping                   (headers pkg)   │
│ 15. Security header injection                   (headers pkg)   │
│ 16. Response to client                          (Caddy)         │
└─────────────────────────────────────────────────────────────────┘
```

Ordering rationale:
- Normalization runs before protocol hardening because `double-encoding` detection reads `URL.RawPath`, which `path-normalization` consumes. Once the path is canonicalised, later stages — including smuggling and CRLF detection on headers, and CRS — see a single canonical form (no `%253C` evading `<script>` rules). Protocol hardening operates primarily on headers, so it is not harmed by path normalization running first.
- **Normalization is for detection, not for proxying.** `path-normalization` and `unicode-normalization` write the canonical form into a dedicated `InspectionPath` value on the request context; `r.URL` is never mutated. CRS evaluation reads the normalized form from that context (so it cannot be evaded by `%2e%2e/`, `\`, or double slashes). The reverse proxy reads `r.URL` directly, so the upstream sees the exact path bytes the client sent — `trailing-slash/` stays `trailing-slash/`, `//foo` reaches the upstream unchanged. A decoded path with a `..` segment (split on `/` and `\`) is the exception: `path-normalization` writes the canonical form into the inspection path and then blocks the request under `local-file-access-dot-dot-paths`, so `/foo/../bar` never reaches the upstream (in detect_only it is forwarded as sent). This split is what keeps Barbacana a transparent proxy at the wire level while still running CRS against a canonical form. Null-byte and CRLF detections are the documented exception: those characters are never legitimate in a path and the protection blocks the request outright (it does not strip and forward).
- Content-type enforcement is owned by Barbacana's accept stage (`accept.content_types` per route), not by CRS. CRS rule 920420 (global content-type allowlist) is removed at engine construction time because it cannot express per-route policy and would contradict the route-scoped check. See `conventions.md` §"When protections overlap".
- The body is read once, immediately before stage 7, and shared by every body-dependent stage. See "Request body handling" below for the size caps, memory use, the inspection window and the fail-open path.
- Resource protection (decompression ratio) runs before body parsing so parsers never process a decompression-bomb payload. Only `gzip` and `deflate` encodings are checked; bodies exceeding the ratio are rejected at stage 7. The check counts decompressed bytes without keeping them, and the decompressed form is not passed to later stages.
- Body parsing limits run before file upload validation, OpenAPI, and CRS so those downstream stages never receive an oversized or pathological document.
- File upload validation runs after body parsing and before OpenAPI/CRS because multipart parsing must be bounded first.
- OpenAPI runs before CRS because contract violations are cheaper to evaluate and provide a stronger signal.
- CRS request evaluation runs immediately before the proxy, measured against a deadline (`evaluation_timeout`): blocked if the deadline has passed after the request-header phase, only counted in `waf_evaluation_timeout_total` if it passes later (Coraza cannot be interrupted; `max_inspect_size` is the real bound). The proxy handler must never run before Coraza in the middleware chain. Barbacana runs CRS at sensitivity 1 with anomaly threshold 5 plus a curated set of higher-level rules. These values are not user-configurable — see `docs/design/security-evaluation.md` for the curated-rules mechanism.
- Header stripping runs before injection so injected values are not stripped by overlapping rules.

### Content-type gating

The `accept.content_types` field on a route controls which parsers are active. If a route only accepts `application/json`, the XML parser never runs — no XML depth checking, no XML entity expansion checking, no XML-related CRS rules. A POST with a content type not in the accept list is rejected at stage 4 before any parsing occurs. This is both a security control and a performance optimization.

## Detect-only mode

`mode` (global or per-route) is either `blocking` (default) or `detect_only`. Setting `mode: detect_only` changes the terminal action of a block decision without changing the pipeline shape. Barbacana emits a startup warning for every route configured in `detect_only` so operators are always aware that malicious requests are being observed but not blocked. Within a stage, when a protection produces a block decision:

| Step | `blocking` mode | `detect_only` mode |
|---|---|---|
| Audit log entry emitted | yes | yes (`action: "detected"`) |
| `waf_requests_total{action=...}` incremented | yes (`action="blocked"`) | yes (`action="detected"`) |
| `waf_requests_blocked_total{protection=...}` incremented | yes — once, for the protection that halted the pipeline | **no** — nothing was blocked |
| `waf_detected_threats_total{protection=...}` incremented | yes — once per matched protection accumulated before the halt | yes — once per matched protection |
| Subsequent pipeline stages | skipped | still run |
| Response returned | 403 (see [Error responses](#error-responses)) | handed to `next.ServeHTTP`, upstream serves normally |

Consequences:
- In `detect_only` mode a single request can accumulate multiple matched protections across stages. The audit log emits **one** aggregated entry per request (`matched_protections` is a set), never one entry per stage. For a request that reaches the upstream, that entry and the `waf_requests_total` increment are made once, after the response phase, so a detection found only in the response is audited too and a response-phase block counts once.
- `action` in the audit log is `"blocked"` only when a response was actually short-circuited. `"detected"` means the upstream was called despite a match.
- Coraza is configured with `SecRuleEngine DetectionOnly` on routes where `mode` is `detect_only`; native protections check the effective mode on the route context and fall through to `next.ServeHTTP` after recording the decision.

`detect_only` mode is advisory to the pipeline, not to the protection itself. Protections always *evaluate* and always *record*; the mode controls only whether the recorded decision terminates the request.

The OpenAPI validator follows the same rule: it always returns its finding, and the pipeline blocks only in blocking mode with `openapi.strict` true (the default). With `strict: false`, or in `detect_only`, a violation is forwarded, counted as `fail` in `waf_openapi_validation_total` and audited as `detected`.

## Error responses

Short-circuiting stages never write the response body themselves. They return a typed `Decision` and the pipeline's terminal handler renders it. The default rendering is:

```
HTTP/1.1 403 Forbidden
Content-Type: application/json

{"error":"blocked","request_id":"01HX4Y..."}
```

The default rendering is the secure one: a fixed 403, a fixed minimal JSON body, no headers beyond `Content-Type`, and no evaluation details. A route that does not configure `error_response` inherits exactly this.

Rules:
- `request_id` matches the ID in the audit log entry for the same request — that is the only contract between the client-visible response and the server-visible log.
- The body never names the matched protection, the CRS rule ID, or any other evaluation detail. Leaking those would turn the error response into a rule-bypass oracle.
- The status code is resolved per protection from a single source: `protections.StatusFor(name)` consults the declarative `Protections` table in `internal/protections/catalog.go` and returns the protection's `Status` field, falling back to `403 Forbidden`. Request-validation protections override the default (e.g. `max-body-size` → 413, `max-url-length` → 414, `max-header-size`/`max-header-count` → 431, `allowed-methods` → 405, `require-host-header` → 400, `require-content-type` → 415); OpenAPI protections override too (e.g. `openapi-path` → 404, `openapi-method` → 405, `openapi-body`/`openapi-params` → 422, `openapi-content-type` → 415); every other protection blocks with 403. The pipeline stage runner reads the status code from `StatusFor` uniformly — there is no per-stage switch. Transport-level rejections owned by Caddy (slow-request timeout etc.) keep their native codes and never reach the barbacana renderer.
- The response is produced by a single handler appended at the end of the route's handler list. Earlier handlers set the decision on the request context and call `return` without writing; the terminal renderer inspects the context and writes the response (or, if no block decision is present, is a no-op).

### Per-route custom responses

A route may override the default renderer via the `error_response` block in its config (schema in `config-schema.md`). The only field currently supported is:

- `body` — a templated JSON or text body. The substitution set is closed: only `{{.RequestID}}` and `{{.Timestamp}}` are available. Protection names, matched rules, headers, and internal state are deliberately **not** exposed as template variables.

The template is compiled once at config resolution time (`text/template`) and stored on the resolved route; invalid templates are rejected as a config validation error rather than a runtime failure. Status code and response headers are not configurable — the status code is chosen by the pipeline based on the triggering protection (via `protections.StatusFor`), and only `Content-Type: application/json` is set.

## Module boundaries

| Package | Responsibility | Imports |
|---|---|---|
| `main` | Wire startup: load config, register protections, build Caddy config, start server, signal handling. | `internal/*`, Caddy modules |
| `internal/config` | Parse and validate YAML. Produce a typed `Config` struct. Compile `Config` to Caddy JSON. | `gopkg.in/yaml.v3`, Caddy types |
| `internal/pipeline` | Orchestration helpers shared across protections (request context, decision objects, mode logic, error response generation, audit emission). Integration tests live here. | `internal/audit`, `internal/metrics` |
| `internal/protections` | The `Protection` interface, the canonical catalog (`Catalog []Group`), and the rendering helpers consumed by `barbacana --catalog`. | none |
| `internal/protections/crs` | Coraza/CRS integration: rule loading, anomaly scoring, sub-protection mapping, evaluation timeout accounting. | `coraza`, embedded `rules/` |
| `internal/protections/protocol` | Native protocol hardening + normalization protections. | `internal/protections` |
| `internal/protections/headers` | Security header injection and stripping. | `internal/protections` |
| `internal/protections/openapi` | OpenAPI 3.x contract enforcement. | `kin-openapi` (or chosen lib) |
| `internal/protections/request` | Size limits, methods, content-type gating, body parsing depth, decompression ratio, memory buffer/spooling, multipart file upload limits (count, size, allowed types, double-extension). | `internal/protections` |
| `internal/metrics` | Prometheus registry, metric definitions, helpers. | `prometheus/client_golang` |
| `internal/audit` | Structured JSON audit log emission via slog. | `log/slog` |
| `internal/health` | `/healthz` and `/readyz` HTTP handlers. | none |
| `internal/version` | Build-time version info populated via ldflags. | none |
| `cmd` | CLI entry point. Flag-driven: `--config <path>` selects the config (default `/etc/barbacana/waf.yaml`); `--validate`, `--render-config`, and `--version` are mutually exclusive mode flags. Bare invocation runs the server. | `internal/*` |

Rules:
- `internal/*` packages must not import `main`, `cmd`, or `caddy/v2/cmd`.
- Protection packages must not import each other. Cross-protection coordination happens via the registry in `internal/protections`.
- Only `internal/config` knows about Caddy JSON. Other packages return decisions; the pipeline translates them to HTTP responses.

## Config compilation pipeline

```
waf.yaml ──► yaml.Unmarshal ──► Config struct ──► validate ──► Caddy JSON ──► Caddy
                                      │                            │
                                      └── used by registry         └── apps.http.servers.*
                                          (route → disable list)       handlers (ordered list)
```

Steps inside `internal/config`:
1. **Parse**: `yaml.v3` strict decoding. Unknown keys are errors.
2. **Defaults**: every unset field is populated from a `defaults.go` table. There is no implicit "zero means default" — the defaults pass writes the value explicitly.
3. **Validate**: every protection name in every `disable` and `enable` list is checked against the catalog (L1, L2, or leaf IDs all accepted). Route paths must be absolute. Upstream URLs must parse. OpenAPI spec files must exist. Content types must be valid MIME types.
4. **Compile**: walk routes, emit a Caddy `apps.http.servers.barbacana` JSON tree. Each route becomes a Caddy `route` with an ordered handler list matching the lifecycle above. Coraza is configured per route (rule exclusions, DetectionOnly vs On, SecRequestBodyNoFilesLimit from `max_inspect_size`, SecRequestBodyInMemoryLimit from `max_memory_buffer`). Path rewrites compile to Caddy `rewrite` handlers. Content-type gating determines which parser handlers are included. The top-level `data_dir` key compiles to Caddy's root `storage.file_system` JSON object (`module: file_system`, `root: <data_dir>`); this is where Caddy persists TLS certificates, ACME account keys, and OCSP staples across restarts.

   The listener shape depends on the deployment mode (see `config-schema.md`):
   - **Mode 1** (`host` is set): the server listens on `:443` only, a single host matcher is attached to every route, and automatic HTTPS provisions a Let's Encrypt certificate for the configured hostname. Caddy creates its own server on `:80` for the `:80` → `:443` redirect and ACME challenges; the proxy routes are never reachable over plaintext.
   - **Mode 2** (no `host`, every route has `match.hosts`): hostnames are collected from all routes, the server listens on `:443` only, and automatic HTTPS provisions one certificate per hostname with the same redirect behavior.
   - **Mode 3** (`port` is set, no `host`, no `match.hosts`): the server listens on `:<port>` with plain HTTP only. Automatic HTTPS is disabled in the compiled JSON (`automatic_https.disable: true`) so Caddy never attempts to bind `:80`/`:443` or request certificates — the expectation is that a load balancer terminates TLS upstream of this process.
5. **Hand to Caddy**: `caddy.Load(jsonBytes, false)` for initial start; `caddy.Load(jsonBytes, false)` again for SIGHUP reload (Caddy diffs internally, zero downtime).

The output of step 4 is what `barbacana --render-config` prints. Users never edit it.

## Middleware ordering inside Caddy

Each route compiles to a short, fixed Caddy handler list:

```
 1.  rewrite          (Caddy native; strip_prefix, add_prefix, path replacement — only if configured)
 2.  barbacana        (the single WAF handler; runs every protection stage internally)
 3.  reverse_proxy    (the actual upstream call)
```

`rewrite` runs before `barbacana` so OpenAPI validation and CRS evaluation see the rewritten path (the path the upstream sees), not the original external path.

Every stage from the request lifecycle above runs inside the single `barbacana` handler (`http.handlers.barbacana`, implemented in `internal/pipeline/handler.go`). The handler calls the protection packages directly in a hard-coded order — there is no per-stage Caddy module registration. The stages executed by the handler, in order, are:

```
 1.  rate limiting                (sliding-window per-key; skip when no rate_limit: block configured)
                                  per-process memory state, reset by a config reload; keys: client IP (IPv6 by /64),
                                  or a header value (SHA-256 digest when > 64 bytes); an entry lives one window
 2.  request validation           (size, URL, header counts, methods, content-type gating)
 3.  normalization + protocol     (double-encode → path-norm → unicode-norm → smuggling → CRLF → null-byte → method-override)
 4.  body buffering               (readBody, once; capped at max_body_size+1; body restored between stages)
 5.  decompression ratio          (gzip/deflate only, resource pkg)
 6.  body parsing limits          (JSON depth/keys → XML depth/entities)
 7.  multipart file upload        (file count/size/MIME/double-extension — only if RunMultipartParser)
 8.  CORS preflight               (short-circuits OPTIONS; non-OPTIONS pass through)
 9.  OpenAPI validation           (path/method/params/body — only if spec configured)
10.  base64 decoding              (decoded values added as synthetic args for CRS; same window as Coraza; 50 values, 1000 with the flood leaf disabled)
11.  CRS evaluation               (Coraza engine; anomaly threshold enforced here)
12.  reverse proxy                (via next.ServeHTTP; response wrapped to strip/inject headers)
13.  response header strip/inject (on WriteHeader in the responseModifier wrapper)
```

Notes:
- `barbacana` must precede `reverse_proxy` so CRS evaluation runs before the upstream is called.
- CRS response phases (3–4) run in `runResponsePhase` only on routes with at least one enabled response-phase leaf (derived from the catalog's rule IDs; `crs.ResponseLeaves`). On such a route, `responseModifier` buffers a response only when its Content-Type is one of the types the engine inspects (`crs.ResponseMimeTypes`, also given to Coraza); `Engine.EvaluateResponse` then replays the request and evaluates status, headers and body, and a blocking decision replaces the response. Every other response, `text/event-stream` included, is passed through at once and not evaluated, and flushes from the proxy are forwarded as soon as the response is in passthrough (the wrapper implements `FlushError`; while buffering a flush does nothing). Three cases are not fully inspected, each counted in `waf_response_inspection_skipped_total{route,reason}`: `not_inspectable` (Content-Type not on that list; not evaluated at all), `encoded` (a `Content-Encoding` other than identity or gzip, or a gzip body that does not decompress; status and headers are evaluated, the body is not, because CRS would see compressed bytes) and `overflow` (the body outgrows `max_response_inspect_size`, default 128KB and separate from the request window because it is paid on every response; status, headers and the first `max_response_inspect_size` bytes are evaluated before anything is released, a blocking decision replaces the response, and the rest of the body is streamed through uninspected). On overflow the block is answered immediately and the remainder of the upstream body is read and discarded. The native `response-inspection` leaves (open redirects, OpenAPI response validation) are not built; their catalog descriptions open with "Not enforced yet:" and they are listed in `knownGaps` (`internal/protections/catalog_backing_test.go`).
- The reverse-proxy transport is configured with `compression: false` (`DisableCompression=true`), so Go's `http.Transport` does not add `Accept-Encoding: gzip` to upstream requests — client↔upstream content negotiation is passed through unchanged (see `internal/config/compile.go`). This is a deliberate proxy-transparency choice, not an oversight: on routes that do not inspect responses `Accept-Encoding` reaches the upstream unchanged. On a route with an enabled response-phase leaf, `runResponsePhase` narrows the upstream request's `Accept-Encoding` to `gzip` when the client offered gzip and removes it otherwise (`restrictAcceptEncoding`), and a `Content-Encoding: gzip` response is decompressed up to `max_response_inspect_size` bytes for evaluation while the client still receives the compressed bytes (`gunzipWindow`). Without this the requester chooses whether the response body is inspected: any browser's default `Accept-Encoding` made the upstream compress and the body was skipped. An upstream that answers with another encoding anyway gets header-phase evaluation only (the `encoded` case above).
- `responseModifier.WriteHeader` writes 1xx informational statuses (notably `101 Switching Protocols`) straight through instead of buffering them for response-phase inspection. A protocol-upgrade handler (WebSocket, h2c) hijacks the raw connection immediately after issuing the 101 and never returns through the normal flush path, so buffering it would drop the status line and headers entirely. This means upgrade handshakes bypass response-phase inspection by construction — inspecting the handshake itself is a request-phase concern (headers, path), and the tunneled bytes after the upgrade are opaque to Coraza either way (see `docs/design/features.md`'s Tier 4 WebSocket/gRPC/GraphQL protocol-aware inspection entry for the unbuilt frame-level work). Upstream-fingerprinting header stripping (`Server`, `X-Powered-By`, etc.) still runs on 1xx responses before they're written, since an upgrade handshake can leak the same fingerprints as a final response; security header injection and CORS are skipped on 1xx as meaningless for an informational status.
- Content-type gating (`RunJSONParser`, `RunXMLParser`, `RunMultipartParser`, `RunFormParser`) is evaluated at config resolution time and consulted inside the `barbacana` handler on each request — parsers are not conditionally added to the Caddy handler chain.
- Slow-request and HTTP/2 hardening are configured on the Caddy server itself (`read_header_timeout`, `read_min_rate`) via the compiled JSON, not as handlers.

## Request body handling

The public description is the "Request body" section of the docs site's request-lifecycle page; keep the two in step. This section adds the code paths and the known gaps.

**Reading.** `readBody` (`internal/pipeline/stages.go`) runs once, before the first stage with `needsBody`, and every body stage works on the returned bytes; stages that hand `r.Body` to a library reset it to a fresh reader of those bytes before and after. The upstream gets the original bytes back via `r.Body` at the end of `ServeHTTP`.

- Every framing: read up to `max_body_size+1` bytes. Over the cap, in blocking mode with `request-validation-max-body-size` enabled, `runBodySizeGuard` blocks with 413 (`runRequestValidation` has already refused a declared length over the cap). In detect_only (the decision is recorded) or with the leaf disabled (nothing is recorded) the request goes on: the context is marked with `protections.WithBodyCut`, the stages inspect the bytes read, and at the end of `ServeHTTP` the upstream gets them followed by the unread remainder of the original body (`io.MultiReader`), streamed and never buffered. On a cut body, running out of input is not a parse error: the native multipart validator stops at the cut, the multipart projection closes the part being read and terminates itself, and Evaluate switches rule 213003 off for the transaction, the same exception the rule makes for Coraza's own window cut. Peak buffered memory is roughly concurrent requests x `max_body_size`, times a small factor for the stages that copy the body; there is no global budget.
- `r.ContentLength` stays `-1` for chunked requests, and `addRequestHeaders` re-adds `Transfer-Encoding` for Coraza: CRS 920180/920181 reason about the pair.
- Read error (for example an invalid chunk-size line): the request is answered with 400 in every mode, even in detect_only or with a leaf disabled; no stage runs, the upstream is not called, a warning is logged and `waf_body_inspection_skipped_total` increments.

**Memory.** The pipeline's copy of the body lives in memory, up to `max_body_size` per request. `inspection.max_memory_buffer` is passed to Coraza as `RequestBodyInMemoryLimit` and only bounds Coraza's own copy, which Coraza writes to a temp file beyond it. `ResourceValidator.SpoolBody` exists but is not called, so `waf_body_spooled_total` never increments.

**Inspection window.** `Engine.fitToWindow` (`internal/protections/crs/crs.go`) decides what Coraza is given. A body of at most `max_inspect_size` bytes goes in as is. A larger `multipart/form-data` body is replaced, for Coraza only, by its projection (`multipart_projection.go`): part headers and non-file fields kept, upload contents dropped. What still does not fit is blocked with 413 under `resource-limits-max-inspection-size`; in detect_only, or with that leaf disabled, Coraza gets it with `SecRequestBodyLimitAction ProcessPartial` and inspects the first window. Coraza's own limit is `max_inspect_size+1`, because Coraza treats reaching the limit as exceeding it.

**Parsing.** Rules 213001/213002 (`barbacana_bodyparser.go`) select Coraza's XML and JSON body processors from `Content-Type`; CRS 901360/901370 cover the AWS and `+json` types; multipart is selected by Coraza; everything else is parsed as URL-encoded. Rule 213003 (`http-compliance-malformed-body`) blocks a JSON, XML or multipart body that fails its parser, unless `INBOUND_DATA_ERROR` says it was cut at the window; the native multipart validator blocks under the same leaf on any part it cannot parse and on `multipart/form-data` without a boundary. Native checks on the same bytes: JSON depth/keys and XML depth/entities/external entities (`internal/protections/request`), multipart limits, and the base64 stage, which scans JSON bodies by their decoded strings. The base64 stage reads the same bytes Coraza does (`Engine.InspectionBody`: at most `max_inspect_size`, and for multipart the projection without file contents), truncates a run before decoding so no decoded value exceeds 8 KiB, and stops at 50 decoded values per request whether or not `base64-decoding-flood` is enabled; that leaf decides only whether exceeding 50 blocks.

**Compressed bodies.** `Content-Encoding` is in CRS's `restricted_headers_basic`, so 920450 blocks any compressed request body by default. The decompression-ratio check runs before CRS and covers `gzip` and `deflate` (the zlib format, with a fallback to raw deflate). With `http-compliance-restricted-headers` disabled, or on a route that allows `Content-Encoding`, CRS inspects only the compressed bytes: the decompressed content is never inspected, so a compressed request body gets no body inspection.

**Known gaps.**

- There is no global budget on buffered bytes: peak memory is roughly concurrent requests x `max_body_size`.
- After a read error, `Engine.Evaluate` reads the remaining body itself and puts back only what it got, so the upstream can receive a truncated body.
- Compressed bodies, when allowed, are not inspected in decompressed form.
- `resource-limits-max-memory` is a catalog leaf that nothing enforces; its description opens with "Not enforced yet:" and it is listed in `knownGaps`.

## Protection hierarchy resolution

Three levels in the catalog: **L1 family** (e.g. `sql`), **L2 bucket**
(e.g. `sql-injection`), and **leaf** (e.g. `sql-injection-union-select`).
All three IDs are valid in `disable:` and `enable:` lists. Resolution at
startup:

1. Each native protection package calls `protections.Register(p)` from
   `main` (no `init()`). The catalog itself is a package-level value, not
   built from registrations.
2. `internal/config/resolve_protections.go` walks `global.disable`,
   `global.enable`, `route.disable`, `route.enable` for each route and
   produces a per-route disabled-leaf set under the **more-specific-wins,
   route-beats-global-on-tie** rule documented in `config-schema.md`.
3. The expanded disabled-leaf set is frozen onto the route at compile
   time. Per-request hot path is a single map lookup against that set.

For CRS-backed leaves: the disabled set is translated to Coraza rule
exclusions via the catalog-derived map in
`internal/protections/crs/mapping.go` (architecture in
`protections-crs-mapping.md`). Native protections check membership in the
disabled set in their handler entry point and `return next.ServeHTTP(...)`
immediately if disabled.

### Config-driven features vs catalog-managed protections

Not every pipeline stage is a catalog-managed protection. Some stages are **config-driven features**: they are activated solely by the presence of a config block, not by the enable/disable lists, and they do not implement the `Protection` interface.

| | Catalog-managed protection | Config-driven feature |
|---|---|---|
| Activated by | catalog leaf present + not in `disable:` list | presence of a specific config block (e.g. `rate_limit:`) |
| Implements `Protection` interface | yes | no |
| Appears in enable/disable lists | yes | no |
| Example | `sql-injection`, `protocol-smuggling` | rate limiting, tracing, OpenAPI validation |

Rate limiting is the primary example: it is activated by the presence of a `rate_limit:` block, has no catalog entry, and `h.resolved.Disable` is not consulted in `runRateLimit` — that is intentional, not an oversight. Operators control rate limiting by adding or removing the config block, not via the enable/disable system.

A stage that does not consult `h.resolved.Disable` is not missing a check — it may simply be a config-driven feature operating under a different activation model.

#### Observability for config-driven features

Catalog-managed protections derive their HTTP status and CWE attribution from the catalog (`StatusFor`, `CWEForProtection`). Config-driven features have no catalog entry to consult, so they carry that metadata on the `Decision` itself:

```go
Decision{Block: true, Protection: "rate-limit", Reason: "...",
    Status: http.StatusTooManyRequests, CWE: []string{"CWE-400", "CWE-770"}}
```

`Decision.Status` (when non-zero) overrides `StatusFor`; `Decision.CWE` (when non-nil) overrides `CWEForProtection`. Catalog-managed protections leave both at the zero value and the pipeline falls through to the catalog as the single source of truth — so the override path adds no overhead and no risk for the common case. The protection name itself (e.g. `"rate-limit"`) is just a string label for metrics and audit logs; it does not need to exist in the catalog to be used there.

## Metrics

All metrics are registered in `internal/metrics` at startup. `prometheus/client_golang` with the default registerer. The `/metrics` endpoint is served by Caddy's `metrics` handler, merged with the default Go process metrics.

| Metric | Type | Labels | Where incremented |
|---|---|---|---|
| `waf_build_info` | Gauge (always 1) | `version`, `go_version`, `crs_version` | startup |
| `waf_requests_total` | Counter | `route`, `action` (`blocked`/`detected`/`allowed`) | pipeline tail, once per request |
| `waf_requests_blocked_total` | Counter | `route`, `protection` (sub-protection) | blocking mode only, once per blocked request, labelled by the protection that halted the pipeline |
| `waf_detected_threats_total` | Counter | `route`, `protection` (sub-protection) | both modes, once per matched protection — counts threats, not requests; sum may exceed `waf_requests_total{action=~"blocked\|detected"}` |
| `waf_anomaly_score_histogram` | Histogram | `route` | crs pkg after evaluation |
| `waf_openapi_validation_total` | Counter | `route`, `result` | openapi pkg |
| `waf_request_duration_overhead_seconds` | Histogram | `route` | pipeline (start − end minus proxy time) |
| `waf_security_headers_injected_total` | Counter | `route`, `header` | headers pkg |
| `waf_evaluation_timeout_total` | Counter | `route` | crs pkg when deadline exceeded |
| `waf_body_spooled_total` | Counter | `route` | reserved for disk spooling, which is not wired (`SpoolBody` is unused); never increments today |
| `waf_body_inspection_skipped_total` | Counter | `route` | pipeline when the body could not be read and the request was rejected with 400 (the name predates the fix, when such requests were forwarded uninspected) |
| `waf_response_inspection_skipped_total` | Counter | `route`, `reason` (`overflow`/`encoded`/`not_inspectable`) | response phase, when a response is not fully inspected (see Response inspection above) |
| `waf_decompression_rejected_total` | Counter | `route` | request pkg when ratio exceeded |
| `waf_config_reload_total` | Counter | `result` | SIGHUP handler |
| `waf_config_reload_timestamp_seconds` | Gauge | none | SIGHUP handler |
| `waf_crs_rules_loaded_total` | Gauge | none | crs pkg startup |
| `waf_mode_info` | Gauge (always 1) | `route`, `mode` | route registry, on startup and reload |
| `waf_requests_in_flight` | Gauge | none | pipeline entry/exit, including panic recovery |
| `waf_upstream_errors_total` | Counter | `route`, `kind` (`timeout`/`connection_refused`/`5xx`/`other`) | response phase, on proxy-side failures |

Labels for `waf_requests_blocked_total` and `waf_detected_threats_total` always use the **sub-protection** name. Categories are not used as label values to avoid double-counting.

`waf_requests_blocked_total` and `waf_detected_threats_total` are deliberately separate metrics with different cardinality semantics:

- `waf_requests_blocked_total` is a per-request counter. It is bumped only in blocking mode, exactly once per blocked request, with the `protection` label set to whichever sub-protection halted the pipeline. Summing it gives the number of blocked requests.
- `waf_detected_threats_total` is a per-match counter that fires in both modes. A single request that matches three protections bumps three different label values once each, regardless of whether the request was blocked or merely detected. Summing it gives the number of threats observed, which is ≥ the number of requests with at least one match.

For a per-request count of mode-aware request volume, query `waf_requests_total{action=~"blocked|detected|allowed"}`. Do not sum `waf_detected_threats_total` across the `protection` label and treat the result as a request count.

## Audit log

One audit document per blocked or detected request is written to stdout. Stdout emission is unconditional — there is no off switch and no per-route override. The wire schema is selectable via `audit_log.format` and is process-wide:

| `audit_log.format` | Wire schema |
|---|---|
| `ocsf` (default) | OCSF v1.2.0 — Open Cybersecurity Schema Framework, HTTP Activity event class (`class_uid: 4002`) |
| `ecs` | ECS 8.x — Elastic Common Schema |

These are mutually exclusive per document; a JSON document cannot validate against both schemas simultaneously. The choice is recorded once at startup and applies to every audit line for the lifetime of the process.

The internal representation is a neutral struct (`internal/audit.Event`); formatters render it. New schemas (e.g. CEF in Phase D) plug in as additional formatters without changing the call sites.

OCSF example (blocked SQL injection):

```json
{
  "class_uid": 4002,
  "class_name": "HTTP Activity",
  "category_uid": 4,
  "category_name": "Network Activity",
  "activity_id": 6,
  "type_uid": 400206,
  "severity_id": 4,
  "time": 1768378331482,
  "disposition": "Blocked",
  "disposition_id": 2,
  "status": "Failure",
  "status_code": 403,
  "risk_score": 15,
  "http_request": {"http_method": "POST", "url": {"path": "/v1/users", "url_string": "https://api.example.com/v1/users", "hostname": "api.example.com"}, "uid": "01HX4Y..."},
  "src_endpoint": {"ip": "203.0.113.7", "port": 54321},
  "metadata": {"version": "1.2.0", "product": {"name": "barbacana", "vendor_name": "barbacana"}, "route_id": "public-api", "trace_id": "<32 hex>", "span_id": "<16 hex>"},
  "attacks": [{"name": "sql-injection-auth-bypass", "category": "sql-injection", "classification": [{"taxonomy": "CWE", "category": "CWE-89", "category_id": "CWE-89"}]}],
  "firewall_rule": {"uid": "942100", "match_details": ["942100", "942110"], "category": "sql-injection-auth-bypass"},
  "barbacana": {"matched_protections": ["sql-injection-auth-bypass"], "matched_rules": ["942100", "942110"], "cwe": ["CWE-89"]}
}
```

ECS example (same event):

```json
{
  "@timestamp": "2026-04-14T10:32:11.482000000Z",
  "ecs": {"version": "8.11.0"},
  "event": {"kind": "alert", "category": ["intrusion_detection"], "action": "block", "outcome": "failure", "dataset": "barbacana.audit", "module": "barbacana"},
  "rule": {"ruleset": "owasp-crs", "name": "sql-injection-auth-bypass", "category": "sql-injection-auth-bypass", "id": "942100", "reference": ["942100", "942110"]},
  "vulnerability": {"classification": ["CWE-89"]},
  "client": {"ip": "203.0.113.7", "address": "203.0.113.7", "port": 54321},
  "url": {"path": "/v1/users", "full": "https://api.example.com/v1/users", "domain": "api.example.com"},
  "http": {"request": {"method": "POST"}, "response": {"status_code": 403}},
  "user_agent": {"original": "..."},
  "risk": {"static_score": 15},
  "labels": {"request_id": "01HX4Y...", "route_id": "public-api"},
  "trace": {"id": "<32 hex>"},
  "span": {"id": "<16 hex>"},
  "barbacana": {"matched_protections": ["sql-injection-auth-bypass"], "matched_rules": ["942100", "942110"], "cwe": ["CWE-89"]}
}
```

Trace correlation:
- OCSF carries trace IDs in the `metadata` object (`metadata.trace_id`, `metadata.span_id`).
- ECS uses native top-level `trace.id` and `span.id` fields.
- Both are read from the active span context at emission time. Tracing-disabled paths leave the fields absent — neither formatter emits the keys with empty values.

A request refused before the upstream hop is audited at the moment a stage halts the pipeline; the fields aggregate every match accumulated up to that point — including any non-blocking sub-threshold matches CRS produced in the same `Evaluate` call. A request that reaches the upstream is audited once after the response phase (`detected`, or `blocked` when the response phase replaced the response) and aggregates everything matched across request and response. A clean request writes no entry.

Notes:
- One audit document per request, never one per protection. The internal collector deduplicates protections and CWEs.
- `route_id` is the route's ID from config. Both formats expose it (OCSF as `metadata.route_id`; ECS via `labels.route_id`).
- CRS rule IDs are emitted under `firewall_rule.uid` (OCSF) and `rule.id`/`rule.reference` (ECS) for SIEM correlation. They never appear in client error responses.
- Output is direct `os.Stdout` writes, not `slog`. The audit format is independent of the application slog handler so a text-format slog deployment still gets JSON-shaped audit lines.
- Sinks (Phase D) layer on top of stdout — they never replace it. Removing or breaking all sinks must not stop stdout emission.
- **Vendor namespace (`barbacana.*`)**: in addition to the schema-mapped representations, both formats emit a flat `barbacana` object carrying `matched_protections`, `matched_rules`, and `cwe` verbatim. This is a vendor extension — OCSF and ECS both permit additional top-level attributes outside the standard schema — so jq paths like `.barbacana.matched_protections` work identically on either format. The schema-standard fields remain the source of truth for SIEM dashboards.
- **Breaking change in this release**: the previous flat `matched_protections` JSON shape has been removed from the document root. Operators migrating dashboards and detection rules can either map to the OCSF/ECS counterparts per the table above or read the `barbacana.*` namespace, which preserves the original field names.

## Tracing

Distributed tracing is opt-in. With the `tracing` block absent or `enabled: false`, no exporter is created and the OTel global TracerProvider stays as the no-op — Barbacana running without an OTel collector configured makes zero network calls for tracing.

When enabled (`internal/observability.Setup`):

- A `sdktrace.TracerProvider` is built with an OTLP exporter (gRPC by default, HTTP optional via `tracing.protocol: http`).
- The provider is installed as the OTel global with `otel.SetTracerProvider`. Caddy's bundled `http.handlers.tracing` module owns its own private TracerProvider with no injection hook, so the metrics-style per-context-registry bridge is not available for traces — Caddy's tracing module is intentionally unused here. Running both would double-export every span.
- The composite text-map propagator is installed with W3C TraceContext + Baggage, both directions.
- Resource attributes come from `resource.New` with `WithFromEnv()` and `WithProcess()` so `OTEL_*` env vars override YAML defaults. `service.name`, `service.version`, `service.namespace` are populated from `internal/version` when YAML leaves them empty.

Per-request span model:

| Span | Where | Attributes |
|---|---|---|
| `barbacana.evaluate` (parent, kind=server) | top of `pipeline/Handler.ServeHTTP` | `http.request.method`, `url.path`, `server.address`, plus `waf.action`/`waf.protection` on block, `waf.protections` (slice) on detect-only |
| `waf.evaluate` (child) | wraps the rule-engine evaluation | `waf.score` (final anomaly score), `waf.action` on block |

Span and attribute names are deliberately engine-agnostic. The "CRS is wrapped" principle (CLAUDE.md, principles.md §6) extends to telemetry: span names like `coraza.*` or attributes like `waf.paranoia_level` would leak the engine's vocabulary into dashboards and break consumers if the engine is ever swapped. Rule IDs are the one exception — they appear under `waf.rule.id` per the same SIEM-correlation carve-out the audit log uses.

Per-rule matches inside one rule-engine evaluation are emitted as **span events**, not child spans. A single evaluation can fire 5–50 rules per request; each as its own span explodes trace cardinality. Each event carries `waf.rule.id` and `waf.rule.category`.

Trace context propagation to upstream:
- The handler extracts the incoming `traceparent`/`tracestate` from `r.Header` via the global propagator, opens the parent span, and re-injects the active context back into `r.Header` before calling the next handler.
- Caddy's `reverse_proxy` forwards `r.Header` as-is, so the upstream sees a continued trace context with the WAF span as parent. No transport wrapping is needed for header propagation.

Lifecycle:
- `cmd/serve.go` calls `observability.Setup` once at startup and `Provider.Shutdown` from a deferred function. Tracing is restart-only: a reload that changes the `tracing` block fails (see Reload semantics), so the provider is never re-initialised while the process runs. Shutdown drains in a fresh context (the parent may already be cancelled by the signal that triggered shutdown), with a 5s timeout.
- Repeated `Setup` calls drain the previous Provider synchronously, so a second call (for example in tests) does not leak exporter goroutines.

Out of scope here: OTel metrics export via OTLP. The metrics path is Prometheus scrape on `/metrics`; doing both creates a double-counting risk.

## Reload semantics

`SIGHUP` triggers a config re-read. The file is parsed, validated, and compiled to Caddy JSON. If any step fails, the running config is unchanged and the failure is logged + counted in `waf_config_reload_total{result="error"}`. If all steps succeed, `caddy.Load` is called with the new JSON and Caddy performs a zero-downtime swap.

`metrics_port`, `health_port`, the whole `tracing` block and `audit_log.format` are **restart-only**: those listeners, the tracing provider and the audit formatter are created once at startup. Before anything is touched, a reload compares them with the running values; if any differ, the whole reload fails, nothing changes, and the error names the fields that need a restart.

The protection registry is **not** rebuilt on reload — only routes change. Adding a new protection requires a binary upgrade, not a config reload.

## What lives outside this pipeline

- **TLS certificate storage**: managed by Caddy at `data_dir` (default `/data/barbacana`). Certificates for all hostnames are stored in a single directory alongside ACME account keys and OCSP staples. Container deployments must mount this path as a persistent volume; otherwise every restart re-issues certificates and quickly hits Let's Encrypt rate limits. In Mode 3 the directory is unused at runtime but still defaulted so switching to auto-TLS only requires a config change, not a volume change.
- **HTTP/3**: Caddy native. In the auto-TLS modes (1 and 2) the compiled server leaves Caddy's protocol list alone, so HTTP/1.1, HTTP/2 and HTTP/3 are served and cleartext HTTP/2 is off. In plain-HTTP mode (3) the list is set to HTTP/1.1, HTTP/2 and cleartext HTTP/2 (`h1`, `h2`, `h2c`), which turns HTTP/3 off. The `http2_*` limits in `global.protocol` are deprecated and not applied: Caddy has no server setting for them.
- **Health endpoints**: served by a standalone `net/http` server on `health_port`, **only when `health_port > 0`**. Defaults to `0` (disabled) per principle 10. When disabled, no listener is opened and a startup info log records the fact.
- **Metrics endpoint**: served by a standalone `net/http` server on `metrics_port`, **only when `metrics_port > 0`**. Defaults to `0` (disabled). Prometheus metric *registration* happens unconditionally at startup so every protection handler can safely increment its counters — only the `/metrics` HTTP listener is gated on the port. This keeps protection call sites free of nil-checks; counters simply accumulate in memory with no observer when the port is `0`.
