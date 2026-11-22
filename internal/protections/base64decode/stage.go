package base64decode

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/barbacana-waf/barbacana/internal/protections"
)

// Canonical leaf names. These must match the catalog entries exactly —
// see internal/protections/catalog_data_base64.go.
const (
	LeafPath  = "base64-decoding-path"
	LeafQuery = "base64-decoding-parameters"
	LeafBody  = "base64-decoding-body"
	LeafFlood = "base64-decoding-flood"
)

// maxDecodedValues is the per-request cap on successful printable
// decodes across all surfaces. Hardcoded for v0.5 — see the plan
// §2.7 for why this is not user-configurable.
const maxDecodedValues = 50

// maxDecodedValuesFloodOff is the cap when base64-decoding-flood is disabled.
// The operator has said that many values are legitimate on the route, so the
// stage keeps decoding well past maxDecodedValues, but the number of synthetic
// arguments handed to CRS stays bounded. Reaching it is logged, not blocked.
const maxDecodedValuesFloodOff = 1000

// Stage is the per-route base64-decoding stage. It populates the
// pipeline's InspectionArgs with synthetic ARGS for any base64-encoded
// values found in the path, query, or body, and emits a blocking
// decision when a request crosses the flood threshold.
//
// The stage never modifies the request — all output flows through the
// context-scoped InspectionArgs.
type Stage struct {
	disabled map[string]bool
}

// New returns a Stage configured against the route's resolved disable
// set. The disable map is read at request time to gate per-surface
// scanning, so all four leaves can be tuned independently.
func New(disabled map[string]bool) *Stage {
	return &Stage{disabled: disabled}
}

// Evaluate scans the request and writes any decoded values to the
// InspectionArgs attached to ctx. Returns a blocking decision if the
// flood threshold is exceeded; otherwise Allow().
func (s *Stage) Evaluate(ctx context.Context, r *http.Request, body []byte) protections.Decision {
	ia := protections.DecodedArgsFromContext(ctx)
	if ia == nil {
		// No pipeline wiring (unit-test harness without the surrounding
		// handler). Nothing to populate.
		return protections.Allow()
	}

	floodEnabled := !protections.IsDisabled(LeafFlood, s.disabled)
	limit := maxDecodedValues
	if !floodEnabled {
		limit = maxDecodedValuesFloodOff
	}
	b := newBudget(limit, floodEnabled)

	if !protections.IsDisabled(LeafPath, s.disabled) {
		path := pathToScan(ctx, r)
		scanPath(path, ia, b)
	}
	if !protections.IsDisabled(LeafQuery, s.disabled) {
		scanQuery(rawQueryToScan(ctx, r), ia, b)
	}
	if !protections.IsDisabled(LeafBody, s.disabled) {
		// A JSON body is scanned by the strings it holds, so that escaped
		// characters are not hidden from the scan; anything else, and a
		// body that is not valid JSON, by its bytes.
		ct := r.Header.Get("Content-Type")
		if protections.ClassifyMediaType(ct) != protections.MediaJSON || !scanJSONBody(body, ia, b) {
			idx := 0
			if base, err := protections.MediaType(ct); err == nil && base == "application/x-www-form-urlencoded" {
				// A form encoder writes the +, / and = of a base64 value as
				// %2B, %2F and %3D, which cut the run in the raw bytes. Scan
				// the values the upstream will read first.
				scanFormBody(body, ia, b, &idx)
			}
			scanRuns(body, ia, b, &idx)
		}
	}

	if b.tripped() {
		return protections.Block(LeafFlood, "request contains too many base64-decodable values")
	}
	if b.exceeded() {
		// Flood leaf disabled: nothing blocks, so say that part of the
		// request was not decoded instead of dropping it silently.
		slog.WarnContext(ctx, "base64 decoding stopped at the per-request cap; the remaining values were not decoded for inspection",
			"protection", LeafFlood, "cap", limit)
	}
	return protections.Allow()
}

// pathToScan returns the normalized inspection path when the pipeline
// wired one in, falling back to r.URL.Path for unit-test callers.
func pathToScan(ctx context.Context, r *http.Request) string {
	if ip, ok := protections.InspectionPathFromContext(ctx); ok {
		return ip.Path
	}
	return r.URL.Path
}

// rawQueryToScan returns the normalized inspection raw query when the
// pipeline wired one in, falling back to r.URL.RawQuery.
func rawQueryToScan(ctx context.Context, r *http.Request) string {
	if ip, ok := protections.InspectionPathFromContext(ctx); ok {
		return ip.RawQuery
	}
	return r.URL.RawQuery
}

// budget tracks successful-decode count against the per-request cap. The cap
// always bounds the work: once it is reached consume() returns false and the
// per-surface scanners stop walking. enabled (the flood leaf) decides only
// whether that is reported as a block.
type budget struct {
	max     int
	count   int
	enabled bool
	trip    bool
	// A form body is scanned twice, parsed and raw. recording is on during
	// the parsed pass, which notes what it emitted in seen; the raw pass then
	// skips those values, so one value is not counted twice. Repeats within
	// a pass still count.
	recording bool
	seen      map[string]bool
}

// fresh reports whether a decoded body value should be emitted.
func (b *budget) fresh(decoded string) bool {
	if b.recording {
		if b.seen == nil {
			b.seen = map[string]bool{}
		}
		b.seen[decoded] = true
		return true
	}
	return !b.seen[decoded]
}

func newBudget(max int, enabled bool) *budget {
	return &budget{max: max, enabled: enabled}
}

// consume records one successful decode and returns true if the caller
// may emit it. When the budget is exhausted (count would exceed max),
// consume returns false and trips the budget.
func (b *budget) consume() bool {
	if b.count >= b.max {
		b.trip = true
		return false
	}
	b.count++
	return true
}

// exceeded reports whether the budget has tripped. Per-surface scanners
// check this between iterations so a tripped budget halts the walk
// without further work.
func (b *budget) exceeded() bool { return b.trip }

// tripped reports whether the budget tripped during this evaluation —
// the signal the stage uses to emit the flood decision, which only applies
// while the flood leaf is enabled.
func (b *budget) tripped() bool { return b.trip && b.enabled }
