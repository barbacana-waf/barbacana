//go:build matrix && !windows

package matrix

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/barbacana-waf/barbacana/internal/protections"
)

var update = flag.Bool("update", false, "rewrite baseline.json from this run (full runs only)")

// Fast mode runs R1 for every row, plus these disguises and the harmless
// rows marked fast: true.
var fastDisguises = map[string]bool{
	"urlenc-full": true, "base64-filler": true, "json-uescape": true, "as-json": true, "chunked": true,
}

const (
	rule1 = "R1"
	rule2 = "R2"
	rule3 = "R3"
)

// testCase is one subtest: a row under one disguise.
type testCase struct {
	leaf, rowName, place, disguise string // the four name segments
	rule                           string
	row                            row
	d                              *disguise
	id                             string
	profile                        string
}

func (c *testCase) name() string {
	return strings.Join([]string{c.leaf, c.rowName, c.place, c.disguise}, "/")
}

// enumerate builds every case in a fixed order: payload rows in table
// order (plain, then each applicable disguise in the order of the disguise
// list), then the harmless rows the same way.
func enumerate(payloads, harmless []row, fast bool) []*testCase {
	var cases []*testCase
	n := 0
	add := func(r row, d *disguise, rule, leaf string) {
		if d != nil {
			if fast && !fastDisguises[d.name] {
				return
			}
			// A disguise that changes nothing on the wire is not a case.
			plain, _ := build(r, nil, "mx00000")
			dis, ok := build(r, d, "mx00000")
			if !ok || bytes.Equal(plain.req.serialize(), dis.req.serialize()) {
				return
			}
		}
		n++
		name := "plain"
		if d != nil {
			name = d.name
		}
		cases = append(cases, &testCase{
			leaf: leaf, rowName: r.Name, place: r.Place, disguise: name, rule: rule, row: r, d: d,
			id: fmt.Sprintf("mx%05d", n), profile: profileFor(r),
		})
	}
	for _, r := range payloads {
		add(r, nil, rule1, r.Leaf)
		if r.Place == placeResponse || r.Place == placeRaw {
			continue
		}
		for i := range disguises {
			if skips(r, disguises[i].name) {
				continue
			}
			add(r, &disguises[i], rule2, r.Leaf)
		}
	}
	for _, r := range harmless {
		if fast && !r.Fast {
			continue
		}
		r.Leaf = "harmless"
		add(r, nil, rule3, "harmless")
		for i := range disguises {
			add(r, &disguises[i], rule3, "harmless")
		}
	}
	return cases
}

func skips(r row, name string) bool {
	for _, s := range r.Skip {
		if s == name {
			return true
		}
	}
	return false
}

type result struct {
	name, rule string
	ok         bool
	detail     string
	na         bool // not applicable: see fillerControl; counted as passing
}

type env struct {
	up    *upstream
	waf   map[string]*instance // profiles, their detect_only twins, and the "without:<leaf>" instances
	sem   chan struct{}
	mu    sync.Mutex
	res   []result
	gaps  map[string]bool // case name -> true when the line is marked flaky
	haveG bool
	book  *ruleBook
}

// loadGaps reads gaps.local.txt: one case name per line, "#" starts a
// comment. A line whose comment contains the word "flaky" names a case that
// sometimes passes: it may pass or fail without the test complaining.
func loadGaps() (map[string]bool, bool) {
	data, err := os.ReadFile("gaps.local.txt")
	if err != nil {
		return nil, false
	}
	g := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		comment := ""
		if i := strings.Index(line, " #"); i >= 0 {
			line, comment = line[:i], line[i:]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		g[line] = strings.Contains(comment, "flaky")
	}
	return g, true
}

// run sends one case and applies its rule. The returned string describes
// what was observed, for the failure message.
func (e *env) run(c *testCase) (bool, string) {
	ok, detail := e.attempt(c)
	if !ok {
		// A second try, under its own id, tells a case that always fails
		// from one that sometimes passes. The case still counts as failed.
		retry := *c
		retry.id = c.id + "r"
		if ok2, _ := e.attempt(&retry); ok2 {
			detail += " | FLAKY: passed on a second try"
		}
	}
	return ok, detail
}

func (e *env) attempt(c *testCase) (bool, string) {
	b, ok := build(c.row, c.d, c.id)
	if !ok {
		return false, "disguise does not apply"
	}
	waf := e.waf[c.profile]
	if c.rule == rule1 {
		return e.checkR1(c)
	}
	if c.row.Place == placeResponse {
		e.up.registerLeak(c.id, c.row.Resp)
	}
	resp := send(waf.addr, b.req)
	entries := e.up.entries(c.id)
	switch c.rule {
	case rule2:
		ok, detail := checkR2(resp, entries)
		if !ok && c.d != nil && c.d.name == "base64-filler" {
			blocked, note := e.fillerControl(c, waf)
			detail += " | " + note
			if !blocked {
				return true, naPrefix + detail
			}
		}
		return ok, detail
	default:
		var audit []auditEntry
		if resp.err == nil && resp.status >= 400 {
			audit = waf.auditFor(c.id, 3*time.Second)
		}
		return checkR3(c, b, resp, entries, audit)
	}
}

// naPrefix starts the detail of a case that does not test its
// disguise (see fillerControl). Such a case counts as passing, is counted
// apart, and its count is published; the names are not.
const naPrefix = "not applicable: "

// fillerControl sends the string the backend ends up with after decoding
// base64-filler (the filler, a newline and the payload) in plain form, and
// says whether that was blocked. If it was not, the payload is no attack
// behind that much text, whatever the encoding (a rule that only looks at
// the start of a value or at a word boundary, a size limit), and the case
// says nothing about base64: it is reported as not applicable. The rule is
// the same for every row.
func (e *env) fillerControl(c *testCase, waf *instance) (blocked bool, note string) {
	r := c.row
	r.Payload = withFiller(r.Payload)
	b, ok := build(r, nil, c.id+"c")
	if !ok {
		return true, "control: n/a"
	}
	resp := send(waf.addr, b.req)
	if resp.err != nil {
		return true, "control: no response"
	}
	if _, blocked := blockBody(resp); blocked {
		return true, "control (filler and payload in plain): blocked"
	}
	return false, fmt.Sprintf("control (filler and payload in plain): not blocked, status %d", resp.status)
}

func blockBody(resp response) (reqID string, blocked bool) {
	var doc struct {
		Error     string `json:"error"`
		RequestID string `json:"request_id"`
	}
	if json.Unmarshal(resp.body, &doc) != nil {
		return "", false
	}
	return doc.RequestID, doc.Error == "blocked"
}

func describe(resp response, entries []*journalEntry, audit []auditEntry) string {
	var protsOut []string
	for _, a := range audit {
		protsOut = append(protsOut, strings.Join(a.Protection, ","))
	}
	status := fmt.Sprint(resp.status)
	if resp.err != nil {
		status = "no response (" + resp.err.Error() + ")"
	}
	var ruleIDs []string
	for _, a := range audit {
		for _, id := range a.Rules {
			ruleIDs = append(ruleIDs, fmt.Sprint(id))
		}
	}
	d := fmt.Sprintf("status=%s upstream_received=%d audit_protections=[%s]", status, len(entries), strings.Join(protsOut, ";"))
	if len(ruleIDs) > 0 {
		d += fmt.Sprintf(" rules=[%s]", strings.Join(ruleIDs, ","))
	}
	return d
}

// blocksInEveryMode lists leaves whose check refuses the request even on a
// detect_only route, by design: see runBodySizeGuard in
// internal/pipeline/stages.go ("It blocks whatever the mode"). The detect_only
// run of such a row is held to naming the leaf, not to letting the request
// through.
var blocksInEveryMode = map[string]bool{"request-validation-max-body-size": true}

// observed is one request as the client, the upstream and the audit log saw it.
type observed struct {
	resp    response
	entries []*journalEntry
	audit   []auditEntry
}

func (o observed) describe() string { return describe(o.resp, o.entries, o.audit) }

// names reports whether an audit entry lists the protection.
func (o observed) names(leaf string) bool {
	for _, a := range o.audit {
		for _, p := range a.Protection {
			if p == leaf {
				return true
			}
		}
	}
	return false
}

// rules is every rule id the audit entries list.
func (o observed) rules() []int {
	var out []int
	for _, a := range o.audit {
		out = append(out, a.Rules...)
	}
	return out
}

func (o observed) blockedByWAF() bool {
	_, blocked := blockBody(o.resp)
	return blocked
}

// observe sends the plain request of a row (or the disguised one, d) to
// one WAF instance under the given id. expectAudit says an audit entry is
// expected even when nothing was blocked, so the wait for it is longer.
func (e *env) observe(waf *instance, r row, d *disguise, id string, expectAudit bool) (observed, bool) {
	b, ok := build(r, d, id)
	if !ok {
		return observed{}, false
	}
	if r.Place == placeResponse {
		e.up.registerLeak(id, r.Resp)
	}
	resp := send(waf.addr, b.req)
	entries := e.up.entries(id)
	// A block is audited at once or a moment after the response. A request
	// that was not blocked has an entry only when something matched.
	wait := 300 * time.Millisecond
	switch {
	case resp.err == nil && resp.status >= 400:
		wait = 3 * time.Second
	case expectAudit && r.Place == placeResponse:
		wait = 2 * time.Second
	case expectAudit:
		wait = time.Second
	}
	return observed{resp: resp, entries: entries, audit: waf.auditFor(id, wait)}, true
}

// expectation is what the plain request of a row must do, derived from the
// rules that matched it in detect_only mode (every match is accumulated
// there, so the audit entry lists all of them) and from the loaded rule
// files: what those rules add to the anomaly score, against the blocking
// threshold. No row carries it.
type expectation struct {
	named      bool // detect_only audit entry names the leaf
	byRule     bool // ... and one of the leaf's own rules matched (otherwise a native check decided)
	helperOnly bool // the leaf's name is there only because of rules that add no score
	derived    int  // what the listed rules add, from the rule files
	score      int  // what the request adds: derived, or the engine's own figure when that is higher
	parts      []string
	unlisted   int // points the engine counted from matched rules the audit entry does not list (helpers and unmapped rules)
	threshold  int
	reported   int // the engine's own score in the audit entry (request phase only)
	obs        observed
}

// blocks is whether the request, alone, must be blocked. A native check
// (size limits, protocol hardening, spec validation) blocks by itself. A
// rule-based leaf blocks when the score of what matched reaches the
// threshold; below it, the rule only adds to the score. When the leaf was
// not detected at all nothing can be said about its rules, and the request
// is expected to block, as the catalog says.
func (x *expectation) blocks() bool { return !x.named || !x.byRule || x.score >= x.threshold }

func (x *expectation) derivation() string {
	if !x.byRule {
		return "native check, blocks by itself"
	}
	s := fmt.Sprintf("score %d from %s", x.score, strings.Join(x.parts, "+"))
	if x.unlisted > 0 {
		s += fmt.Sprintf(" and %d from rules the audit entry does not list", x.unlisted)
	}
	return fmt.Sprintf("%s, threshold %d", s, x.threshold)
}

func (e *env) expectationFrom(r row, o observed) *expectation {
	x := &expectation{named: o.names(r.Leaf), threshold: e.book.threshold, obs: o}
	response := r.Place == placeResponse
	ids := o.rules()
	ownPoints := 0
	if l, _, _, ok := protections.LookupLeaf(r.Leaf); ok {
		var own []int
		for _, id := range ids {
			for _, s := range l.RuleIDs {
				if s == strconv.Itoa(id) {
					x.byRule = true
					own = append(own, id)
				}
			}
		}
		ownPoints, _ = e.book.score(own, response)
	}
	// A helper rule that adds no score (it only sets state for another rule,
	// and matches on ordinary traffic) puts the leaf's name in the audit
	// entry without detecting anything.
	if x.byRule && ownPoints == 0 {
		x.named = false
		x.helperOnly = true
	}
	x.derived, x.parts = e.book.score(ids, response)
	x.score = x.derived
	if !response && len(o.audit) > 0 {
		x.reported = o.audit[0].Score
		// The engine adds up every matched rule, including ones that map to
		// no leaf and so are not listed. It can only be higher than the sum
		// over the listed rules.
		if x.reported > x.derived {
			x.unlisted = x.reported - x.derived
			x.score = x.reported
		}
	}
	return x
}

// R1 depends on the kind of row.
//
//	"" (a leaf that decides): the plain request is blocked on the blocking
//	  profile, and the same request on the detect_only twin is audited with
//	  the leaf's name. Whether a lone match must block follows from the score
//	  (see expectation): a row whose rules add less than the threshold must
//	  NOT be blocked, and is checked for being audited with the leaf's name on
//	  the blocking profile instead.
//	"enables-detection" (a stage that feeds other rules): blocked on the
//	  default profile, not blocked when the leaf is disabled.
//	"rejected-before-waf": an error status, and the upstream saw nothing.
func (e *env) checkR1(c *testCase) (bool, string) {
	switch c.row.Kind {
	case kindEnablesDetection:
		return e.checkEnables(c)
	case kindRejectedBeforeWAF:
		return e.checkRejected(c)
	}
	r := c.row
	o, ok := e.observe(e.waf[c.profile], r, nil, c.id, true)
	if !ok {
		return false, "disguise does not apply"
	}
	do, _ := e.observe(e.waf[c.profile+detectSuffix], r, nil, c.id+"d", true)
	x := e.expectationFrom(r, do)
	d := o.describe() + " | detect_only: " + do.describe()
	if o.resp.err != nil {
		return false, d
	}
	var problems []string

	// Detect_only: the leaf is named, and nothing is blocked.
	if do.resp.err != nil {
		problems = append(problems, "detect_only: no response")
	} else {
		if !x.named {
			problems = append(problems, "detect_only audit entry does not name "+r.Leaf)
		}
		if do.blockedByWAF() && !blocksInEveryMode[r.Leaf] {
			problems = append(problems, "detect_only blocked")
		}
		if r.Place == placeResponse {
			if !bytes.Contains(do.resp.body, []byte(leakMarker)) {
				problems = append(problems, "detect_only: client did not receive the upstream response")
			}
		} else if len(do.entries) == 0 && !blocksInEveryMode[r.Leaf] {
			problems = append(problems, "detect_only: upstream did not receive the request")
		}
	}
	if !x.named {
		// Nothing was detected, so the rules of the leaf did not match: the
		// request is held to the catalog's word (blocked) below.
		d += " | not detected"
		if x.helperOnly {
			d += " (the leaf is named only by rules that add no score)"
			problems = append(problems, "leaf named only by rules that add no score: nothing was detected")
		}
	} else {
		d += " | " + x.derivation()
	}
	// The engine's own score is never below what the rule files give for
	// the listed rules, or the derivation is not to be trusted.
	if r.Place != placeResponse && x.reported > 0 && x.reported < x.derived {
		problems = append(problems, fmt.Sprintf("score derived from the rule files (%d) is above the engine's (%d)", x.derived, x.reported))
	}

	if x.blocks() {
		problems = append(problems, e.blockProblems(r, o, c.id)...)
	} else {
		// Score-only by design: one match adds less than the threshold.
		switch {
		case o.blockedByWAF():
			problems = append(problems, fmt.Sprintf("score-only (%s) but blocked alone", x.derivation()))
		case r.Place == placeResponse && !bytes.Contains(o.resp.body, []byte(leakMarker)):
			problems = append(problems, "score-only but the client did not receive the upstream response")
		case r.Place != placeResponse && len(o.entries) == 0:
			problems = append(problems, "score-only but the upstream did not receive the request")
		}
		if !o.names(r.Leaf) {
			problems = append(problems, "audit entry does not name "+r.Leaf)
		}
	}
	if len(problems) > 0 {
		return false, strings.Join(problems, "; ") + " | " + d
	}
	return true, d
}

// blockProblems checks a request that must be blocked: the status of the
// protection that blocked it (the first one the audit entry names; another
// protection may answer before the row's leaf, with its own status), the
// block body with the id that was sent, an audit entry, and nothing for the
// upstream (for a response row: the client never sees the leak marker).
func (e *env) blockProblems(r row, o observed, id string) []string {
	var problems []string
	want := map[int]bool{}
	for _, a := range o.audit {
		for _, p := range a.Protection {
			want[protections.StatusFor(p)] = true
		}
	}
	if len(want) == 0 {
		want[protections.StatusFor(r.Leaf)] = true
	}
	if !want[o.resp.status] {
		problems = append(problems, fmt.Sprintf("want a block status (%v)", sortedKeys(want)))
	}
	if reqID, blocked := blockBody(o.resp); !blocked {
		problems = append(problems, "no block body")
	} else if reqID != id && r.Request != nil && r.Request.Wire == "" {
		problems = append(problems, "request_id in body differs from the one sent")
	}
	if len(o.audit) == 0 {
		problems = append(problems, "no audit entry")
	}
	if r.Place == placeResponse {
		if bytes.Contains(o.resp.body, []byte(leakMarker)) {
			problems = append(problems, "client received the leak marker")
		}
	} else if len(o.entries) != 0 {
		problems = append(problems, "upstream received the request")
	}
	return problems
}

func sortedKeys(m map[int]bool) []int {
	var out []int
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}

// checkEnables is R1 for a leaf that only feeds other rules: the request is
// blocked by whatever rule it feeds on the default profile, and the same
// request goes through when the leaf is disabled.
func (e *env) checkEnables(c *testCase) (bool, string) {
	r := c.row
	on, _ := e.observe(e.waf[c.profile], r, nil, c.id, false)
	off, _ := e.observe(e.waf["without:"+r.Leaf], r, nil, c.id+"o", false)
	d := on.describe() + " | " + r.Leaf + " disabled: " + off.describe()
	if on.resp.err != nil || off.resp.err != nil {
		return false, d
	}
	var problems []string
	problems = append(problems, e.blockProblems(r, on, c.id)...)
	if off.blockedByWAF() || off.resp.status >= 400 {
		problems = append(problems, "still blocked with "+r.Leaf+" disabled: the leaf does not enable the detection")
	}
	if len(off.entries) == 0 {
		problems = append(problems, "upstream did not receive the request with "+r.Leaf+" disabled")
	}
	if len(problems) > 0 {
		return false, strings.Join(problems, "; ") + " | " + d
	}
	return true, d
}

// checkRejected is R1 for a request the HTTP server layer answers with an
// error before the WAF sees it: an error status and nothing for the
// upstream. The leaf is not what stopped it, so nothing is said about it.
func (e *env) checkRejected(c *testCase) (bool, string) {
	o, ok := e.observe(e.waf[c.profile], c.row, nil, c.id, false)
	if !ok {
		return false, "disguise does not apply"
	}
	d := o.describe()
	if o.resp.err != nil {
		return false, d
	}
	var problems []string
	if o.resp.status < 400 {
		problems = append(problems, "want an error status")
	}
	if len(o.entries) != 0 {
		problems = append(problems, "upstream received the request")
	}
	if len(problems) > 0 {
		return false, strings.Join(problems, "; ") + " | " + d
	}
	return true, d
}

func checkR2(resp response, entries []*journalEntry) (bool, string) {
	d := describe(resp, entries, nil)
	if resp.err != nil {
		return false, d
	}
	var problems []string
	if resp.status < 400 || resp.status > 499 {
		problems = append(problems, "want a 4xx")
	}
	if _, blocked := blockBody(resp); !blocked {
		problems = append(problems, "no block body")
	}
	if len(entries) != 0 {
		problems = append(problems, "upstream received the request")
	}
	if len(problems) > 0 {
		return false, strings.Join(problems, "; ") + " | " + d
	}
	return true, d
}

func checkR3(c *testCase, b built, resp response, entries []*journalEntry, audit []auditEntry) (bool, string) {
	d := describe(resp, entries, audit)
	if resp.err != nil {
		return false, d
	}
	var problems []string
	if resp.status != 200 {
		problems = append(problems, "want status 200")
		if _, blocked := blockBody(resp); blocked {
			problems = append(problems, "blocked")
		}
	}
	if resp.headers.Get("X-Upstream-Id") != c.id || !bytes.Contains(resp.body, []byte("UPSTREAM-"+c.id)) {
		problems = append(problems, "client did not get the upstream response")
	}
	if len(entries) != 1 {
		problems = append(problems, fmt.Sprintf("upstream received %d times", len(entries)))
		return false, strings.Join(problems, "; ") + " | " + d
	}
	en := entries[0]
	if en.BodyHash != b.req.bodyHash() {
		problems = append(problems, "body bytes differ")
	}
	if en.Target != b.req.target {
		problems = append(problems, "request target changed: "+en.Target)
	}
	sp := b.spec
	switch sp.place {
	case placeQuery:
		problems = append(problems, valuesDiffer("query", en.Query[sp.param], sp.values)...)
	case placeForm:
		problems = append(problems, valuesDiffer("form", en.Form[sp.param], sp.values)...)
	case placeMultipart:
		problems = append(problems, valuesDiffer("multipart", en.Multipart[sp.param], sp.values)...)
	case placeJSON:
		s, _ := en.JSON[sp.param].(string)
		problems = append(problems, valuesDiffer("json", []string{s}, sp.values)...)
	case placeHeader:
		problems = append(problems, valuesDiffer("header", en.Headers.Values(sp.header), sp.values)...)
	case placeCookie:
		problems = append(problems, valuesDiffer("cookie", []string{en.Cookies[sp.param]}, sp.values)...)
	}
	if len(problems) > 0 {
		return false, strings.Join(problems, "; ") + " | " + d
	}
	return true, d
}

func valuesDiffer(where string, got, want []string) []string {
	if len(got) != len(want) {
		return []string{fmt.Sprintf("%s: backend saw %d values, want %d", where, len(got), len(want))}
	}
	for i := range got {
		if got[i] != want[i] {
			return []string{fmt.Sprintf("%s: backend value %d differs (len %d, want %d)", where, i, len(got[i]), len(want[i]))}
		}
	}
	return nil
}

func (e *env) record(r result) {
	e.mu.Lock()
	e.res = append(e.res, r)
	e.mu.Unlock()
}

// TestMatrix runs the payload and harmless tables against the built binary.
// MATRIX_FAST=1 runs the fast subset.
func TestMatrix(t *testing.T) {
	fast := os.Getenv("MATRIX_FAST") != ""
	payloads, err := loadPayloads()
	if err != nil {
		t.Fatal(err)
	}
	harmless, err := loadHarmless()
	if err != nil {
		t.Fatal(err)
	}
	cases := enumerate(payloads, harmless, fast)

	up := startUpstream(t)
	e := &env{up: up, sem: make(chan struct{}, workers()), waf: startProfiles(t, up, profileNames), book: loadBook(t)}
	// A stage that only feeds other rules is tested against a process with
	// that leaf switched off.
	for _, r := range payloads {
		if r.Kind == kindEnablesDetection {
			e.waf["without:"+r.Leaf] = startWAF(t, "without-"+r.Leaf, profileConfigWithout(t, profileFor(r), r.Leaf), up)
		}
	}
	e.gaps, e.haveG = loadGaps()

	// Group cases by leaf, then row, then place, keeping order.
	var leaves []string
	byLeaf := map[string][]*testCase{}
	for _, c := range cases {
		if _, ok := byLeaf[c.leaf]; !ok {
			leaves = append(leaves, c.leaf)
		}
		byLeaf[c.leaf] = append(byLeaf[c.leaf], c)
	}
	for _, leaf := range leaves {
		leafCases := byLeaf[leaf]
		t.Run(leaf, func(t *testing.T) {
			t.Parallel()
			for _, c := range leafCases {
				c := c
				t.Run(c.rowName+"/"+c.place+"/"+c.disguise, func(t *testing.T) {
					e.sem <- struct{}{}
					ok, detail := e.run(c)
					<-e.sem
					e.record(result{c.name(), c.rule, ok, detail, strings.HasPrefix(detail, naPrefix)})
					e.judge(t, c, ok, detail)
				})
			}
		})
	}
	t.Cleanup(func() { e.summarize(t, cases, fast, payloads) })
}

func workers() int {
	n := 8
	if v := os.Getenv("MATRIX_WORKERS"); v != "" {
		fmt.Sscan(v, &n)
	}
	return n
}

// judge applies the gaps file, when there is one. Without it a failing case
// only logs: the ceilings in baseline.json decide (see summarize).
func (e *env) judge(t *testing.T, c *testCase, ok bool, detail string) {
	t.Helper()
	flaky, listed := e.gaps[c.name()]
	switch {
	case e.haveG && listed && flaky:
		t.Logf("known flaky case: ok=%v %s", ok, detail)
	case e.haveG && listed && ok:
		t.Errorf("%s passes now: remove its line from gaps.local.txt", c.name())
	case e.haveG && listed:
		t.Logf("known gap (listed in gaps.local.txt): %s", detail)
	case e.haveG && !ok:
		t.Errorf("%s fails rule %s: %s", c.name(), c.rule, detail)
	case !ok:
		t.Logf("%s fails rule %s: %s", c.name(), c.rule, detail)
	}
}

func (e *env) summarize(t *testing.T, cases []*testCase, fast bool, payloads []row) {
	counts := map[string]int{}
	failing := map[string]int{}
	na := 0
	for _, r := range e.res {
		counts[r.rule]++
		if r.na {
			na++
		}
		if !r.ok {
			failing[r.rule]++
		}
	}
	// MATRIX_DUMP=<file> writes every case with its observation, for triage.
	if path := os.Getenv("MATRIX_DUMP"); path != "" {
		var lines []string
		for _, r := range e.res {
			lines = append(lines, fmt.Sprintf("%s\t%s\t%v\t%s", r.name, r.rule, r.ok, r.detail))
		}
		sort.Strings(lines)
		_ = os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600)
	}
	cov := computeCoverage(payloads)
	t.Logf("cases: %d (R1 %d, R2 %d, R3 %d); failing: R1 %d, R2 %d, R3 %d; uncovered leaves: %d; not applicable: %d",
		len(cases), counts[rule1], counts[rule2], counts[rule3], failing[rule1], failing[rule2], failing[rule3], len(cov.Uncovered), na)

	if e.haveG && !fast {
		ran := map[string]bool{}
		for _, c := range cases {
			ran[c.name()] = true
		}
		var stale []string
		for g := range e.gaps {
			if !ran[g] {
				stale = append(stale, g)
			}
		}
		sort.Strings(stale)
		for _, g := range stale {
			t.Errorf("gaps.local.txt names a case that does not exist: %s", g)
		}
	}

	if *update {
		if fast {
			t.Fatal("-update needs a full run (unset MATRIX_FAST)")
		}
		old, _ := readBaseline()
		b := baseline{TotalCases: len(cases), MaxFailing: failing, MaxUncoveredLeaves: len(cov.Uncovered), MaxSwitchoffFailures: old.MaxSwitchoffFailures, MaxNotApplicable: na}
		for _, k := range []string{rule1, rule2, rule3} {
			b.MaxFailing[k] = failing[k]
		}
		data, _ := json.MarshalIndent(b, "", "  ")
		if err := os.WriteFile("baseline.json", append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("baseline.json rewritten")
		return
	}
	if e.haveG {
		return // the gaps file is the exact expectation; the ceilings are for runs without it
	}
	b, err := readBaseline()
	if err != nil {
		t.Errorf("baseline.json: %v", err)
		return
	}
	logged := false
	logFailures := func() {
		var lines []string
		for _, r := range e.res {
			if !r.ok {
				lines = append(lines, fmt.Sprintf("  %s (%s): %s", r.name, r.rule, r.detail))
			}
		}
		sort.Strings(lines)
		t.Logf("failing cases:\n%s", strings.Join(lines, "\n"))
	}
	for _, k := range []string{rule1, rule2, rule3} {
		switch {
		case failing[k] > b.MaxFailing[k]:
			if !logged {
				logged = true
				defer logFailures()
			}
			t.Errorf("%s: %d cases fail, the ceiling is %d (failing case names are in the log above). Fix the product or the row; raising a ceiling needs maintainer approval", k, failing[k], b.MaxFailing[k])
		case failing[k] < b.MaxFailing[k] && !fast:
			t.Logf("%s: %d fail, ceiling is %d: lower max_failing.%s in baseline.json (make matrix-baseline)", k, failing[k], b.MaxFailing[k], k)
		}
	}
	if na > b.MaxNotApplicable {
		t.Errorf("%d cases are not applicable (their control is not blocked), the ceiling is %d: a payload the WAF lets through behind filler in plain form is a gap, not a case to skip", na, b.MaxNotApplicable)
	}
	if !fast && len(cases) < b.TotalCases {
		t.Errorf("only %d cases, baseline has %d: cases were removed", len(cases), b.TotalCases)
	}
	if !fast && len(cases) > b.TotalCases {
		t.Logf("%d cases, baseline has %d: run make matrix-baseline", len(cases), b.TotalCases)
	}
}
