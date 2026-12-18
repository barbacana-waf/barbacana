//go:build blackbox && !windows

package blackbox

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The upstream journal rule.
//
// The mock upstream journals every request it receives and stamps each of
// its responses with X-Mock-Journal-Id. For every request a Hurl file sends
// to the WAF, the runner then checks that what the client saw and what the
// upstream saw agree:
//
//   - The response carries X-Mock-Journal-Id: the upstream answered. The
//     journal must hold that entry, for the same method.
//   - The response does not: the WAF made it (block, 404 for an unmatched
//     route, 429, CORS preflight, ...). The upstream must not have received
//     the request. A WAF-generated success or redirect is itself a violation
//     (the WAF makes error responses and CORS preflight answers, nothing
//     else). Two exceptions to the "received nothing" part, both cases where the upstream did receive
//     it and the WAF then replaced the answer:
//     a gateway error (502, 503, 504), e.g. an upstream timeout; and a block
//     (status >= 400) of an endpoint the mock marks response_inspected,
//     where the WAF blocks the upstream's answer.
//   - Every journal entry must be accounted for by one of the above. An
//     extra entry means the WAF sent the upstream a request twice or sent
//     one nobody asked for.
//
// Requests a Hurl file sends straight to {{upstream}} are outside the rule.
// Redirects that Hurl follows count as separate requests, one per hop.
// Detect-only routes need no special case: the request is allowed, so the
// response carries the id.

// journalReviewPending lists Hurl files the journal rule is NOT applied to,
// as "scenario/file.hurl": reason. It exists so a finding can be reported
// without editing the scenario. Each entry is a bug to resolve, not a
// permanent exemption. Keep it empty.
var journalReviewPending = map[string]string{}

const journalIDResponseHeader = "X-Mock-Journal-Id"

// journalEntry mirrors the entry the mock upstream serves at /__journal.
type journalEntry struct {
	ID                uint64            `json:"id"`
	UnixNano          int64             `json:"unix_nano"`
	Method            string            `json:"method"`
	Path              string            `json:"path"`
	Query             string            `json:"query"`
	Headers           map[string]string `json:"headers"`
	BodySize          int               `json:"body_size"`
	BodySHA           string            `json:"body_sha256"`
	Status            int               `json:"status"`
	ResponseInspected bool              `json:"response_inspected"`
}

func (e journalEntry) String() string {
	q := ""
	if e.Query != "" {
		q = "?" + e.Query
	}
	return fmt.Sprintf("#%d %s %s%s (upstream answered %d, body %d bytes)", e.ID, e.Method, e.Path, q, e.Status, e.BodySize)
}

var journalClient = &http.Client{Timeout: 5 * time.Second}

// journalFetch returns every request the upstream has received since the
// last reset. Control requests are not journaled.
func journalFetch(t testing.TB) []journalEntry {
	t.Helper()
	resp, err := journalClient.Get(upstreamURL + "/__journal")
	if err != nil {
		t.Fatalf("read upstream journal: %v", err)
	}
	defer resp.Body.Close()
	var entries []journalEntry
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		t.Fatalf("decode upstream journal: %v", err)
	}
	return entries
}

// journalReset empties the upstream journal.
func journalReset(t testing.TB) {
	t.Helper()
	resp, err := journalClient.Post(upstreamURL+"/__journal/reset", "text/plain", nil)
	if err != nil {
		t.Fatalf("reset upstream journal: %v", err)
	}
	resp.Body.Close()
}

// hurlCall is one HTTP request Hurl made, as recorded in its JSON report.
// A followed redirect is its own call.
type hurlCall struct {
	file   string
	entry  int // 1-based entry in the file
	call   int // 1-based call within the entry (more than 1 after redirects)
	method string
	url    *url.URL
	status int // 0 when there was no response
	jid    string
	begin  time.Time
	end    time.Time
}

func (c hurlCall) toWAF() bool { return c.url.Host == wafAddr }

func (c hurlCall) line() string {
	return fmt.Sprintf("%s %s", c.method, c.url.RequestURI())
}

func (c hurlCall) where() string {
	return fmt.Sprintf("%s entry %d (call %d)", filepath.Base(c.file), c.entry, c.call)
}

type hurlReportFile struct {
	Filename string `json:"filename"`
	Entries  []struct {
		Calls []struct {
			Request struct {
				Method string `json:"method"`
				URL    string `json:"url"`
			} `json:"request"`
			Response *struct {
				Status  int `json:"status"`
				Headers []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"headers"`
			} `json:"response"`
			Timings struct {
				BeginCall time.Time `json:"begin_call"`
				EndCall   time.Time `json:"end_call"`
			} `json:"timings"`
		} `json:"calls"`
	} `json:"entries"`
}

// readHurlReport flattens the JSON report hurl wrote into dir.
func readHurlReport(dir string) ([]hurlCall, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "report.json"))
	if err != nil {
		return nil, err
	}
	var files []hurlReportFile
	if err := json.Unmarshal(raw, &files); err != nil {
		return nil, err
	}
	var calls []hurlCall
	for _, f := range files {
		for ei, e := range f.Entries {
			for ci, c := range e.Calls {
				u, err := url.Parse(c.Request.URL)
				if err != nil {
					return nil, fmt.Errorf("%s entry %d: bad url %q: %w", f.Filename, ei+1, c.Request.URL, err)
				}
				hc := hurlCall{
					file: f.Filename, entry: ei + 1, call: ci + 1,
					method: c.Request.Method, url: u,
					begin: c.Timings.BeginCall, end: c.Timings.EndCall,
				}
				if c.Response != nil {
					hc.status = c.Response.Status
					for _, h := range c.Response.Headers {
						if strings.EqualFold(h.Name, journalIDResponseHeader) {
							hc.jid = h.Value
						}
					}
				}
				calls = append(calls, hc)
			}
		}
	}
	return calls, nil
}

// idMatchSlack widens a call's time window when pairing a journal entry that
// carries no id with the call that caused it.
const idMatchSlack = 100 * time.Millisecond

// checkJournal applies the rule and returns one message per violation.
func checkJournal(calls []hurlCall, journal []journalEntry) []string {
	var bad []string
	byID := map[string]*journalEntry{}
	for i := range journal {
		byID[fmt.Sprint(journal[i].ID)] = &journal[i]
	}
	claimed := map[uint64]bool{}
	var wafMade []hurlCall // WAF-addressed calls whose response has no id

	for _, c := range calls {
		if c.jid != "" {
			e := byID[c.jid]
			switch {
			case e == nil:
				if c.toWAF() {
					bad = append(bad, fmt.Sprintf("%s: %s -> %d carries upstream journal id %s, but the journal has no such entry (journal held %s)",
						c.where(), c.line(), c.status, c.jid, describeJournal(journal)))
				}
			case claimed[e.ID]:
				bad = append(bad, fmt.Sprintf("%s: %s -> %d reuses upstream journal id %s that another response already carried",
					c.where(), c.line(), c.status, c.jid))
			default:
				claimed[e.ID] = true
				if c.toWAF() && e.Method != c.method {
					bad = append(bad, fmt.Sprintf("%s: %s -> %d, but journal entry %s has a different method",
						c.where(), c.line(), c.status, e))
				}
			}
			continue
		}
		if c.toWAF() {
			wafMade = append(wafMade, c)
		}
	}

	// The WAF only makes error responses, plus the answer to a CORS
	// preflight. A success or redirect with no upstream id was produced by
	// something else: the failure this rule was written to catch, a request
	// answered by a route that does not exist.
	for _, c := range wafMade {
		if c.status >= 200 && c.status < 400 && c.method != http.MethodOptions {
			bad = append(bad, fmt.Sprintf("%s: %s -> %d has no %s header, so the upstream did not answer it, and the WAF only generates error responses and CORS preflight answers",
				c.where(), c.line(), c.status, journalIDResponseHeader))
		}
	}

	// Entries nobody claimed by id must belong to a WAF-made response.
	paired := map[int]bool{}
	for i := range journal {
		e := &journal[i]
		if claimed[e.ID] {
			continue
		}
		at := time.Unix(0, e.UnixNano)
		found := -1
		for k, c := range wafMade {
			if paired[k] || c.method != e.Method {
				continue
			}
			if at.Before(c.begin.Add(-idMatchSlack)) || at.After(c.end.Add(idMatchSlack)) {
				continue
			}
			found = k
			break
		}
		if found < 0 {
			bad = append(bad, fmt.Sprintf("the upstream journal holds %s that no request in the Hurl files accounts for (a retry or a stray request)", e))
			continue
		}
		paired[found] = true
		c := wafMade[found]
		gateway := c.status == 502 || c.status == 503 || c.status == 504
		blockedAnswer := e.ResponseInspected && c.status >= 400
		if !gateway && !blockedAnswer {
			bad = append(bad, fmt.Sprintf("%s: %s -> %d is a WAF-generated response (no %s header), but the upstream received the request; journal held %s",
				c.where(), c.line(), c.status, journalIDResponseHeader, e))
		}
	}

	return bad
}

func describeJournal(journal []journalEntry) string {
	if len(journal) == 0 {
		return "nothing"
	}
	parts := make([]string, len(journal))
	for i, e := range journal {
		parts[i] = e.String()
	}
	return strings.Join(parts, "; ")
}
