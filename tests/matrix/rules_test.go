//go:build matrix && !windows

package matrix

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/barbacana-waf/barbacana/internal/protections/crs"
)

// What a lone request can score is derived from the rule files the binary
// loads, not written into the table: a row whose rules add less than the
// blocking threshold cannot be blocked by those rules alone, by design
// (CRS anomaly scoring). The derivation reads the same embedded files the
// engine loads (crs.FS), the Barbacana-owned rules in barbacana_*.go, the
// score each severity adds (REQUEST-901) and the threshold the engine sets
// (crs.go).

type ruleMeta struct {
	severity string // CRITICAL, ERROR, WARNING, NOTICE, or "" for a helper rule
	phase    int
}

type ruleBook struct {
	rules     map[int]ruleMeta
	points    map[string]int // severity -> anomaly points
	threshold int            // inbound and outbound threshold
}

var (
	bookOnce sync.Once
	book     *ruleBook
	bookErr  error
)

var (
	reContinuation = regexp.MustCompile(`\\\n\s*`)
	reRuleID       = regexp.MustCompile(`[" ,]id:(\d+)`)
	reSeverity     = regexp.MustCompile(`severity:'?(\w+)`)
	rePhase        = regexp.MustCompile(`phase:(\d)`)
	reAnomalyPts   = regexp.MustCompile(`setvar:'tx\.(critical|error|warning|notice)_anomaly_score=(\d+)'`)
	reThreshold    = regexp.MustCompile(`anomalyThreshold\s*=\s*(\d+)`)
)

func (b *ruleBook) addFile(text string) {
	text = reContinuation.ReplaceAllString(text, "")
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(line, "SecRule") && !strings.HasPrefix(line, "SecAction") {
			continue
		}
		m := reRuleID.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		id, _ := strconv.Atoi(m[1])
		meta := ruleMeta{}
		if s := reSeverity.FindStringSubmatch(line); s != nil {
			meta.severity = strings.ToUpper(s[1])
		}
		if p := rePhase.FindStringSubmatch(line); p != nil {
			meta.phase, _ = strconv.Atoi(p[1])
		}
		b.rules[id] = meta // a later file replaces an earlier one, as the engine's load order does
	}
}

func loadRuleBook(root string) (*ruleBook, error) {
	b := &ruleBook{rules: map[int]ruleMeta{}, points: map[string]int{}}
	entries, err := fs.ReadDir(crs.FS, "rules")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".conf") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names) // curated-rules-*.conf sorts after the CRS files it replaces
	for _, n := range names {
		data, err := fs.ReadFile(crs.FS, "rules/"+n)
		if err != nil {
			return nil, err
		}
		b.addFile(string(data))
		if n == "REQUEST-901-INITIALIZATION.conf" {
			for _, m := range reAnomalyPts.FindAllStringSubmatch(string(data), -1) {
				b.points[strings.ToUpper(m[1])], _ = strconv.Atoi(m[2])
			}
		}
	}
	// Barbacana's own rules live in Go string constants.
	custom, _ := filepath.Glob(filepath.Join(root, "internal", "protections", "crs", "barbacana_*.go"))
	for _, f := range custom {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		b.addFile(string(data))
	}
	for _, sev := range []string{"CRITICAL", "ERROR", "WARNING", "NOTICE"} {
		if b.points[sev] == 0 {
			return nil, fmt.Errorf("no anomaly score for severity %s in REQUEST-901", sev)
		}
	}
	src, err := os.ReadFile(filepath.Join(root, "internal", "protections", "crs", "crs.go"))
	if err != nil {
		return nil, err
	}
	m := reThreshold.FindSubmatch(src)
	if m == nil {
		return nil, fmt.Errorf("anomalyThreshold not found in crs.go")
	}
	b.threshold, _ = strconv.Atoi(string(m[1]))
	return b, nil
}

func loadBook(t *testing.T) *ruleBook {
	t.Helper()
	bookOnce.Do(func() { book, bookErr = loadRuleBook(repoRoot(t)) })
	if bookErr != nil {
		t.Fatalf("rule book: %v", bookErr)
	}
	return book
}

// score is what a set of matched rules adds to the anomaly score of one
// side of the exchange. Request rules (phases 1 and 2) and response rules
// (phases 3 and 4) are summed apart, as the engine does with its inbound and
// outbound accumulators.
func (b *ruleBook) score(ids []int, response bool) (total int, parts []string) {
	seen := map[int]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		m, ok := b.rules[id]
		if !ok || (m.phase >= 3) != response {
			continue
		}
		pts := b.points[m.severity]
		total += pts
		parts = append(parts, fmt.Sprintf("%d(%s=%d)", id, strings.ToLower(m.severity), pts))
	}
	sort.Strings(parts)
	return total, parts
}

// TestRuleBook pins what the score derivation reads, so a change in the
// rule files or in the engine's threshold shows up here and not as a
// confusing R1 failure.
func TestRuleBook(t *testing.T) {
	b := loadBook(t)
	if b.threshold <= 0 {
		t.Fatalf("threshold %d", b.threshold)
	}
	want := map[string]int{"CRITICAL": 5, "ERROR": 4, "WARNING": 3, "NOTICE": 2}
	for sev, pts := range want {
		if b.points[sev] != pts {
			t.Errorf("%s adds %d points, want %d", sev, b.points[sev], pts)
		}
	}
	for id, sev := range map[int]string{942100: "CRITICAL", 920210: "WARNING", 950150: "ERROR", 920310: "NOTICE", 210001: "CRITICAL"} {
		if got := b.rules[id].severity; got != sev {
			t.Errorf("rule %d severity %q, want %q", id, got, sev)
		}
	}
	// A request rule and a response rule are summed apart.
	if total, _ := b.score([]int{942100, 950150}, false); total != 5 {
		t.Errorf("request score %d, want 5", total)
	}
	if total, _ := b.score([]int{942100, 950150}, true); total != 4 {
		t.Errorf("response score %d, want 4", total)
	}
}
