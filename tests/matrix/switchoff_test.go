//go:build matrix && !windows

package matrix

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestSwitchOff proves each R1 case depends on its own protection. It runs
// on the detect_only twins of the profiles, where the audit entry lists every
// protection that matched (a blocking route stops at the first). For every
// payload row it sends the plain request to the WAF as it is and to a WAF
// with that row's leaf switched off. The audit entry must name the leaf in
// the first run and must no longer name it in the second. Rows of a kind
// other than the common one (a stage that only feeds other rules, a request
// the server layer rejects) are not part of it: their R1 already compares
// with and without, or has no leaf to switch off. Neither is a leaf that
// refuses the request whatever the mode and even when disabled
// (blocksInEveryMode).
//
// It boots one process per leaf: 190 boots take about a minute with four
// workers and about 100 MB each, which is cheaper than one big config.
// Run it with MATRIX_SWITCHOFF=1 (make test-matrix-switchoff).
func TestSwitchOff(t *testing.T) {
	if os.Getenv("MATRIX_SWITCHOFF") == "" {
		t.Skip("set MATRIX_SWITCHOFF=1 (make test-matrix-switchoff)")
	}
	payloads, err := loadPayloads()
	if err != nil {
		t.Fatal(err)
	}
	up := startUpstream(t)
	normal := startProfiles(t, up, profileNames)
	e := &env{up: up, waf: normal}

	byLeaf := map[string][]row{}
	var leaves []string
	for _, r := range payloads {
		if r.Kind != "" || blocksInEveryMode[r.Leaf] {
			continue
		}
		if _, ok := byLeaf[r.Leaf]; !ok {
			leaves = append(leaves, r.Leaf)
		}
		byLeaf[r.Leaf] = append(byLeaf[r.Leaf], r)
	}

	type outcome struct {
		name, class, detail string
	}
	var mu sync.Mutex
	var outs []outcome
	sem := make(chan struct{}, 4)
	n := 0
	for _, leaf := range leaves {
		leaf := leaf
		rows := byLeaf[leaf]
		base := n
		n += len(rows)
		t.Run(leaf, func(t *testing.T) {
			t.Parallel()
			sem <- struct{}{}
			defer func() { <-sem }()
			// One process per distinct profile the leaf's rows use.
			off := map[string]*instance{}
			for _, r := range rows {
				prof := profileFor(r) + detectSuffix
				if off[prof] == nil {
					off[prof] = startWAF(t, prof+"-without-"+leaf, profileConfigWithout(t, prof, leaf), up)
				}
			}
			for i, r := range rows {
				prof := profileFor(r) + detectSuffix
				id := fmt.Sprintf("ms%05d", base+i+1)
				run := func(waf *instance, id string) (response, []auditEntry, int) {
					b, _ := build(r, nil, id)
					if r.Place == placeResponse {
						up.registerLeak(id, r.Resp)
					}
					resp := send(waf.addr, b.req)
					wait := 500 * time.Millisecond
					if resp.status >= 400 || r.Place == placeResponse {
						wait = 2 * time.Second
					}
					return resp, waf.auditFor(id, wait), len(up.entries(id))
				}
				nResp, nAudit, nUp := run(normal[prof], id+"n")
				oResp, oAudit, oUp := run(off[prof], id)
				named := func(a []auditEntry) bool {
					for _, x := range a {
						for _, p := range x.Protection {
							if p == r.Leaf {
								return true
							}
						}
					}
					return false
				}
				name := r.Leaf + "/" + r.Name
				detail := fmt.Sprintf("detect_only on: status=%d upstream=%d named=%v | detect_only off: status=%d upstream=%d named=%v others=%v",
					nResp.status, nUp, named(nAudit), oResp.status, oUp, named(oAudit), othersOf(oAudit, r.Leaf))
				var class string
				blockedOff := oResp.status >= 400 || (r.Place == placeResponse && oResp.status != 200)
				switch {
				case named(oAudit):
					class = "FAIL leaf still named with the leaf switched off"
				case !named(nAudit):
					class = "FAIL leaf not named with the leaf enabled (nothing to switch off)"
				case blockedOff:
					class = "ok, still blocked by another protection"
				default:
					class = "ok, reaches the upstream"
				}
				mu.Lock()
				outs = append(outs, outcome{name, class, detail})
				mu.Unlock()
			}
		})
	}
	t.Cleanup(func() {
		_ = e
		counts := map[string]int{}
		var fails []string
		for _, o := range outs {
			key := strings.SplitN(o.class, " ", 2)[0]
			if key == "ok," {
				key = o.class
			}
			counts[key]++
			if strings.HasPrefix(o.class, "FAIL") {
				fails = append(fails, fmt.Sprintf("  %s: %s | %s", o.name, o.class, o.detail))
			}
		}
		var keys []string
		for k := range counts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		t.Logf("switch-off: %d rows", len(outs))
		for _, k := range keys {
			t.Logf("  %-45s %d", k, counts[k])
		}
		sort.Strings(fails)
		failing := len(fails)
		if failing > 0 {
			t.Logf("switch-off failures (names go to the test log only):\n%s", strings.Join(fails, "\n"))
		}
		if *update {
			b, _ := readBaseline()
			b.MaxSwitchoffFailures = failing
			data, _ := json.MarshalIndent(b, "", "  ")
			if err := os.WriteFile("baseline.json", append(data, '\n'), 0o644); err != nil {
				t.Error(err)
			}
			t.Logf("baseline.json: max_switchoff_failures = %d", failing)
			return
		}
		b, err := readBaseline()
		if err != nil {
			t.Errorf("baseline.json: %v", err)
			return
		}
		if failing > b.MaxSwitchoffFailures {
			t.Errorf("%d switch-off failures, the ceiling is %d (names below). Raising a ceiling needs maintainer approval\n%s",
				failing, b.MaxSwitchoffFailures, strings.Join(fails, "\n"))
		} else if failing < b.MaxSwitchoffFailures {
			t.Logf("%d switch-off failures, ceiling is %d: lower max_switchoff_failures in baseline.json", failing, b.MaxSwitchoffFailures)
		}
	})
}

func othersOf(a []auditEntry, leaf string) []string {
	var out []string
	for _, x := range a {
		for _, p := range x.Protection {
			if p != leaf {
				out = append(out, p)
			}
		}
	}
	return out
}
