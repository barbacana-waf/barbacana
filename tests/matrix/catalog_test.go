package matrix

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/barbacana-waf/barbacana/internal/protections"
)

// notApplicable lists leaves that one request from outside cannot exercise.
// The reason is about the nature of the leaf, never about a failure.
var notApplicable = map[string]string{
	"request-validation-slow-clients":         "needs a client that sends slowly over time",
	"resource-limits-evaluation-timeout":      "needs a request that takes longer than the evaluation budget; timing dependent",
	"resource-limits-max-memory":              "memory ceiling, not reachable by one request",
	"http2-frame-flood":                       "needs an HTTP/2 client sending frames in bulk",
	"http2-header-bomb":                       "needs an HTTP/2 client sending a header block bomb",
	"http2-max-streams":                       "needs many concurrent HTTP/2 streams",
	"response-headers-add-hsts":               "adds a response header; nothing to block",
	"response-headers-add-csp":                "adds a response header; nothing to block",
	"response-headers-add-frame-options":      "adds a response header; nothing to block",
	"response-headers-add-nosniff":            "adds a response header; nothing to block",
	"response-headers-add-referrer-policy":    "adds a response header; nothing to block",
	"response-headers-add-dns-prefetch":       "adds a response header; nothing to block",
	"response-headers-add-coop":               "adds a response header; nothing to block",
	"response-headers-add-coep":               "adds a response header; nothing to block",
	"response-headers-add-corp":               "adds a response header; nothing to block",
	"response-headers-add-permissions-policy": "adds a response header; nothing to block",
	"response-headers-add-cache-control":      "adds a response header; nothing to block",
	"response-headers-remove-server":          "strips a response header; nothing to block",
	"response-headers-remove-powered-by":      "strips a response header; nothing to block",
	"response-headers-remove-aspnet-version":  "strips a response header; nothing to block",
	"response-headers-remove-generator":       "strips a response header; nothing to block",
	"response-headers-remove-drupal":          "strips a response header; nothing to block",
	"response-headers-remove-varnish":         "strips a response header; nothing to block",
	"response-headers-remove-via":             "strips a response header; nothing to block",
	"response-headers-remove-runtime":         "strips a response header; nothing to block",
	"response-headers-remove-debug":           "strips a response header; nothing to block",
	"response-headers-remove-backend-server":  "strips a response header; nothing to block",
	"response-headers-remove-version":         "strips a response header; nothing to block",
}

// Labels the catalog text opens with for leaves that are documented as not
// or only partly enforced (see knownGaps in internal/protections).
var gapLabels = []string{"Partially enforced:", "Not enforced yet:"}

func isDocumentedGap(l protections.Leaf) bool {
	for _, p := range gapLabels {
		if strings.HasPrefix(l.WhatItDoes, p) {
			return true
		}
	}
	return false
}

// coverage splits every catalog leaf into covered, notApplicable, known gap
// or uncovered.
type coverage struct {
	Covered, NotApplicable, KnownGap, Uncovered []string
}

func computeCoverage(rows []row) coverage {
	has := map[string]bool{}
	for _, r := range rows {
		has[r.Leaf] = true
	}
	var c coverage
	for _, id := range protections.AllLeafIDs() {
		l, _, _, _ := protections.LookupLeaf(id)
		switch {
		case isDocumentedGap(l):
			c.KnownGap = append(c.KnownGap, id)
		case notApplicable[id] != "":
			c.NotApplicable = append(c.NotApplicable, id)
		case has[id]:
			c.Covered = append(c.Covered, id)
		default:
			c.Uncovered = append(c.Uncovered, id)
		}
	}
	return c
}

// baseline is the tracked file holding only numbers.
type baseline struct {
	TotalCases         int            `json:"total_cases"`
	MaxFailing         map[string]int `json:"max_failing"`
	MaxUncoveredLeaves int            `json:"max_uncovered_leaves"`
	// MaxSwitchoffFailures is the ceiling for the weekly switch-off check.
	MaxSwitchoffFailures int `json:"max_switchoff_failures"`
	// MaxNotApplicable is the ceiling for disguised cases that do not apply
	// because their plain control with the same filler is not blocked.
	MaxNotApplicable int `json:"max_not_applicable"`
}

func readBaseline() (baseline, error) {
	var b baseline
	data, err := os.ReadFile("baseline.json")
	if err != nil {
		return b, err
	}
	return b, json.Unmarshal(data, &b)
}

// TestTablesAreWellFormed parses both tables and checks every row names a
// real leaf with a sensible default.
func TestTablesAreWellFormed(t *testing.T) {
	rows, err := loadPayloads()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadHarmless(); err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		l, _, _, ok := protections.LookupLeaf(r.Leaf)
		if !ok {
			t.Errorf("row %s/%s: no such catalog leaf", r.Leaf, r.Name)
			continue
		}
		if isDocumentedGap(l) || notApplicable[r.Leaf] != "" {
			t.Errorf("row %s/%s: leaf is listed as a known gap or not applicable", r.Leaf, r.Name)
		}
	}
	for id := range notApplicable {
		if _, _, _, ok := protections.LookupLeaf(id); !ok {
			t.Errorf("notApplicable names unknown leaf %s", id)
		}
	}
}

// TestEveryLeafIsAccountedFor checks each catalog leaf has a payload row, is
// in notApplicable, is a documented gap, or is counted as uncovered. The
// number of uncovered leaves must not exceed the ceiling in baseline.json.
// The names are printed to the test log only.
func TestEveryLeafIsAccountedFor(t *testing.T) {
	rows, err := loadPayloads()
	if err != nil {
		t.Fatal(err)
	}
	c := computeCoverage(rows)
	t.Logf("leaves: %d covered, %d not applicable, %d documented gaps, %d uncovered",
		len(c.Covered), len(c.NotApplicable), len(c.KnownGap), len(c.Uncovered))
	b, err := readBaseline()
	if err != nil {
		t.Fatalf("baseline.json: %v", err)
	}
	if len(c.Uncovered) > b.MaxUncoveredLeaves {
		sort.Strings(c.Uncovered)
		t.Errorf("%d uncovered leaves, ceiling is %d. Add a payload row, or list the leaf in notApplicable with a reason.\nuncovered: %s",
			len(c.Uncovered), b.MaxUncoveredLeaves, strings.Join(c.Uncovered, ", "))
	}
	if len(c.Uncovered) < b.MaxUncoveredLeaves {
		t.Logf("uncovered leaves (%d) are below the ceiling (%d): lower max_uncovered_leaves in baseline.json (make matrix-baseline)",
			len(c.Uncovered), b.MaxUncoveredLeaves)
	}
}
