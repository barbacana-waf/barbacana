package crs

import (
	"mime"
	"strings"

	"github.com/barbacana-waf/barbacana/internal/protections"
	"github.com/barbacana-waf/barbacana/internal/protections/crs/curated"
)

// ResponseMimeTypes lists the response Content-Types whose body Coraza
// reads. The pipeline buffers a response for inspection only when its
// type is on this list, so the two cannot disagree.
var ResponseMimeTypes = []string{
	"text/plain", "text/html", "text/css", "text/javascript",
	"application/json", "application/xml", "application/javascript",
}

// InspectableContentType reports whether a response with this Content-Type
// header has a body Coraza inspects. Matching mirrors Coraza: the media
// type alone, lowercased, without parameters.
func InspectableContentType(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	}
	for _, t := range ResponseMimeTypes {
		if mt == t {
			return true
		}
	}
	return false
}

// ResponseLeaves returns the catalog leaves that contain a response-phase
// CRS rule, derived from the leaves' rule IDs and the response rule ID
// ranges the curated split already uses.
func ResponseLeaves() []string {
	var out []string
	add := func(l protections.Leaf) {
		for _, raw := range l.RuleIDs {
			if curated.IsResponseRuleID(atoiOrZero(raw)) {
				out = append(out, l.ID)
				return
			}
		}
	}
	for _, g := range protections.Catalog {
		for _, l := range g.Leaves {
			add(l)
		}
		for _, b := range g.Buckets {
			for _, l := range b.Leaves {
				add(l)
			}
		}
	}
	return out
}

func atoiOrZero(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// InspectsResponses reports whether the route has at least one enabled
// response-phase leaf. When it has none the pipeline neither buffers nor
// evaluates responses.
func (e *Engine) InspectsResponses() bool { return e.inspectsResponses }
