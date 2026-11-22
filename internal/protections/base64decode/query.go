package base64decode

import (
	"maps"
	"net/url"
	"slices"

	"github.com/barbacana-waf/barbacana/internal/protections"
)

// scanQuery walks the query parameters in rawQuery and emits a
// synthetic GET arg for each value that decodes as base64.
//
// Multi-valued keys are walked element by element; each decoded value
// is emitted under the same synthetic name (Coraza handles multi-
// valued ARGS natively).
func scanQuery(rawQuery string, ia *protections.InspectionArgs, budget *budget) {
	if rawQuery == "" || budget.exceeded() {
		return
	}
	// ParseQuery is permissive — it still returns whatever it could
	// parse on error. Ignore the error and walk what we got.
	values, _ := url.ParseQuery(rawQuery)
	// Sorted, so that which values are decoded before the budget runs out
	// does not depend on map order.
	for _, key := range slices.Sorted(maps.Keys(values)) {
		name := key + ".b64decoded"
		for _, v := range values[key] {
			decoded, ok := TryDecode(v)
			if !ok {
				continue
			}
			if !budget.consume() {
				return
			}
			ia.GET = append(ia.GET, protections.ArgPair{
				Name:  name,
				Value: decoded,
			})
		}
	}
}
