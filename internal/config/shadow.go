package config

import (
	"fmt"
	"slices"
	"strings"
)

// Route shadowing: routes are tried in file order and the first match wins, so
// a route placed after a broader one may never run. That is almost always a
// mistake in the config, so it is a load error rather than a silent dead route.

// validateRouteShadowing rejects a route that can never be reached because an
// earlier route matches every request it would. Caddy runs the first matching
// route, so file order is the precedence. Paths compare case-insensitively
// (Caddy's path matcher lowercases both sides).
func validateRouteShadowing(routes []Route, errs *[]string) {
	for j := 1; j < len(routes); j++ {
		for i := 0; i < j; i++ {
			if p, ok := shadowedPath(routes[i], routes[j]); ok {
				*errs = append(*errs, fmt.Sprintf(
					"route %q shadows route %q%s: the first matching route wins, so %q must come before %q",
					EffectiveID(routes[i]), EffectiveID(routes[j]), p,
					EffectiveID(routes[j]), EffectiveID(routes[i])))
				break
			}
		}
	}
}

func routeHosts(r Route) []string {
	if r.Match == nil {
		return nil
	}
	return r.Match.Hosts
}

func routePaths(r Route) []string {
	if r.Match == nil {
		return nil
	}
	return r.Match.Paths
}

// shadowedPath reports whether earlier hides later completely: every host and
// every path of later is matched by earlier, so later can never run. A route
// that is only partly overlapped (a specific route ahead of a general one) is
// the normal way to write precedence and is accepted. It also describes the
// path involved for the message.
func shadowedPath(earlier, later Route) (string, bool) {
	if !hostsCovered(routeHosts(earlier), routeHosts(later)) {
		return "", false
	}
	ep, lp := routePaths(earlier), routePaths(later)
	if len(ep) == 0 {
		return "", true
	}
	if len(lp) == 0 {
		// later serves every path: hidden only by a catch-all pattern.
		lp = []string{"*"}
	}
	for _, l := range lp {
		if !slices.ContainsFunc(ep, func(e string) bool { return pathCovers(e, l) }) {
			return "", false
		}
	}
	if len(routePaths(later)) == 0 {
		return "", true
	}
	return fmt.Sprintf(" (path %q)", lp[0]), true
}

// hostsCovered reports whether every host of later is also matched by
// earlier. A route without hosts serves every host.
func hostsCovered(earlier, later []string) bool {
	if len(earlier) == 0 {
		return true
	}
	if len(later) == 0 {
		return false
	}
	for _, l := range later {
		if !slices.ContainsFunc(earlier, func(e string) bool { return hostCovers(e, l) }) {
			return false
		}
	}
	return true
}

// hostCovers reports whether pattern e matches every host that l does: the
// same name, or a "*.suffix" wildcard (one label) over a name one label
// longer than the suffix.
func hostCovers(e, l string) bool {
	e, l = strings.ToLower(e), strings.ToLower(l)
	if e == l {
		return true
	}
	if !strings.HasPrefix(e, "*.") || !strings.HasSuffix(l, e[1:]) {
		return false
	}
	label := l[:len(l)-len(e)+1]
	return label != "" && !strings.ContainsAny(label, ".*")
}

// pathCovers reports whether every request matching path l also matches the
// earlier pattern e: the same pattern, "*", or a single trailing "*" prefix
// pattern that is a prefix of l.
func pathCovers(e, l string) bool {
	e, l = strings.ToLower(e), strings.ToLower(l)
	if e == l || e == "*" || e == "/*" {
		return true
	}
	if strings.Count(e, "*") == 1 && strings.HasSuffix(e, "*") {
		return strings.HasPrefix(l, e[:len(e)-1])
	}
	return false
}
