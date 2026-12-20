package config

import (
	"strings"
	"testing"
)

func TestShadowedRoutesRejected(t *testing.T) {
	bad := map[string][]string{
		"catch-all before admin":     {routeYAML("all", nil, []string{"/*"}), routeYAML("admin", nil, []string{"/admin/*"})},
		"no match before anything":   {routeYAML("all", nil, nil), routeYAML("admin", nil, []string{"/admin/*"})},
		"prefix before narrower":     {routeYAML("a", nil, []string{"/admin*"}), routeYAML("b", nil, []string{"/admin/*"})},
		"same path":                  {routeYAML("a", nil, []string{"/x"}), routeYAML("b", nil, []string{"/x"})},
		"case-insensitive":           {routeYAML("a", nil, []string{"/Admin/*"}), routeYAML("b", nil, []string{"/admin/x"})},
		"host-only before host+path": {routeYAML("a", []string{"a.example.com"}, nil), routeYAML("b", []string{"a.example.com"}, []string{"/x"})},
		"wildcard host before host":  {routeYAML("a", []string{`"*.example.com"`}, nil), routeYAML("b", []string{"api.example.com"}, nil)},
		"every path covered":         {routeYAML("a", nil, []string{"/api/*", "/other"}), routeYAML("b", nil, []string{"/api/v1/users", "/other"})},
		"catch-all before no paths":  {routeYAML("a", nil, []string{"/*"}), routeYAML("b", []string{"a.example.com"}, nil)},
	}
	for name, rs := range bad {
		t.Run(name, func(t *testing.T) {
			_, err := loadYAMLErr(routesYAML(strings.Join(rs, "")))
			if err == nil {
				t.Fatal("expected a shadowing error")
			}
			msg := err.Error()
			if !strings.Contains(msg, "shadows") || !strings.Contains(msg, "must come before") {
				t.Errorf("message should name both routes and the required order: %v", msg)
			}
		})
	}
}

func TestNonShadowedRoutesLoad(t *testing.T) {
	good := map[string][]string{
		"specific first":        {routeYAML("admin", nil, []string{"/admin/*"}), routeYAML("all", nil, []string{"/*"})},
		"disjoint a":            {routeYAML("a", nil, []string{"/a/*"}), routeYAML("b", nil, []string{"/b/*"})},
		"disjoint b":            {routeYAML("b", nil, []string{"/b/*"}), routeYAML("a", nil, []string{"/a/*"})},
		"same path other hosts": {routeYAML("a", []string{"a.example.com"}, []string{"/x"}), routeYAML("b", []string{"b.example.com"}, []string{"/x"})},
		"host path then host":   {routeYAML("a", []string{"a.example.com"}, []string{"/x"}), routeYAML("b", []string{"a.example.com"}, nil)},
		// A later route that is only partly overlapped still serves the rest.
		"host then wildcard host":   {routeYAML("a", []string{"api.example.com"}, nil), routeYAML("b", []string{`"*.example.com"`}, nil)},
		"host then more hosts":      {routeYAML("a", []string{"a.example.com"}, nil), routeYAML("b", []string{"a.example.com", "b.example.com"}, nil)},
		"prefix then prefix + more": {routeYAML("a", nil, []string{"/api/v1/*"}), routeYAML("b", nil, []string{"/api/v1/users", "/other"})},
		"path then any path":        {routeYAML("a", nil, []string{"/admin/*"}), routeYAML("b", nil, nil)},
		"deep wildcard host":        {routeYAML("a", []string{`"*.example.com"`}, nil), routeYAML("b", []string{"a.b.example.com"}, nil)},
	}
	for name, rs := range good {
		t.Run(name, func(t *testing.T) {
			if _, err := loadYAMLErr(routesYAML(strings.Join(rs, ""))); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestCompileEndsWithNotFoundRoute(t *testing.T) {
	srv := compiledProxyServer(t, routesYAML(routeYAML("a", nil, []string{"/a/*"})))
	routes := srv["routes"].([]any)
	if len(routes) != 2 {
		t.Fatalf("routes = %d, want 2 (route + terminal 404)", len(routes))
	}
	last := routes[1].(map[string]any)
	if _, ok := last["match"]; ok {
		t.Error("terminal route must not have a matcher")
	}
	h := last["handle"].([]any)[0].(map[string]any)
	if h["handler"] != "static_response" || h["status_code"] != float64(404) {
		t.Errorf("terminal handler = %v", h)
	}
}
