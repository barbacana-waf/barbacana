package config

import (
	"strings"
	"testing"
)

func routesYAML(routes string) string {
	return "version: v1beta1\nroutes:\n" + routes
}

func routeYAML(id string, hosts, paths []string) string {
	var b strings.Builder
	b.WriteString("  - upstream: http://app:8000\n")
	if id != "" {
		b.WriteString("    id: " + id + "\n")
	}
	if len(hosts) > 0 || len(paths) > 0 {
		b.WriteString("    match:\n")
		if len(hosts) > 0 {
			b.WriteString("      hosts: [" + strings.Join(hosts, ", ") + "]\n")
		}
		if len(paths) > 0 {
			b.WriteString("      paths: [\"" + strings.Join(paths, "\", \"") + "\"]\n")
		}
	}
	return b.String()
}

func TestEffectiveRouteIDsMustBeUnique(t *testing.T) {
	cases := map[string][]string{
		"two host-only routes":       {routeYAML("", []string{"a.example.com"}, nil), routeYAML("", []string{"a.example.com"}, nil)},
		"same path on two hosts":     {routeYAML("", []string{"a.example.com"}, []string{"/api/*"}), routeYAML("", []string{"b.example.com"}, []string{"/api/*"})},
		"explicit equals generated":  {routeYAML("api", nil, []string{"/api/*"}), routeYAML("", nil, []string{"/other/*"}) + ""},
		"/api and /api/*":            {routeYAML("", nil, []string{"/api"}), routeYAML("", nil, []string{"/api/*"})},
		"two routes without a match": {routeYAML("", nil, nil), routeYAML("", nil, nil)},
	}
	// Fix up the "explicit equals generated" case: second route must generate "api".
	cases["explicit equals generated"] = []string{routeYAML("api", nil, []string{"/zzz/*"}), routeYAML("", nil, []string{"/api/*"})}
	for name, rs := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := loadYAMLErr(routesYAML(strings.Join(rs, "")))
			if err == nil {
				t.Fatal("expected a duplicate route id error")
			}
			if !strings.Contains(err.Error(), "explicit id") {
				t.Errorf("error should tell the operator to set an explicit id: %v", err)
			}
		})
	}
}

func TestEffectiveRouteIDs(t *testing.T) {
	c := loadYAML(t, routesYAML(
		routeYAML("", []string{"a.example.com"}, nil)+
			routeYAML("", []string{"b.example.com"}, []string{"/x/*"})+
			routeYAML("named", []string{"c.example.com"}, nil)))
	got := []string{EffectiveID(c.Routes[0]), EffectiveID(c.Routes[1]), EffectiveID(c.Routes[2])}
	want := []string{"a.example.com", "x", "named"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("route %d id = %q, want %q", i, got[i], want[i])
		}
	}
	if id := EffectiveID(Route{}); id != "default" {
		t.Errorf("no match: id = %q, want default", id)
	}
	res, err := Resolve(c)
	if err != nil {
		t.Fatal(err)
	}
	for i := range want {
		if res[i].ID != want[i] {
			t.Errorf("resolved %d id = %q, want %q", i, res[i].ID, want[i])
		}
	}
}
