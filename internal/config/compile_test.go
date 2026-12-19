package config

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"reflect"
	"strings"
	"testing"
)

func TestCompileRewriteStripPrefix(t *testing.T) {
	c := &Config{
		Version: "v1beta1",
		Port:    8080,
		Routes: []Route{{
			Upstream:        "http://app:8000",
			UpstreamTimeout: "30s",
			Rewrite:         &RewriteCfg{StripPrefix: "/api/v1"},
		}},
	}
	raw, err := Compile(c, nil)
	if err != nil {
		t.Fatal(err)
	}

	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}

	routes := extractRoutes(t, got)
	if len(routes) == 0 {
		t.Fatal("no routes")
	}
	handle := routes[0]["handle"].([]any)
	// First handler should be the rewrite with strip_path_prefix.
	first := handle[0].(map[string]any)
	if first["handler"] != "rewrite" {
		t.Errorf("first handler = %q, want rewrite", first["handler"])
	}
	if first["strip_path_prefix"] != "/api/v1" {
		t.Errorf("strip_path_prefix = %v", first["strip_path_prefix"])
	}
}

func TestCompileRewriteFullPath(t *testing.T) {
	c := &Config{
		Version: "v1beta1",
		Port:    8080,
		Routes: []Route{{
			Upstream:        "http://app:8000",
			UpstreamTimeout: "30s",
			Rewrite:         &RewriteCfg{Path: "/health"},
		}},
	}
	raw, err := Compile(c, nil)
	if err != nil {
		t.Fatal(err)
	}

	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}

	routes := extractRoutes(t, got)
	handle := routes[0]["handle"].([]any)
	first := handle[0].(map[string]any)
	if first["handler"] != "rewrite" {
		t.Errorf("first handler = %q, want rewrite", first["handler"])
	}
	if first["uri"] != "/health" {
		t.Errorf("uri = %v", first["uri"])
	}
}

func TestCompileRewriteStripAndAdd(t *testing.T) {
	c := &Config{
		Version: "v1beta1",
		Port:    8080,
		Routes: []Route{{
			Upstream:        "http://app:8000",
			UpstreamTimeout: "30s",
			Rewrite:         &RewriteCfg{StripPrefix: "/api", AddPrefix: "/v2"},
		}},
	}
	raw, err := Compile(c, nil)
	if err != nil {
		t.Fatal(err)
	}

	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}

	routes := extractRoutes(t, got)
	handle := routes[0]["handle"].([]any)
	// Should have two rewrite handlers (strip then add) + reverse_proxy.
	if len(handle) < 3 {
		t.Fatalf("expected at least 3 handlers, got %d", len(handle))
	}
}

func TestCompileStorageDefault(t *testing.T) {
	c := &Config{Version: "v1beta1"}
	c.Routes = []Route{{Upstream: "http://app:8000", UpstreamTimeout: "30s"}}
	applyDefaults(c)

	raw, err := Compile(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	storage, ok := got["storage"].(map[string]any)
	if !ok {
		t.Fatal("storage block missing from compiled config")
	}
	if storage["module"] != "file_system" {
		t.Errorf("storage.module = %v, want file_system", storage["module"])
	}
	if storage["root"] != "/data/barbacana" {
		t.Errorf("storage.root = %v, want /data/barbacana", storage["root"])
	}
}

func TestCompileStorageOverride(t *testing.T) {
	c := &Config{Version: "v1beta1", DataDir: "/var/lib/barbacana"}
	c.Routes = []Route{{Upstream: "http://app:8000", UpstreamTimeout: "30s"}}
	applyDefaults(c)

	raw, err := Compile(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	storage := got["storage"].(map[string]any)
	if storage["root"] != "/var/lib/barbacana" {
		t.Errorf("storage.root = %v, want /var/lib/barbacana", storage["root"])
	}
}

func TestCompileMode1SingleHost(t *testing.T) {
	c := &Config{Version: "v1beta1", Hosts: HostList{"api.example.com"}}
	c.Routes = []Route{{Upstream: "http://app:8000", UpstreamTimeout: "30s"}}
	applyDefaults(c)

	raw, err := Compile(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	server := got["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["proxy"].(map[string]any)

	listen := server["listen"].([]any)
	if len(listen) != 1 || listen[0] != ":443" {
		t.Errorf("mode 1 listen = %v, want [:443] (Caddy adds the :80 redirect server)", listen)
	}
	if _, disabled := server["automatic_https"]; disabled {
		t.Error("mode 1 must not disable automatic_https")
	}

	routes := server["routes"].([]any)
	firstMatch := routes[0].(map[string]any)["match"].([]any)[0].(map[string]any)
	hosts, _ := firstMatch["host"].([]any)
	if len(hosts) != 1 || hosts[0] != "api.example.com" {
		t.Errorf("mode 1 should inject host matcher %q, got %v", "api.example.com", hosts)
	}
}

func TestCompileMode1HostList(t *testing.T) {
	c := &Config{Version: "v1beta1", Hosts: HostList{"example.com", "example.io"}}
	c.Routes = []Route{
		{Upstream: "http://app:8000", UpstreamTimeout: "30s"},
		{Upstream: "http://admin:8000", UpstreamTimeout: "30s"},
	}
	applyDefaults(c)

	raw, err := Compile(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	server := got["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["proxy"].(map[string]any)
	routes := server["routes"].([]any)
	if len(routes) != 3 {
		t.Fatalf("want 2 routes plus the terminal 404 route, got %d", len(routes))
	}
	for i, rt := range routes[:2] {
		match := rt.(map[string]any)["match"].([]any)[0].(map[string]any)
		hosts, _ := match["host"].([]any)
		if len(hosts) != 2 || hosts[0] != "example.com" || hosts[1] != "example.io" {
			t.Errorf("route %d host matcher = %v, want [example.com example.io] on every route", i, hosts)
		}
	}
}

func TestCompileMode2MultiHost(t *testing.T) {
	c := &Config{Version: "v1beta1"}
	c.Routes = []Route{
		{
			Upstream:        "http://api:8000",
			UpstreamTimeout: "30s",
			Match:           &Match{Hosts: []string{"api.example.com"}},
		},
		{
			Upstream:        "http://admin:8000",
			UpstreamTimeout: "30s",
			Match:           &Match{Hosts: []string{"admin.example.com"}},
		},
	}
	applyDefaults(c)

	raw, err := Compile(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	server := got["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["proxy"].(map[string]any)
	listen := server["listen"].([]any)
	if len(listen) != 1 || listen[0] != ":443" {
		t.Errorf("mode 2 listen = %v, want [:443]", listen)
	}
	if _, disabled := server["automatic_https"]; disabled {
		t.Error("mode 2 must not disable automatic_https")
	}
}

func TestCompileMode3PlainHTTP(t *testing.T) {
	c := &Config{Version: "v1beta1", Port: 9000}
	c.Routes = []Route{{Upstream: "http://app:8000", UpstreamTimeout: "30s"}}
	applyDefaults(c)

	raw, err := Compile(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	server := got["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["proxy"].(map[string]any)
	listen := server["listen"].([]any)
	if len(listen) != 1 || listen[0] != ":9000" {
		t.Errorf("mode 3 listen = %v, want [:9000]", listen)
	}
	autoHTTPS, ok := server["automatic_https"].(map[string]any)
	if !ok || autoHTTPS["disable"] != true {
		t.Errorf("mode 3 must set automatic_https.disable=true, got %v", server["automatic_https"])
	}
}

// The reverse_proxy handler must set transport.compression=false so Caddy
// does not add Accept-Encoding: gzip to upstream requests when the client
// sent none — see compile.go for the transparency rationale.
func TestCompileReverseProxyDisablesUpstreamCompression(t *testing.T) {
	c := &Config{Version: "v1beta1", Port: 8080}
	c.Routes = []Route{{Upstream: "http://app:8000", UpstreamTimeout: "30s"}}
	applyDefaults(c)

	raw, err := Compile(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	handle := extractRoutes(t, got)[0]["handle"].([]any)
	var proxy map[string]any
	for _, h := range handle {
		m := h.(map[string]any)
		if m["handler"] == "reverse_proxy" {
			proxy = m
			break
		}
	}
	if proxy == nil {
		t.Fatal("reverse_proxy handler missing")
	}
	transport, ok := proxy["transport"].(map[string]any)
	if !ok {
		t.Fatal("reverse_proxy.transport missing")
	}
	if transport["protocol"] != "http" {
		t.Errorf("transport.protocol = %v, want http", transport["protocol"])
	}
	if transport["compression"] != false {
		t.Errorf("transport.compression = %v, want false", transport["compression"])
	}
}

func extractRoutes(t *testing.T, cfg map[string]any) []map[string]any {
	t.Helper()
	apps := cfg["apps"].(map[string]any)
	httpApp := apps["http"].(map[string]any)
	servers := httpApp["servers"].(map[string]any)
	proxy := servers["proxy"].(map[string]any)
	routes := proxy["routes"].([]any)
	result := make([]map[string]any, len(routes))
	for i, r := range routes {
		result[i] = r.(map[string]any)
	}
	return result
}

func compiledProxyServer(t *testing.T, yamlCfg string) map[string]any {
	t.Helper()
	c := loadYAML(t, yamlCfg)
	raw, err := Compile(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	return got["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["proxy"].(map[string]any)
}

// `slow_request_min_rate_bps` is compiled to the server's read_min_rate.
func TestCompileReadMinRate(t *testing.T) {
	const base = "version: v1beta1\nroutes:\n  - upstream: http://app:8000\n"
	const proto = "global:\n  protocol:\n    slow_request_min_rate_bps: "
	if got := compiledProxyServer(t, base)["read_min_rate"]; got != float64(1024) {
		t.Errorf("default read_min_rate = %v, want 1024", got)
	}
	if got := compiledProxyServer(t, base+proto+"4096\n")["read_min_rate"]; got != float64(4096) {
		t.Errorf("override read_min_rate = %v, want 4096", got)
	}
	if got, ok := compiledProxyServer(t, base+proto+"0\n")["read_min_rate"]; ok {
		t.Errorf("read_min_rate = %v with 0, want the field omitted", got)
	}
	if _, ok := compiledProxyServer(t, base)["read_timeout"]; ok {
		t.Error("read_timeout must not be emitted")
	}
}

func TestValidateSlowRequestMinRate(t *testing.T) {
	_, err := loadYAMLErr("version: v1beta1\nroutes:\n  - upstream: http://app:8000\nglobal:\n  protocol:\n    slow_request_min_rate_bps: -1\n")
	if err == nil || !strings.Contains(err.Error(), "slow_request_min_rate_bps") {
		t.Errorf("negative rate should be rejected naming the key, got: %v", err)
	}
}

// The upstream scheme decides TLS and the default port.
func TestCompileUpstreamSchemeAndPort(t *testing.T) {
	cases := []struct {
		upstream string
		dial     string
		tls      bool
	}{
		{"http://app:8000", "app:8000", false},
		{"http://app", "app:80", false},
		{"https://app:8443", "app:8443", true},
		{"https://app", "app:443", true},
		{"https://[::1]", "[::1]:443", true},
	}
	for _, tc := range cases {
		t.Run(tc.upstream, func(t *testing.T) {
			srv := compiledProxyServer(t, "version: v1beta1\nroutes:\n  - upstream: "+tc.upstream+"\n")
			handle := srv["routes"].([]any)[0].(map[string]any)["handle"].([]any)
			var proxy map[string]any
			for _, h := range handle {
				if m := h.(map[string]any); m["handler"] == "reverse_proxy" {
					proxy = m
				}
			}
			dial := proxy["upstreams"].([]any)[0].(map[string]any)["dial"]
			if dial != tc.dial {
				t.Errorf("dial = %v, want %v", dial, tc.dial)
			}
			transport := proxy["transport"].(map[string]any)
			tlsBlock, hasTLS := transport["tls"]
			if hasTLS != tc.tls {
				t.Errorf("tls present = %v, want %v", hasTLS, tc.tls)
			}
			if hasTLS {
				m, _ := tlsBlock.(map[string]any)
				if _, ok := m["insecure_skip_verify"]; ok {
					t.Error("tls must not set insecure_skip_verify")
				}
			}
		})
	}
}

// Upstream URLs carrying anything but scheme and host are rejected.
func TestValidateUpstreamComponents(t *testing.T) {
	for _, up := range []string{
		"http://user:pw@app:8000", "http://user@app", "http://app/api", "http://app:8000/v1/",
		"http://app?x=1", "http://app#frag", "https://app/path",
	} {
		if _, err := loadYAMLErr("version: v1beta1\nroutes:\n  - upstream: " + up + "\n"); err == nil {
			t.Errorf("upstream %q: expected load error", up)
		}
	}
	for _, up := range []string{"http://app", "http://app/", "https://app:8443/"} {
		if _, err := loadYAMLErr("version: v1beta1\nroutes:\n  - upstream: " + up + "\n"); err != nil {
			t.Errorf("upstream %q: unexpected error %v", up, err)
		}
	}
}

// Auto-TLS modes leave Caddy's default protocol list (which includes
// HTTP/3); only plain-HTTP mode sets it, and it keeps h2c there.
func TestCompileProtocolsPerMode(t *testing.T) {
	const routes = "routes:\n  - upstream: http://app:8000\n"
	for _, tc := range []struct {
		name, yaml string
		want       []any
	}{
		{"mode 1", "version: v1beta1\nhost: example.com\n" + routes, nil},
		{"mode 2", "version: v1beta1\nroutes:\n  - match: {hosts: [a.example.com]}\n    upstream: http://app:8000\n", nil},
		{"mode 3", "version: v1beta1\nport: 8080\n" + routes, []any{"h1", "h2", "h2c"}},
	} {
		got := compiledProxyServer(t, tc.yaml)["protocols"]
		if !reflect.DeepEqual(got, any(tc.want)) && (tc.want != nil || got != nil) {
			t.Errorf("%s: protocols = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Caddy has no setting for these HTTP/2 limits, so none is emitted and
// setting one explicitly warns that it is ignored.
func TestHTTP2KeysDeprecated(t *testing.T) {
	const base = "version: v1beta1\nport: 8080\nroutes:\n  - upstream: http://app:8000\n"
	for _, key := range []string{"http2_max_concurrent_streams", "http2_max_continuation_frames", "http2_max_decoded_header_bytes"} {
		var buf bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		srv := compiledProxyServer(t, base+"global:\n  protocol:\n    "+key+": 5000\n")
		slog.SetDefault(prev)
		if !strings.Contains(buf.String(), key+" is deprecated") {
			t.Errorf("%s: no deprecation warning: %s", key, buf.String())
		}
		if _, ok := srv["max_header_bytes"]; ok {
			t.Errorf("%s: max_header_bytes must not be emitted", key)
		}
	}
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	compiledProxyServer(t, base)
	slog.SetDefault(prev)
	if strings.Contains(buf.String(), "deprecated") {
		t.Errorf("warned without the keys set: %s", buf.String())
	}
}

// `upstream_timeout` bounds the connect and the wait for response headers.
func TestCompileUpstreamTimeout(t *testing.T) {
	transportOf := func(yamlCfg string) map[string]any {
		srv := compiledProxyServer(t, yamlCfg)
		route := srv["routes"].([]any)[0].(map[string]any)
		for _, h := range route["handle"].([]any) {
			if m := h.(map[string]any); m["handler"] == "reverse_proxy" {
				return m["transport"].(map[string]any)
			}
		}
		t.Fatal("no reverse_proxy handler")
		return nil
	}
	tr := transportOf("version: v1beta1\nroutes:\n  - upstream: http://app:8000\n    upstream_timeout: 7s\n")
	for _, k := range []string{"dial_timeout", "response_header_timeout"} {
		if tr[k] != "7s" {
			t.Errorf("%s = %v, want 7s", k, tr[k])
		}
	}
	tr = transportOf("version: v1beta1\nroutes:\n  - upstream: http://app:8000\n")
	if tr["dial_timeout"] != "30s" || tr["response_header_timeout"] != "30s" {
		t.Errorf("default timeouts = %v / %v, want 30s", tr["dial_timeout"], tr["response_header_timeout"])
	}
}

// For an https upstream, `upstream_timeout` also bounds the TLS handshake:
// Caddy applies no handshake timeout unless one is set.
func TestCompileUpstreamTimeoutBoundsTLSHandshake(t *testing.T) {
	srv := compiledProxyServer(t, "version: v1beta1\nroutes:\n  - upstream: https://app:8443\n    upstream_timeout: 7s\n")
	route := srv["routes"].([]any)[0].(map[string]any)
	for _, h := range route["handle"].([]any) {
		m := h.(map[string]any)
		if m["handler"] != "reverse_proxy" {
			continue
		}
		tls, ok := m["transport"].(map[string]any)["tls"].(map[string]any)
		if !ok {
			t.Fatal("https upstream has no tls transport block")
		}
		if tls["handshake_timeout"] != "7s" {
			t.Errorf("handshake_timeout = %v, want 7s", tls["handshake_timeout"])
		}
		return
	}
	t.Fatal("no reverse_proxy handler")
}
