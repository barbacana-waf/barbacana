package cmd

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	_ "github.com/caddyserver/caddy/v2/modules/standard"

	"github.com/barbacana-waf/barbacana/internal/config"
	"github.com/barbacana-waf/barbacana/internal/metrics"
	"github.com/barbacana-waf/barbacana/internal/pipeline"
	_ "github.com/barbacana-waf/barbacana/internal/protections/crs"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

// startServer brings the proxy up the way runServe does and returns a
// reloader for the running config.
func startServer(t *testing.T, path string, logger *slog.Logger) *reloader {
	t.Helper()
	metrics.Init()
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := config.Resolve(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := pipeline.RegisterConfigs(resolved); err != nil {
		t.Fatal(err)
	}
	caddyJSON, err := config.Compile(cfg, resolved)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(caddyJSON, false); err != nil {
		t.Fatalf("start caddy: %v", err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })
	return &reloader{path: path, logger: logger, cfg: cfg, resolved: resolved}
}

// noKeepAlive keeps the client from reusing a pooled connection that the
// previous server generation closes while draining after a reload, which
// surfaces as a spurious EOF unrelated to what is being tested.
var noKeepAlive = &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}

func post(t *testing.T, port int) int {
	t.Helper()
	resp, err := noKeepAlive.Post(fmt.Sprintf("http://127.0.0.1:%d/x", port), "application/json", strings.NewReader(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func TestReloadAppliesProtectionChanges(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	port := freePort(t)
	dir := t.TempDir()
	write := func(extra string) string {
		path := dir + "/waf.yaml"
		body := fmt.Sprintf("version: v1beta1\nport: %d\ndata_dir: %s\nroutes:\n  - id: app\n    upstream: %s\n%s",
			port, dir+"/data", upstream.URL, extra)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	path := write("")
	rl := startServer(t, path, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if got := post(t, port); got != http.StatusOK {
		t.Fatalf("before reload: POST = %d, want 200", got)
	}

	// A change that does not alter the Caddy JSON: only the route's accept
	// policy. An unforced caddy.Load would skip it as "unchanged".
	write("    accept:\n      methods: [GET, HEAD]\n")
	if err := rl.reload(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := post(t, port); got != http.StatusMethodNotAllowed {
		t.Fatalf("after reload: POST = %d, want 405 (reload did not apply the new accept.methods)", got)
	}

	// A config that parses and compiles but fails when Caddy provisions the
	// handler (the OpenAPI spec file is read there). The running config must
	// keep serving and the registry must keep describing it.
	applied := &rl.resolved[0]
	write("    openapi:\n      spec: " + dir + "/missing-spec.yaml\n")
	if err := rl.reload(); err == nil {
		t.Fatal("reload with a missing OpenAPI spec: expected an error")
	}
	if got := post(t, port); got != http.StatusMethodNotAllowed {
		t.Fatalf("after failed reload: POST = %d, want 405 (running config changed)", got)
	}
	if rl.resolved[0].Accept.Methods[0] != "GET" || &rl.resolved[0] != applied {
		t.Error("reloader replaced its current config after a failed reload")
	}
	if pipeline.GetConfig("app") != applied {
		t.Error("route registry was left holding the config of the failed reload")
	}

	// And a later good reload still works.
	write("")
	if err := rl.reload(); err != nil {
		t.Fatalf("reload after a failed one: %v", err)
	}
	if got := post(t, port); got != http.StatusOK {
		t.Fatalf("after recovery reload: POST = %d, want 200", got)
	}
}

func TestReloadRejectsRouteIDCollision(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	port := freePort(t)
	dir := t.TempDir()
	path := dir + "/waf.yaml"
	write := func(routes string) {
		body := fmt.Sprintf("version: v1beta1\nport: %d\ndata_dir: %s\nroutes:\n%s", port, dir+"/data", routes)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	route := func(id, p string) string {
		return fmt.Sprintf("  - id: %s\n    upstream: %s\n    match:\n      paths: [%q]\n", id, upstream.URL, p)
	}
	write(route("one", "/one/*"))
	rl := startServer(t, path, slog.New(slog.NewTextHandler(io.Discard, nil)))
	applied := &rl.resolved[0]

	// The second route has no id and generates "one" from its path.
	write(route("one", "/one/*") + "  - upstream: " + upstream.URL + "\n    match:\n      paths: [\"/one\"]\n")
	err := rl.reload()
	if err == nil || !strings.Contains(err.Error(), "explicit id") {
		t.Fatalf("reload with colliding route ids: err = %v, want an explicit-id error", err)
	}
	if &rl.resolved[0] != applied || pipeline.GetConfig("one") != applied {
		t.Error("previous routes are no longer active after the rejected reload")
	}
	resp, err := noKeepAlive.Get(fmt.Sprintf("http://127.0.0.1:%d/one/x", port))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET /one/x = %d, want 200", resp.StatusCode)
	}
}

func TestUnmatchedRequestGets404(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	port := freePort(t)
	dir := t.TempDir()
	path := dir + "/waf.yaml"
	body := fmt.Sprintf("version: v1beta1\nport: %d\ndata_dir: %s\nroutes:\n  - id: app\n    upstream: %s\n    match:\n      paths: [\"/app/*\"]\n",
		port, dir+"/data", upstream.URL)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	startServer(t, path, slog.New(slog.NewTextHandler(io.Discard, nil)))

	for p, want := range map[string]int{"/app/x": 200, "/other": 404} {
		resp, err := noKeepAlive.Get(fmt.Sprintf("http://127.0.0.1:%d%s", port, p))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET %s = %d, want %d", p, resp.StatusCode, want)
		}
	}
}

// An upstream that accepts the request and never sends response headers
// is cut off after upstream_timeout.
func TestUpstreamTimeoutCutsOffSilentUpstream(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer upstream.Close()
	defer close(release)

	port := freePort(t)
	dir := t.TempDir()
	path := dir + "/waf.yaml"
	body := fmt.Sprintf("version: v1beta1\nport: %d\ndata_dir: %s\nroutes:\n  - id: app\n    upstream: %s\n    upstream_timeout: 1s\n",
		port, dir+"/data", upstream.URL)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	startServer(t, path, slog.New(slog.NewTextHandler(io.Discard, nil)))

	start := time.Now()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 10 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/x", port))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 500 {
		t.Errorf("status = %d, want a 5xx from the timed-out upstream", resp.StatusCode)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("response took %v, want about 1s", d)
	}
}

// An https upstream that accepts the TCP connection and never answers the
// TLS handshake is cut off after upstream_timeout too.
func TestUpstreamTimeoutCutsOffStalledTLSHandshake(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	var conns []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Hold the connection open and never reply.
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
		}
	}()
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	}()

	port := freePort(t)
	dir := t.TempDir()
	path := dir + "/waf.yaml"
	body := fmt.Sprintf("version: v1beta1\nport: %d\ndata_dir: %s\nroutes:\n  - id: app\n    upstream: https://%s\n    upstream_timeout: 1s\n",
		port, dir+"/data", ln.Addr().String())
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	startServer(t, path, slog.New(slog.NewTextHandler(io.Discard, nil)))

	start := time.Now()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 10 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/x", port))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 500 {
		t.Errorf("status = %d, want a 5xx from the stalled handshake", resp.StatusCode)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("response took %v, want about 1s", d)
	}
}

// A reload that changes a restart-only setting fails as a whole, names
// the setting, and leaves the running routes untouched.
func TestReloadRejectsRestartOnlyChanges(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	port := freePort(t)
	dir := t.TempDir()
	write := func(top, routeExtra string) {
		body := fmt.Sprintf("version: v1beta1\nport: %d\ndata_dir: %s\n%sroutes:\n  - id: app\n    upstream: %s\n%s",
			port, dir+"/data", top, upstream.URL, routeExtra)
		if err := os.WriteFile(dir+"/waf.yaml", []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("", "")
	rl := startServer(t, dir+"/waf.yaml", slog.New(slog.NewTextHandler(io.Discard, nil)))
	applied := &rl.resolved[0]
	running := rl.cfg

	const methodsGetOnly = "    accept:\n      methods: [GET, HEAD]\n"
	for _, tc := range []struct{ field, top string }{
		{"metrics_port", "metrics_port: 9191\n"},
		{"health_port", "health_port: 9192\n"},
		{"tracing", "tracing:\n  enabled: true\n  endpoint: collector:4317\n"},
		{"audit_log.format", "audit_log:\n  format: ecs\n"},
	} {
		// The route change alongside it must not be applied either.
		write(tc.top, methodsGetOnly)
		err := rl.reload()
		if err == nil || !strings.Contains(err.Error(), tc.field) || !strings.Contains(err.Error(), "restart") {
			t.Fatalf("%s: reload error = %v, want one naming the field and a restart", tc.field, err)
		}
		if got := post(t, port); got != http.StatusOK {
			t.Errorf("%s: POST = %d after the failed reload, want 200 (routes changed)", tc.field, got)
		}
		if &rl.resolved[0] != applied || rl.cfg != running || pipeline.GetConfig("app") != applied {
			t.Errorf("%s: reloader or registry state changed by the failed reload", tc.field)
		}
	}

	// A routes-only change still reloads.
	write("", methodsGetOnly)
	if err := rl.reload(); err != nil {
		t.Fatalf("routes-only reload: %v", err)
	}
	if got := post(t, port); got != http.StatusMethodNotAllowed {
		t.Errorf("routes-only reload: POST = %d, want 405", got)
	}
}
