package cmd

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"

	"github.com/barbacana-waf/barbacana/internal/config"
	"github.com/barbacana-waf/barbacana/internal/metrics"
	"github.com/barbacana-waf/barbacana/internal/pipeline"
)

// TestAutoTLSPortsAndTerminalRoute runs a mode 1 config (host: localhost,
// Caddy's internal issuer) on high ports and checks what the real server does:
// plaintext requests are redirected to HTTPS and not proxied, HTTPS
// requests reach the upstream, and a request that matches no route gets 404
// without the terminal route swallowing the redirect.
func TestAutoTLSPortsAndTerminalRoute(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("upstream"))
	}))
	defer upstream.Close()

	httpPort, httpsPort := freePort(t), freePort(t)
	dir := t.TempDir()
	path := dir + "/waf.yaml"
	body := fmt.Sprintf("version: v1beta1\nhost: localhost\ndata_dir: %s\nroutes:\n  - id: app\n    upstream: %s\n    match:\n      paths: [\"/app/*\"]\n", dir+"/data", upstream.URL)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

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
	raw, err := config.Compile(cfg, resolved)
	if err != nil {
		t.Fatal(err)
	}

	// Remap the standard ports and keep the test from touching the trust store.
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	app := root["apps"].(map[string]any)["http"].(map[string]any)
	app["http_port"], app["https_port"] = httpPort, httpsPort
	srv := app["servers"].(map[string]any)["proxy"].(map[string]any)
	var listen []string
	for _, l := range srv["listen"].([]any) {
		switch l {
		case ":443":
			listen = append(listen, fmt.Sprintf(":%d", httpsPort))
		case ":80":
			listen = append(listen, fmt.Sprintf(":%d", httpPort))
		default:
			t.Fatalf("unexpected listen address %v", l)
		}
	}
	srv["listen"] = listen
	root["apps"].(map[string]any)["pki"] = map[string]any{"certificate_authorities": map[string]any{
		"local": map[string]any{"install_trust": false},
	}}
	raw, err = json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(raw, false); err != nil {
		t.Fatalf("start caddy: %v", err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })

	client := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	get := func(url string) (*http.Response, string) {
		t.Helper()
		resp, err := client.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp, string(b)
	}

	// Plaintext on the HTTP port: redirect, never the upstream.
	resp, b := get(fmt.Sprintf("http://localhost:%d/app/x", httpPort))
	if resp.StatusCode < 300 || resp.StatusCode > 399 || b == "upstream" {
		t.Fatalf("plaintext /app/x = %d %q, want a redirect to HTTPS", resp.StatusCode, b)
	}
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, "https://localhost") {
		t.Errorf("Location = %q, want an https://localhost URL", loc)
	}
	resp, _ = get(fmt.Sprintf("http://localhost:%d/nowhere", httpPort))
	if resp.StatusCode < 300 || resp.StatusCode > 399 {
		t.Errorf("plaintext /nowhere = %d, want a redirect, not the terminal 404", resp.StatusCode)
	}

	// HTTPS: matched route proxies, unmatched gets 404. The internal
	// issuer signs the certificate asynchronously, so wait for it.
	for i := 0; i < 100; i++ {
		resp, err := client.Get(fmt.Sprintf("https://localhost:%d/app/x", httpsPort))
		if err == nil {
			_ = resp.Body.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	resp, b = get(fmt.Sprintf("https://localhost:%d/app/x", httpsPort))
	if resp.StatusCode != 200 || b != "upstream" {
		t.Errorf("https /app/x = %d %q, want 200 upstream", resp.StatusCode, b)
	}
	resp, b = get(fmt.Sprintf("https://localhost:%d/nowhere", httpsPort))
	if resp.StatusCode != 404 || !strings.Contains(b, "not found") {
		t.Errorf("https /nowhere = %d %q, want 404", resp.StatusCode, b)
	}
}
