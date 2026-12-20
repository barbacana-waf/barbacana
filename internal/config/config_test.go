package config

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLoadMinimal(t *testing.T) {
	c := loadYAML(t, "version: v1beta1\nroutes:\n  - upstream: http://app:8000\n")

	if len(c.Hosts) != 0 {
		t.Errorf("Hosts = %v, want empty (mode 3)", c.Hosts)
	}
	if c.Port != 8080 {
		t.Errorf("Port = %d, want 8080 (mode 3 default)", c.Port)
	}
	if c.HealthPort != 0 {
		t.Errorf("HealthPort = %d, want 0 (disabled by default)", c.HealthPort)
	}
	if c.MetricsPort != 0 {
		t.Errorf("MetricsPort = %d, want 0 (disabled by default)", c.MetricsPort)
	}
	if c.Global.Mode != ModeBlocking {
		t.Errorf("global.mode = %q, want %q (default)", c.Global.Mode, ModeBlocking)
	}
	if len(c.Routes) != 1 || c.Routes[0].Upstream != "http://app:8000" {
		t.Errorf("Routes = %+v", c.Routes)
	}
	// Verify defaults were applied to global
	if *c.Global.Inspection.JSONDepth != 20 {
		t.Errorf("inspection.json_depth = %d, want 20", *c.Global.Inspection.JSONDepth)
	}
}

func TestLoadFullConfig(t *testing.T) {
	yaml := `
version: v1beta1
host: api.example.com

global:
  mode: blocking
  disable:
    - scanner-detection
  accept:
    methods: [GET, POST, PUT, DELETE]
    max_body_size: 50MB
  inspection:
    json_depth: 15
  response_headers:
    inject:
      response-headers-add-csp: "default-src 'self'"
    strip_extra:
      - X-Custom-Backend-Id

routes:
  - id: uploads
    match:
      paths: ["/upload/*"]
    upstream: http://uploads:8000
    accept:
      content_types: [multipart/form-data]
      max_body_size: 500MB
    multipart:
      file_limit: 50
      file_size: 100MB
      allowed_types:
        - image/png
        - image/jpeg
      double_extension: true
    inspection:
      max_inspect_size: 256KB
    disable:
      - cross-site-scripting-script-tags

  - id: graphql
    match:
      paths: ["/graphql"]
    upstream: http://gql:4000
    accept:
      content_types: [application/json]
    inspection:
      json_depth: 40
      json_keys: 5000
`
	c := loadYAML(t, yaml)

	if c.Global.Mode != ModeBlocking {
		t.Errorf("global.mode = %q, want %q", c.Global.Mode, ModeBlocking)
	}
	if len(c.Routes) != 2 {
		t.Fatalf("want 2 routes, got %d", len(c.Routes))
	}
	if c.Routes[0].ID != "uploads" {
		t.Errorf("route 0 id = %q", c.Routes[0].ID)
	}
	if c.Routes[1].ID != "graphql" {
		t.Errorf("route 1 id = %q", c.Routes[1].ID)
	}
}

func TestLoadMultiRoute(t *testing.T) {
	yaml := `
version: v1beta1

global:
  mode: blocking

routes:
  - id: public-api
    match:
      hosts: [api.example.com]
      paths: ["/v1/*"]
    upstream: http://api-backend:8000
    accept:
      content_types: [application/json]
      methods: [GET, POST, PUT, DELETE]
    rewrite:
      strip_prefix: /v1

  - id: admin
    match:
      hosts: [admin.example.com]
    upstream: http://admin-backend:8000
    cors:
      allow_origins: ["https://admin.example.com"]
      allow_credentials: true

  - id: legacy-php
    match:
      hosts: [legacy.example.com]
      paths: ["/legacy/*"]
    upstream: http://legacy:80
    rewrite:
      strip_prefix: /legacy
      add_prefix: /app
    disable:
      - php-injection
      - http-compliance-null-bytes
    mode: detect_only
`
	c := loadYAML(t, yaml)
	if len(c.Routes) != 3 {
		t.Fatalf("want 3 routes, got %d", len(c.Routes))
	}
	// Mode 2: no top-level host, port unset.
	if len(c.Hosts) != 0 {
		t.Errorf("Hosts = %v, want empty (mode 2)", c.Hosts)
	}
	if c.Port != 0 {
		t.Errorf("Port = %d, want 0 (mode 2)", c.Port)
	}
}

func TestValidateVersions(t *testing.T) {
	cases := []struct {
		version string
		ok      bool
	}{
		{"v1beta1", true},
		{"v1alpha1", true},
		{"v1", false},
		{"v2", false},
		{"V1BETA1", false},
		{"beta", false},
		{`""`, false},
	}
	for _, tc := range cases {
		t.Run(tc.version, func(t *testing.T) {
			_, err := loadYAMLErr("version: " + tc.version + "\nroutes:\n  - upstream: http://app:8000\n")
			if tc.ok && err != nil {
				t.Fatalf("version %s should be accepted: %v", tc.version, err)
			}
			if !tc.ok {
				if err == nil {
					t.Fatalf("version %s should be rejected", tc.version)
				}
				want := `version: expected one of "v1beta1", "v1alpha1"`
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error = %v, want it to contain %q", err, want)
				}
			}
		})
	}
}

func TestLoadV1Beta1(t *testing.T) {
	c := loadYAML(t, "version: v1beta1\nroutes:\n  - upstream: http://app:8000\n")
	if c.Version != VersionV1Beta1 {
		t.Errorf("Version = %q, want %q", c.Version, VersionV1Beta1)
	}
}

func TestValidateRejectsUnknownProtection(t *testing.T) {
	_, err := loadYAMLErr("version: v1beta1\nroutes:\n  - upstream: http://app:8000\n    disable:\n      - sql-injetcion\n")
	if err == nil {
		t.Fatal("expected unknown protection error")
	}
	if !strings.Contains(err.Error(), "sql-injetcion") {
		t.Errorf("error should mention the bad name, got: %v", err)
	}
	if !strings.Contains(err.Error(), "sql-injection") {
		t.Errorf("error should suggest sql-injection, got: %v", err)
	}
}

func TestValidateRejectsBadBodySize(t *testing.T) {
	_, err := loadYAMLErr("version: v1beta1\nroutes:\n  - upstream: http://app:8000\nglobal:\n  accept:\n    max_body_size: 2GB\n")
	if err == nil {
		t.Fatal("expected body size validation error")
	}
	if !strings.Contains(err.Error(), "max_body_size") {
		t.Errorf("error should mention max_body_size, got: %v", err)
	}
}

func TestValidateRejectsCORSWildcardWithCredentials(t *testing.T) {
	yaml := `
version: v1beta1
routes:
  - upstream: http://app:8000
    cors:
      allow_origins: ["*"]
      allow_credentials: true
`
	_, err := loadYAMLErr(yaml)
	if err == nil {
		t.Fatal("expected CORS validation error")
	}
	if !strings.Contains(err.Error(), "allow_credentials") {
		t.Errorf("error should mention credentials, got: %v", err)
	}
}

func TestResolveMinimal(t *testing.T) {
	c := loadYAML(t, "version: v1beta1\nroutes:\n  - upstream: http://app:8000\n")
	routes, err := Resolve(c)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(routes) != 1 {
		t.Fatalf("want 1 resolved route, got %d", len(routes))
	}
	r := routes[0]
	if r.Mode != ModeBlocking {
		t.Errorf("resolved route should inherit mode=%q from global, got %q", ModeBlocking, r.Mode)
	}
	if r.Accept.MaxBodySize != 10*1024*1024 {
		t.Errorf("MaxBodySize = %d, want 10MB", r.Accept.MaxBodySize)
	}
	if r.UpstreamTimeout != 30*time.Second {
		t.Errorf("UpstreamTimeout = %v, want 30s", r.UpstreamTimeout)
	}
	if r.Inspection.EvaluationTimeout != 50*time.Millisecond {
		t.Errorf("EvaluationTimeout = %v, want 50ms", r.Inspection.EvaluationTimeout)
	}
}

func TestResolveContentTypeGating(t *testing.T) {
	yaml := `
version: v1beta1
routes:
  - upstream: http://app:8000
    accept:
      content_types: [application/json]
`
	c := loadYAML(t, yaml)
	routes, err := Resolve(c)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	r := routes[0]
	if !r.RunJSONParser {
		t.Error("JSON parser should be active for JSON-only route")
	}
	if r.RunXMLParser {
		t.Error("XML parser should be inactive for JSON-only route")
	}
	if r.RunMultipartParser {
		t.Error("Multipart parser should be inactive for JSON-only route")
	}
}

func TestResolveContentTypeGatingAllParsers(t *testing.T) {
	c := loadYAML(t, "version: v1beta1\nroutes:\n  - upstream: http://app:8000\n")
	routes, err := Resolve(c)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	r := routes[0]
	if !r.RunJSONParser || !r.RunXMLParser || !r.RunMultipartParser || !r.RunFormParser {
		t.Error("all parsers should be active when content_types is empty")
	}
}

func TestResolveDisableExpansion(t *testing.T) {
	yaml := `
version: v1beta1
global:
  disable:
    - sql-injection
routes:
  - upstream: http://app:8000
    disable:
      - http-compliance-null-bytes
`
	c := loadYAML(t, yaml)
	routes, err := Resolve(c)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	r := routes[0]
	if !r.Disable["sql-injection"] {
		t.Error("L2 sql-injection should be disabled")
	}
	if !r.Disable["sql-injection-union-select"] {
		t.Error("leaf sql-injection-union-select should be disabled via L2")
	}
	if !r.Disable["http-compliance-null-bytes"] {
		t.Error("http-compliance-null-bytes should be disabled via route disable")
	}
}

func TestCompileHasProxyServer(t *testing.T) {
	c := &Config{Version: "v1beta1"}
	applyDefaults(c)
	c.Routes = []Route{{Upstream: "http://app:8000", UpstreamTimeout: "30s"}}

	raw, err := Compile(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Apps struct {
			HTTP struct {
				Servers map[string]json.RawMessage `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if _, ok := got.Apps.HTTP.Servers["proxy"]; !ok {
		t.Errorf("missing proxy server in compiled config")
	}
}

func TestDataDirDefault(t *testing.T) {
	c := &Config{Version: "v1beta1"}
	applyDefaults(c)
	if c.DataDir != "/data/barbacana" {
		t.Errorf("DataDir = %q, want /data/barbacana", c.DataDir)
	}
}

func TestDataDirExplicitOverride(t *testing.T) {
	c := loadYAML(t, "version: v1beta1\ndata_dir: /tmp/foo\nroutes:\n  - upstream: http://app:8000\n")
	if c.DataDir != "/tmp/foo" {
		t.Errorf("DataDir = %q, want /tmp/foo", c.DataDir)
	}
}

func TestValidateDataDirWritable(t *testing.T) {
	dir := t.TempDir()
	var errs []string
	validateDataDir(dir, true, &errs)
	if len(errs) != 0 {
		t.Errorf("writable dir should produce no errors, got: %v", errs)
	}
}

func TestValidateDataDirMissing(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	var errs []string
	validateDataDir(missing, true, &errs)
	if len(errs) != 0 {
		t.Errorf("missing dir should warn (no errors), got: %v", errs)
	}
}

func TestValidateDataDirMissingWarnsOnlyWithAutoTLS(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	for _, tc := range []struct {
		autoTLS  bool
		wantWarn bool
	}{{true, true}, {false, false}} {
		var buf bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		var errs []string
		validateDataDir(missing, tc.autoTLS, &errs)
		slog.SetDefault(prev)
		if len(errs) != 0 {
			t.Errorf("autoTLS=%v: unexpected errors: %v", tc.autoTLS, errs)
		}
		if got := strings.Contains(buf.String(), "data_dir does not exist"); got != tc.wantWarn {
			t.Errorf("autoTLS=%v: warning emitted = %v, want %v", tc.autoTLS, got, tc.wantWarn)
		}
	}
}

func TestValidateDataDirIsFile(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "regular-file")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var errs []string
	validateDataDir(filePath, true, &errs)
	if len(errs) == 0 {
		t.Fatal("expected error for non-directory path")
	}
	if !strings.Contains(errs[0], "is not a directory") {
		t.Errorf("error should mention 'is not a directory', got: %v", errs[0])
	}
}

func TestValidateDataDirNotWritable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod semantics differ on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses permission checks")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	var errs []string
	validateDataDir(dir, true, &errs)
	if len(errs) == 0 {
		t.Fatal("expected error for non-writable dir")
	}
	if !strings.Contains(errs[0], "not writable") {
		t.Errorf("error should mention 'not writable', got: %v", errs[0])
	}
}

func TestLoadModeSingleHost(t *testing.T) {
	c := loadYAML(t, "version: v1beta1\nhost: api.example.com\nroutes:\n  - upstream: http://app:8000\n")
	if len(c.Hosts) != 1 || c.Hosts[0] != "api.example.com" {
		t.Errorf("Hosts = %v, want [api.example.com]", c.Hosts)
	}
	if c.Port != 0 {
		t.Errorf("Port = %d, want 0 (mode 1)", c.Port)
	}
}

func TestLoadModeHostList(t *testing.T) {
	c := loadYAML(t, "version: v1beta1\nhost: [example.com, example.io]\nroutes:\n  - upstream: http://app:8000\n")
	want := []string{"example.com", "example.io"}
	if len(c.Hosts) != len(want) || c.Hosts[0] != want[0] || c.Hosts[1] != want[1] {
		t.Errorf("Hosts = %v, want %v", c.Hosts, want)
	}
	if c.Port != 0 {
		t.Errorf("Port = %d, want 0 (mode 1)", c.Port)
	}
}

func TestLoadModeMultiHost(t *testing.T) {
	yaml := `
version: v1beta1
routes:
  - match:
      hosts: [api.example.com]
    upstream: http://api:8000
  - match:
      hosts: [admin.example.com]
    upstream: http://admin:8000
`
	c := loadYAML(t, yaml)
	if len(c.Hosts) != 0 || c.Port != 0 {
		t.Errorf("mode 2 should leave Hosts and Port empty, got Hosts=%v Port=%d", c.Hosts, c.Port)
	}
}

func TestLoadHostEmptySequenceRejected(t *testing.T) {
	_, err := loadYAMLErr("version: v1beta1\nhost: []\nroutes:\n  - upstream: http://app:8000\n")
	if err == nil {
		t.Fatal("expected error for host: []")
	}
	if !strings.Contains(err.Error(), "must contain at least one hostname") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestLoadHostInvalidNodeKindRejected(t *testing.T) {
	_, err := loadYAMLErr("version: v1beta1\nhost: {a: b}\nroutes:\n  - upstream: http://app:8000\n")
	if err == nil {
		t.Fatal("expected error for host as a mapping")
	}
	if !strings.Contains(err.Error(), "must be a hostname string or a list of hostname strings") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidateRejectsDuplicateHostEntry(t *testing.T) {
	yaml := `
version: v1beta1
host: [example.com, example.com]
routes:
  - upstream: http://app:8000
`
	_, err := loadYAMLErr(yaml)
	if err == nil {
		t.Fatal("expected error: duplicate host entry")
	}
	if !strings.Contains(err.Error(), `"example.com" is listed more than once`) {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidateRejectsInvalidHostEntry(t *testing.T) {
	yaml := `
version: v1beta1
host: [example.com, "not a host!"]
routes:
  - upstream: http://app:8000
`
	_, err := loadYAMLErr(yaml)
	if err == nil {
		t.Fatal("expected error: invalid hostname in host list")
	}
	if !strings.Contains(err.Error(), `"not a host!" is not a valid hostname`) {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestLoadModePlainHTTPExplicit(t *testing.T) {
	c := loadYAML(t, "version: v1beta1\nport: 9000\nroutes:\n  - upstream: http://app:8000\n")
	if c.Port != 9000 {
		t.Errorf("Port = %d, want 9000", c.Port)
	}
}

func TestValidateRejectsHostAndPort(t *testing.T) {
	yaml := `
version: v1beta1
host: api.example.com
port: 8080
routes:
  - upstream: http://app:8000
`
	_, err := loadYAMLErr(yaml)
	if err == nil {
		t.Fatal("expected error: host and port are mutually exclusive")
	}
	if !strings.Contains(err.Error(), `"host" and "port" are mutually exclusive`) {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidateRejectsHostListAndPort(t *testing.T) {
	yaml := `
version: v1beta1
host: [example.com, example.io]
port: 8080
routes:
  - upstream: http://app:8000
`
	_, err := loadYAMLErr(yaml)
	if err == nil {
		t.Fatal("expected error: host list and port are mutually exclusive")
	}
	if !strings.Contains(err.Error(), `"host" and "port" are mutually exclusive`) {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidateRejectsHostAndRouteHosts(t *testing.T) {
	yaml := `
version: v1beta1
host: api.example.com
routes:
  - id: api
    match:
      hosts: [other.example.com]
    upstream: http://app:8000
`
	_, err := loadYAMLErr(yaml)
	if err == nil {
		t.Fatal("expected error: host and match.hosts are mutually exclusive")
	}
	if !strings.Contains(err.Error(), `"host" and "match.hosts" on route "api"`) {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidateRejectsHostListAndRouteHosts(t *testing.T) {
	yaml := `
version: v1beta1
host: [example.com, example.io]
routes:
  - id: api
    match:
      hosts: [other.example.com]
    upstream: http://app:8000
`
	_, err := loadYAMLErr(yaml)
	if err == nil {
		t.Fatal("expected error: host list and match.hosts are mutually exclusive")
	}
	if !strings.Contains(err.Error(), `"host" and "match.hosts" on route "api"`) {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidateRejectsPortAndRouteHosts(t *testing.T) {
	yaml := `
version: v1beta1
port: 8080
routes:
  - id: api
    match:
      hosts: [api.example.com]
    upstream: http://app:8000
`
	_, err := loadYAMLErr(yaml)
	if err == nil {
		t.Fatal("expected error: port and match.hosts are mutually exclusive")
	}
	if !strings.Contains(err.Error(), `"port" and "match.hosts" on route "api"`) {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidateRejectsOutOfRangePort(t *testing.T) {
	_, err := loadYAMLErr("version: v1beta1\nport: 70000\nroutes:\n  - upstream: http://app:8000\n")
	if err == nil {
		t.Fatal("expected port range error")
	}
	if !strings.Contains(err.Error(), "port must be between 1 and 65535") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestValidateRejectsDuplicatePorts(t *testing.T) {
	yaml := `
version: v1beta1
port: 8080
metrics_port: 8080
routes:
  - upstream: http://app:8000
`
	_, err := loadYAMLErr(yaml)
	if err == nil {
		t.Fatal("expected duplicate-port error")
	}
	if !strings.Contains(err.Error(), "port and metrics_port must differ") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestLoadObservabilityPortsOptIn(t *testing.T) {
	yaml := `
version: v1beta1
port: 8080
metrics_port: 9090
health_port: 8081
routes:
  - upstream: http://app:8000
`
	c := loadYAML(t, yaml)
	if c.MetricsPort != 9090 {
		t.Errorf("MetricsPort = %d, want 9090", c.MetricsPort)
	}
	if c.HealthPort != 8081 {
		t.Errorf("HealthPort = %d, want 8081", c.HealthPort)
	}
}

func TestValidateRejectsPartialRouteHosts(t *testing.T) {
	yaml := `
version: v1beta1
routes:
  - id: api
    match:
      hosts: [api.example.com]
    upstream: http://api:8000
  - id: uploads
    match:
      paths: ["/uploads/*"]
    upstream: http://uploads:8000
`
	_, err := loadYAMLErr(yaml)
	if err == nil {
		t.Fatal("expected error: every route must have match.hosts when any route does")
	}
	if !strings.Contains(err.Error(), `add match.hosts to route "uploads"`) {
		t.Errorf("error should tell the user to add match.hosts to the bare route, got: %v", err)
	}
	if !strings.Contains(err.Error(), `add "host" at the top level`) {
		t.Errorf("error should suggest top-level host as an alternative, got: %v", err)
	}
	if !strings.Contains(err.Error(), `"api"`) {
		t.Errorf("error should name the route that already has match.hosts, got: %v", err)
	}
}

func TestParseByteSize(t *testing.T) {
	cases := []struct {
		input string
		want  int64
	}{
		{"10MB", 10 * 1024 * 1024},
		{"16KB", 16 * 1024},
		{"128KB", 128 * 1024},
		{"1GB", 1024 * 1024 * 1024},
		{"512", 512},
		{"100B", 100},
	}
	for _, tc := range cases {
		t.Run(tc.input, func(t *testing.T) {
			got, err := parseByteSize(tc.input)
			if err != nil {
				t.Fatalf("parseByteSize(%q): %v", tc.input, err)
			}
			if got != tc.want {
				t.Errorf("parseByteSize(%q) = %d, want %d", tc.input, got, tc.want)
			}
		})
	}
}

func TestLevenshtein(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"sql-injection", "sql-injetcion", 2},
		{"xss", "xss", 0},
		{"abc", "def", 3},
	}
	for _, tc := range cases {
		got := levenshtein(tc.a, tc.b)
		if got != tc.want {
			t.Errorf("levenshtein(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

// helpers

func loadYAML(t *testing.T, content string) *Config {
	t.Helper()
	c, err := loadYAMLErr(content)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return c
}

func loadYAMLErr(content string) (*Config, error) {
	dir, err := os.MkdirTemp("", "barbacana-test-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "test.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return nil, err
	}
	return Load(path)
}

func TestValidateRejectsRoutesDir(t *testing.T) {
	_, err := loadYAMLErr("version: v1beta1\nroutes_dir: /etc/barbacana/routes.d\nroutes:\n  - upstream: http://app:8000\n")
	if err == nil {
		t.Fatal("expected routes_dir to be rejected")
	}
	if !strings.Contains(err.Error(), "routes_dir") {
		t.Errorf("error should mention routes_dir, got: %v", err)
	}
}

func TestValidateAcceptsWebDAVMethods(t *testing.T) {
	for _, m := range []string{"PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT"} {
		t.Run(m, func(t *testing.T) {
			_, err := loadYAMLErr("version: v1beta1\nroutes:\n  - upstream: http://app:8000\n    accept:\n      methods: [GET, " + m + "]\n")
			if err != nil {
				t.Errorf("method %s should be accepted: %v", m, err)
			}
		})
	}
}

func TestValidateRejectsUnknownMethod(t *testing.T) {
	_, err := loadYAMLErr("version: v1beta1\nroutes:\n  - upstream: http://app:8000\n    accept:\n      methods: [GET, PROPFNID]\n")
	if err == nil || !strings.Contains(err.Error(), "PROPFNID") {
		t.Fatalf("expected an invalid method error naming PROPFNID, got: %v", err)
	}
}

// `trusted_proxies` is validated and compiled to the server's trusted_proxies.
func TestValidateTrustedProxies(t *testing.T) {
	const base = "version: v1beta1\nroutes:\n  - upstream: http://app:8000\n"
	if _, err := loadYAMLErr(base + "trusted_proxies: [10.0.0.0/8, 192.168.1.5, \"fd00::/8\"]\nport: 8080\n"); err != nil {
		t.Fatalf("valid ranges rejected: %v", err)
	}
	for _, bad := range []string{"not-an-ip", "10.0.0.0/33", "10.0.0.0/", ""} {
		_, err := loadYAMLErr(base + "port: 8080\ntrusted_proxies: [\"" + bad + "\"]\n")
		if err == nil || !strings.Contains(err.Error(), "trusted_proxies") {
			t.Errorf("trusted_proxies %q: err = %v, want a trusted_proxies error", bad, err)
		}
	}
}

func TestCompileTrustedProxies(t *testing.T) {
	const base = "version: v1beta1\nport: 8080\nroutes:\n  - upstream: http://app:8000\n"
	if got, ok := compiledProxyServer(t, base)["trusted_proxies"]; ok {
		t.Errorf("trusted_proxies = %v by default, want the field omitted", got)
	}
	srv := compiledProxyServer(t, base+"trusted_proxies: [10.0.0.0/8, 192.168.1.5]\n")
	tp, ok := srv["trusted_proxies"].(map[string]any)
	if !ok {
		t.Fatalf("trusted_proxies missing or wrong shape: %v", srv["trusted_proxies"])
	}
	if tp["source"] != "static" {
		t.Errorf("source = %v, want static", tp["source"])
	}
	// Without strict mode the client address is the leftmost
	// X-Forwarded-For value, which the client controls.
	if srv["trusted_proxies_strict"] != float64(1) {
		t.Errorf("trusted_proxies_strict = %v, want 1", srv["trusted_proxies_strict"])
	}
	ranges, _ := tp["ranges"].([]any)
	if len(ranges) != 2 || ranges[0] != "10.0.0.0/8" || ranges[1] != "192.168.1.5" {
		t.Errorf("ranges = %v", tp["ranges"])
	}
}

func TestWarnRateLimitByIPBehindProxyWithoutTrustedProxies(t *testing.T) {
	const rl = "global:\n  rate_limit:\n    requests: 5\n    window: 1m\n    source: {type: ip}\n"
	for _, tc := range []struct {
		name, yaml string
		want       bool
	}{
		{"port, ip limit, no proxies", "port: 8080\n" + rl, true},
		{"trusted proxies set", "port: 8080\ntrusted_proxies: [10.0.0.0/8]\n" + rl, false},
		{"no rate limit", "port: 8080\n", false},
	} {
		var buf bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		_, err := loadYAMLErr("version: v1beta1\nroutes:\n  - upstream: http://app:8000\n" + tc.yaml)
		slog.SetDefault(prev)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := strings.Contains(buf.String(), "trusted_proxies"); got != tc.want {
			t.Errorf("%s: warning emitted = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// `backend.ttl` is still accepted but warns.
func TestRateLimitBackendTTLDeprecated(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	_, err := loadYAMLErr("version: v1beta1\nport: 8080\nroutes:\n  - upstream: http://app:8000\nglobal:\n  rate_limit:\n    requests: 5\n    window: 1m\n    source: {type: ip}\n    backend: {type: memory, ttl: 5m}\n")
	slog.SetDefault(prev)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "backend.ttl is deprecated") {
		t.Errorf("no deprecation warning: %s", buf.String())
	}
}

// The response window is its own setting: 128KB by default, overridable per
// route, independent of max_inspect_size.
func TestResponseInspectSizeDefaultAndOverride(t *testing.T) {
	c := loadYAML(t, `
version: v1beta1
global:
  inspection:
    max_inspect_size: 256KB
routes:
  - id: default
    match:
      paths: ["/a/*"]
    upstream: http://app:8000
  - id: wide
    match:
      paths: ["/b/*"]
    upstream: http://app:8000
    inspection:
      max_response_inspect_size: 1MB
`)
	routes, err := Resolve(c)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int64{"default": 128 * 1024, "wide": 1024 * 1024}
	for _, r := range routes {
		if w, ok := want[r.ID]; ok {
			if r.Inspection.MaxResponseInspectSize != w {
				t.Errorf("%s: max_response_inspect_size = %d, want %d", r.ID, r.Inspection.MaxResponseInspectSize, w)
			}
			if r.Inspection.MaxInspectSize != 256*1024 {
				t.Errorf("%s: max_inspect_size = %d, want %d", r.ID, r.Inspection.MaxInspectSize, 256*1024)
			}
		}
	}
}

func TestValidateRejectsBadResponseInspectSize(t *testing.T) {
	for _, v := range []string{"0", "11MB", "lots"} {
		_, err := loadYAMLErr("version: v1beta1\nroutes:\n  - upstream: http://app:8000\nglobal:\n  inspection:\n    max_response_inspect_size: " + v + "\n")
		if err == nil || !strings.Contains(err.Error(), "max_response_inspect_size") {
			t.Errorf("%s: want a max_response_inspect_size error, got %v", v, err)
		}
	}
}
