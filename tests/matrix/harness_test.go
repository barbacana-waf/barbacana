//go:build matrix && !windows

package matrix

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// ---------------------------------------------------------------- upstream

// journalEntry is what the upstream saw for one request, decoded the way a
// typical backend decodes it.
type journalEntry struct {
	ID        string
	Method    string
	Target    string
	Headers   http.Header
	BodyHash  string
	BodyLen   int
	Query     url.Values
	Form      url.Values
	Multipart url.Values
	JSON      map[string]any
	Cookies   map[string]string
}

type upstream struct {
	srv  *http.Server
	addr string

	mu      sync.Mutex
	journal map[string][]*journalEntry
	leaks   map[string]*respSpec
}

var idInURI = regexp.MustCompile(`m[xs]\d{5}`)

func caseID(r *http.Request) string {
	if id := r.Header.Get("X-Request-Id"); id != "" {
		return id
	}
	return idInURI.FindString(r.RequestURI)
}

func startUpstream(t *testing.T) *upstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("upstream listen: %v", err)
	}
	u := &upstream{addr: ln.Addr().String(), journal: map[string][]*journalEntry{}, leaks: map[string]*respSpec{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/leak", u.serveLeak)
	mux.HandleFunc("/", u.serve)
	u.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = u.srv.Serve(ln) }()
	t.Cleanup(func() { _ = u.srv.Close() })
	return u
}

func (u *upstream) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	sum := sha256.Sum256(body)
	e := &journalEntry{
		ID: caseID(r), Method: r.Method, Target: r.RequestURI, Headers: r.Header.Clone(),
		BodyHash: hex.EncodeToString(sum[:]), BodyLen: len(body),
		Cookies: map[string]string{},
	}
	e.Query, _ = url.ParseQuery(r.URL.RawQuery)
	for _, c := range r.Cookies() {
		e.Cookies[c.Name] = c.Value
	}
	mt, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch {
	case mt == "application/x-www-form-urlencoded":
		e.Form, _ = url.ParseQuery(string(body))
	case mt == "application/json":
		_ = json.Unmarshal(body, &e.JSON)
	case mt == "multipart/form-data":
		e.Multipart = url.Values{}
		mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		for {
			p, err := mr.NextPart()
			if err != nil {
				break
			}
			if p.FileName() == "" {
				v, _ := io.ReadAll(p)
				e.Multipart.Add(p.FormName(), string(v))
			}
		}
	}
	u.mu.Lock()
	u.journal[e.ID] = append(u.journal[e.ID], e)
	u.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Upstream-Id", e.ID)
	_ = json.NewEncoder(w).Encode(map[string]any{"upstream_marker": "UPSTREAM-" + e.ID, "body_sha256": e.BodyHash})
}

// leakMarker is appended to every leaking response; the client must never
// see it.
const leakMarker = "MXLEAK"

func (u *upstream) serveLeak(w http.ResponseWriter, r *http.Request) {
	id := caseID(r)
	u.mu.Lock()
	spec := u.leaks[id]
	u.journal[id] = append(u.journal[id], &journalEntry{ID: id, Method: r.Method, Target: r.RequestURI})
	u.mu.Unlock()
	if spec == nil {
		http.Error(w, "no leak registered", http.StatusNotFound)
		return
	}
	ct := "text/html"
	for k, v := range spec.Headers {
		if strings.EqualFold(k, "Content-Type") {
			ct = v
			continue
		}
		w.Header().Set(k, v)
	}
	w.Header().Set("Content-Type", ct)
	status := spec.Status
	if status == 0 {
		status = 200
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, spec.Body+" "+leakMarker+id)
}

func (u *upstream) registerLeak(id string, s *respSpec) {
	u.mu.Lock()
	u.leaks[id] = s
	u.mu.Unlock()
}

func (u *upstream) entries(id string) []*journalEntry {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]*journalEntry(nil), u.journal[id]...)
}

// ---------------------------------------------------------------- WAF

type auditEntry struct {
	RequestID  string
	Protection []string
	Rules      []int // matched rule ids, as the audit entry lists them
	Score      int   // anomaly score the request phase reported (0 when absent)
	Action     string
	Status     int
}

// instance is one running barbacana process with its audit log.
type instance struct {
	name string
	addr string
	cmd  *exec.Cmd
	cfg  string

	mu    sync.Mutex
	audit map[string][]auditEntry
	out   bytes.Buffer
}

func (in *instance) ingest(line string) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.out.Len() < 1<<20 {
		in.out.WriteString(line + "\n")
	}
	if !strings.HasPrefix(line, "{") {
		return
	}
	var doc struct {
		HTTPRequest struct {
			UID string `json:"uid"`
		} `json:"http_request"`
		StatusCode  int    `json:"status_code"`
		Disposition string `json:"disposition"`
		RiskScore   int    `json:"risk_score"`
		Barbacana   struct {
			Matched []string `json:"matched_protections"`
			Rules   []string `json:"matched_rules"`
		} `json:"barbacana"`
	}
	if json.Unmarshal([]byte(line), &doc) != nil || doc.HTTPRequest.UID == "" {
		return
	}
	var rules []int
	for _, r := range doc.Barbacana.Rules {
		if n, err := strconv.Atoi(r); err == nil {
			rules = append(rules, n)
		}
	}
	in.audit[doc.HTTPRequest.UID] = append(in.audit[doc.HTTPRequest.UID], auditEntry{
		RequestID: doc.HTTPRequest.UID, Protection: doc.Barbacana.Matched, Rules: rules, Score: doc.RiskScore,
		Action: doc.Disposition, Status: doc.StatusCode,
	})
}

// auditFor waits for the audit entry of a request. The WAF writes it before
// or just after the response, so the wait is short.
func (in *instance) auditFor(id string, wait time.Duration) []auditEntry {
	deadline := time.Now().Add(wait)
	for {
		in.mu.Lock()
		e := append([]auditEntry(nil), in.audit[id]...)
		in.mu.Unlock()
		if len(e) > 0 || time.Now().After(deadline) {
			return e
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func wafBinary(t *testing.T) string {
	t.Helper()
	bin := os.Getenv("MATRIX_BIN")
	if bin == "" {
		bin = filepath.Join(repoRoot(t), "barbacana")
	}
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("barbacana binary not found at %s: run 'make build' first", bin)
	}
	return bin
}

// startWAF writes cfg (with %PORT% and %UPSTREAM% filled in) and starts the
// binary. It returns when the port accepts connections.
func startWAF(t *testing.T, name, cfgTemplate string, up *upstream) *instance {
	t.Helper()
	dir := t.TempDir()
	port := freePort(t)
	cfg := strings.NewReplacer("%PORT%", fmt.Sprint(port), "%UPSTREAM%", "http://"+up.addr, "%DIR%", dir).Replace(cfgTemplate)
	cfgFile := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgFile, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, wafBinary(t), "--config", cfgFile)
	cmd.Dir = repoRoot(t)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	in := &instance{name: name, addr: fmt.Sprintf("127.0.0.1:%d", port), cmd: cmd, cfg: cfg, audit: map[string][]auditEntry{}}
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start %s: %v", name, err)
	}
	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 1<<20), 8<<20)
		for sc.Scan() {
			in.ingest(sc.Text())
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
	})
	deadline := time.Now().Add(30 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", in.addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
			return in
		}
		if time.Now().After(deadline) {
			in.mu.Lock()
			defer in.mu.Unlock()
			t.Fatalf("WAF %s not ready:\n%s", name, in.out.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
}
