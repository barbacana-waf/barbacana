//go:build blackbox && !windows

// Package blackbox runs scenario-based functional tests against a compiled
// barbacana binary. Each scenario is a (config, Hurl tests) pair under
// scenarios/. The test boots a mock upstream once, then for every scenario
// starts the WAF, runs the Hurl files, and tears down the WAF.
//
// Run:
//
//	make test-blackbox              # summary output only
//	make test-blackbox VERBOSE=1    # stream hurl + WAF logs live
//	go test -tags=blackbox ./tests/blackbox/ -count=1
package blackbox

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// syncBuffer is a concurrent-safe io.Writer that accumulates output. Used
// to capture a child process's stdout+stderr so it can be replayed into
// t.Log only when a scenario fails. Plain bytes.Buffer is not safe against
// concurrent writes from the process's stdio pipes.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

// runStats counts what happened across the scenario suite so TestMain can
// print a summary after all subtests finish. Without this, non-verbose
// go-test output is only "ok <pkg>" with no scenario/hurl counts.
var runStats struct {
	sync.Mutex
	scenarios, scenariosPassed int
	hurlFiles                  int
}

func recordScenario(passed bool, hurlFileCount int) {
	runStats.Lock()
	defer runStats.Unlock()
	runStats.scenarios++
	if passed {
		runStats.scenariosPassed++
	}
	runStats.hurlFiles += hurlFileCount
}

// pkgDir is tests/blackbox, rootDir the repository root. Both are absolute
// and fixed in TestMain before anything changes directory.
var pkgDir, rootDir string

func TestMain(m *testing.M) {
	var err error
	if pkgDir, err = os.Getwd(); err != nil {
		fmt.Fprintln(os.Stderr, "getwd:", err)
		os.Exit(1)
	}
	rootDir = filepath.Join(pkgDir, "..", "..")
	// Change to repo root so config-relative paths (e.g. OpenAPI spec paths)
	// resolve correctly: the barbacana binary is launched from here.
	if err := os.Chdir(rootDir); err != nil {
		fmt.Fprintln(os.Stderr, "chdir to repo root:", err)
		os.Exit(1)
	}
	code := m.Run()
	stopUpstream()
	// go-test buffers everything the test binary writes to stdout/stderr
	// and only flushes it with -v or on failure — which defeats "tell me
	// how many tests ran" on a passing quiet run. Write the summary to
	// BLACKBOX_SUMMARY_FILE (set by the Makefile) so it can be printed
	// out-of-band regardless of go-test's verbosity, and without
	// duplicating on failure when the buffered stderr also gets flushed.
	if path := os.Getenv("BLACKBOX_SUMMARY_FILE"); path != "" && runStats.scenarios > 0 {
		var head string
		if runStats.scenariosPassed == runStats.scenarios {
			head = fmt.Sprintf("blackbox: %d request files across %d scenarios — all passed",
				runStats.hurlFiles, runStats.scenarios)
		} else {
			head = fmt.Sprintf("blackbox: %d/%d scenarios passed, %d request files executed",
				runStats.scenariosPassed, runStats.scenarios, runStats.hurlFiles)
		}
		body := "each scenario boots barbacana with its own config.yaml and runs its .hurl request suite end-to-end"
		_ = os.WriteFile(path, []byte(head+"\n"+body+"\n"), 0o644)
	}
	os.Exit(code)
}

const (
	wafAddr      = "localhost:18080"
	upstreamAddr = "localhost:19000"
	hostURL      = "http://" + wafAddr
	upstreamURL  = "http://" + upstreamAddr
)

// waitForPort polls the address until it accepts a TCP connection or the
// context is cancelled. Returns nil on success.
func waitForPort(ctx context.Context, addr string) error {
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("timeout waiting for %s: %w", addr, ctx.Err())
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// waitForPortDown polls until the address stops accepting connections or
// the context is cancelled.
func waitForPortDown(ctx context.Context, addr string) error {
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("timeout waiting for %s to close: %w", addr, ctx.Err())
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if err != nil {
			return nil // port is down
		}
		conn.Close()
		time.Sleep(50 * time.Millisecond)
	}
}

// startProcess launches a command tied to the context and directs its
// stdout+stderr to out. When the context is cancelled, the entire
// process group is killed (not just the leader) so that grandchildren
// — e.g. the compiled binary spawned by `go run` — are reaped too.
// Without the group kill, an orphaned grandchild keeps the test
// binary's inherited stderr pipe open, which makes `go test` report
// "Test I/O incomplete" and the exec package "WaitDelay expired
// before I/O complete" after a 60s hang. WaitDelay bounds how long
// exec is willing to block on pipe draining after the cancel fires.
// Returns after the command starts (but does NOT wait for it to exit).
func startProcess(ctx context.Context, t *testing.T, out io.Writer, name string, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = out
	cmd.Stderr = out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	return cmd
}

// scenarioDir returns the absolute path to the scenarios/ directory.
func scenarioDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(pkgDir, "scenarios")
}

// listScenarios returns sorted scenario directory names.
func listScenarios(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read scenarios dir: %v", err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names
}

// hurlFiles returns sorted .hurl file paths under dir/tests/.
func hurlFiles(t *testing.T, scenarioPath string) []string {
	t.Helper()
	pattern := filepath.Join(scenarioPath, "tests", "*.hurl")
	files, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatalf("glob %s: %v", pattern, err)
	}
	sort.Strings(files)
	return files
}

// requireHurl fails fast if hurl is not installed.
func requireHurl(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("hurl")
	if err != nil {
		t.Skip("hurl not installed — see https://hurl.dev")
	}
	return path
}

// requireBarbacana fails fast if the binary is not built.
func requireBarbacana(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(rootDir, "barbacana")
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("barbacana binary not found at %s — run 'make build' first", bin)
	}
	return bin
}

// The mock upstream lives for the whole test binary run. The first test
// that needs it starts it; TestMain stops it.
var upstreamProc struct {
	sync.Mutex
	cancel context.CancelFunc
	cmd    *exec.Cmd
}

func ensureUpstream(t *testing.T) {
	t.Helper()
	upstreamProc.Lock()
	defer upstreamProc.Unlock()
	if upstreamProc.cmd != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	// Run the package, not one file: the upstream spans several files.
	cmd := startProcess(ctx, t, os.Stderr, "go", "run", "./tests/blackbox/upstream")
	readyCtx, readyCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer readyCancel()
	if err := waitForPort(readyCtx, upstreamAddr); err != nil {
		cancel()
		_ = cmd.Wait()
		t.Fatalf("upstream not ready: %v", err)
	}
	upstreamProc.cancel, upstreamProc.cmd = cancel, cmd
}

func stopUpstream() {
	upstreamProc.Lock()
	defer upstreamProc.Unlock()
	if upstreamProc.cmd == nil {
		return
	}
	upstreamProc.cancel()
	_ = upstreamProc.cmd.Wait()
	upstreamProc.cmd = nil
}

// runSetup runs the scenario's setup.sh, if it has one.
func runSetup(t *testing.T, scenarioPath string) {
	t.Helper()
	setupScript := filepath.Join(scenarioPath, "setup.sh")
	if _, err := os.Stat(setupScript); err != nil {
		return
	}
	cmd := exec.Command("bash", setupScript)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("setup.sh: %v", err)
	}
}

// bootWAF starts barbacana with the given config and waits until it accepts
// connections on the WAF port. The returned stop function tears it down and
// waits for the port to be released; it is also registered with t.Cleanup,
// so calling it is optional. The WAF output is replayed into t.Log when the
// test ends.
func bootWAF(t *testing.T, configFile string) (stop func()) {
	t.Helper()
	barbacana := requireBarbacana(t)
	wafCtx, wafCancel := context.WithCancel(context.Background())
	wafLog := &syncBuffer{}
	wafCmd := startProcess(wafCtx, t, wafLog, barbacana, "--config", configFile)
	var once sync.Once
	stop = func() {
		once.Do(func() {
			wafCancel()
			_ = wafCmd.Wait()
			if out := strings.TrimSpace(wafLog.String()); out != "" {
				t.Logf("barbacana output:\n%s", out)
			}
			downCtx, downCancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer downCancel()
			if err := waitForPortDown(downCtx, wafAddr); err != nil {
				t.Logf("warning: WAF port did not release: %v", err)
			}
		})
	}
	t.Cleanup(stop)

	readyCtx, readyCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer readyCancel()
	if err := waitForPort(readyCtx, wafAddr); err != nil {
		t.Fatalf("WAF not ready: %v", err)
	}
	return stop
}

func TestBlackbox(t *testing.T) {
	hurlBin := requireHurl(t)
	requireBarbacana(t)
	scenariosRoot := scenarioDir(t)
	ensureUpstream(t)

	// ── Run each scenario as a subtest ──────────────────────────────
	for _, name := range listScenarios(t, scenariosRoot) {
		name := name // capture
		var scenarioFiles int
		var scenarioRan bool
		ok := t.Run(name, func(t *testing.T) {
			scenarioRan = true
			scenarioPath := filepath.Join(scenariosRoot, name)
			configFile := filepath.Join(scenarioPath, "config.yaml")
			if _, err := os.Stat(configFile); err != nil {
				t.Skipf("no config.yaml")
			}

			// Scenarios without Hurl files are driven by a Go test.
			files := hurlFiles(t, scenarioPath)
			if len(files) == 0 {
				t.Skipf("no .hurl files")
			}
			scenarioFiles = len(files)

			runSetup(t, scenarioPath)
			bootWAF(t, configFile)

			// Scenarios that drop a `.parallel` marker file in their root
			// run all their .hurl files concurrently, in one hurl run.
			// Used by scenarios that exercise race-condition-shaped
			// properties (e.g. the audit-collector dedup under load) — the
			// marker exists so the parallel switch lives next to the
			// scenario asserting the property, not as a runner-wide flag.
			// Every other scenario runs its files one at a time, in order,
			// so the upstream journal belongs to exactly one file.
			groups := make([][]string, 0, len(files))
			if _, err := os.Stat(filepath.Join(scenarioPath, ".parallel")); err == nil {
				groups = append(groups, files)
			} else {
				for _, f := range files {
					groups = append(groups, []string{f})
				}
			}
			for _, group := range groups {
				runHurlGroup(t, hurlBin, name, group, len(groups) == 1 && len(files) > 1)
			}
		})
		// Filtered-out scenarios (go test -run TestBlackbox/X) never
		// executed the subtest body; skip them in the summary so the
		// count reflects what actually ran.
		if scenarioRan && scenarioFiles > 0 {
			recordScenario(ok, scenarioFiles)
		}
	}
}

// runHurlGroup runs one hurl invocation over files, then applies the
// upstream journal rule to every request the files sent to the WAF.
func runHurlGroup(t *testing.T, hurlBin, scenario string, files []string, parallel bool) {
	t.Helper()
	journalReset(t)
	reportDir := t.TempDir()
	args := []string{
		"--test",
		"--report-json", reportDir,
		"--variable", "host=" + hostURL,
		"--variable", "upstream=" + upstreamURL,
	}
	if parallel {
		args = append(args, "--parallel", "--jobs", "16")
	}
	args = append(args, files...)

	out, err := exec.Command(hurlBin, args...).CombinedOutput()
	t.Log(strings.TrimSpace(string(out)))
	if err != nil {
		t.Errorf("hurl failed:\n%s", out)
	}

	// A file on the review list is still run; only the journal rule is held back.
	for _, f := range files {
		key := scenario + "/" + filepath.Base(f)
		if reason, pending := journalReviewPending[key]; pending {
			t.Logf("journal rule not applied to %s: %s", key, reason)
			return
		}
	}
	calls, rerr := readHurlReport(reportDir)
	if rerr != nil {
		if err == nil { // when hurl failed, the failure above is the news
			t.Errorf("read hurl report: %v", rerr)
		}
		return
	}
	for _, v := range checkJournal(calls, journalFetch(t)) {
		t.Errorf("upstream journal rule: %s", v)
	}
}
