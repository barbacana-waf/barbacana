#!/usr/bin/env bash
# Fast local check. Run it after any change: `make check`.
#
# It checks its own prerequisites, runs the fast checks (expectations, rules,
# fmt, vet, unit tests, build, integration tests, black-box tests, protection
# matrix, lint), prints one line per step and ends with a summary. It does not
# run the network scans
# of `make simulate-ci`.
#
# Output:
#   .cache/verify/<step>.log   full output of each step
#   .cache/verify/summary.json {ok, race_detector, expectations_changed:[...],
#                               steps:[{name,status,seconds,log}]}
#
# The first step, `expectations`, never fails the run. It lists existing test
# files (present in the base ref) that were modified or deleted: black-box
# scenarios, contract, matrix, ftw.yaml, e2e, ratelimit and any *_test.go.
# PASS means none; REVIEW means a maintainer must approve each change (see
# CLAUDE.md). The base is VERIFY_BASE, else origin/master, else master.
#
# Exit code: 0 all steps passed (REVIEW does not count), 1 a step failed,
# 2 a prerequisite is missing.
#
# Environment:
#   VERIFY_SKIP="lint blackbox"   space-separated steps to skip (shown as SKIP).
#                                 Steps: expectations rules fmt vet unit build
#                                 integration blackbox matrix lint
#   VERIFY_BASE=<ref>             base ref for the expectations step.
set -u

cd "$(dirname "$0")/.." || exit 2

OUT=.cache/verify
SKIP=" ${VERIFY_SKIP:-} "

# --- preflight ---------------------------------------------------------------

missing=""
add_missing() { missing="$missing  - $1: $2
"; }

if ! command -v go >/dev/null 2>&1; then
	add_missing go "build and test (need the version in go.mod); install from https://go.dev/dl/"
else
	need=$(awk '$1 == "go" {print $2; exit}' go.mod)
	have=$(go env GOVERSION 2>/dev/null | sed 's/^go//')
	if [ -n "$need" ] && [ -n "$have" ] &&
		[ "$(printf '%s\n%s\n' "$need" "$have" | sort -V | head -n 1)" != "$need" ]; then
		add_missing "go $need or newer (found $have)" "build and test; install from https://go.dev/dl/"
	fi
fi
command -v hurl >/dev/null 2>&1 ||
	add_missing hurl "black-box tests (make test-blackbox); see https://hurl.dev"
command -v make >/dev/null 2>&1 ||
	add_missing make "runs the rules, build, black-box and lint targets; install it with your package manager"

if [ -n "$missing" ]; then
	printf 'verify: missing prerequisites:\n%s' "$missing" >&2
	exit 2
fi

# The race detector needs cgo, so it needs a C compiler. Without one we run
# the tests without -race and say so in the summary.
RACE=-race
race_detector=true
if ! command -v cc >/dev/null 2>&1 && ! command -v gcc >/dev/null 2>&1; then
	RACE=
	race_detector=false
	echo "verify: no C compiler (cc or gcc): tests run WITHOUT the race detector" >&2
	echo "verify: install gcc or build-essential to enable it" >&2
fi

# --- helpers -----------------------------------------------------------------

mkdir -p "$OUT" || exit 2
rm -f "$OUT"/*.log "$OUT"/summary.json

names=""      # step names in order
results=""    # one "name|status|seconds|log" per line
failed=0
build_ok=1

record() { # name status seconds log note
	names="$names $1"
	results="$results$1|$2|$3|$4
"
	if [ -n "$5" ]; then
		printf '%-12s %-5s %4ss  (%s)\n' "$1" "$2" "$3" "$5"
	else
		printf '%-12s %-5s %4ss\n' "$1" "$2" "$3"
	fi
}

skipped() { case "$SKIP" in *" $1 "*) return 0 ;; esac; return 1; }

# run_step NAME COMMAND... : runs the command, logs output, records the result.
run_step() {
	name=$1
	shift
	log="$OUT/$name.log"
	if skipped "$name"; then
		record "$name" SKIP 0 "" "VERIFY_SKIP"
		return 0
	fi
	start=$(date +%s)
	"$@" >"$log" 2>&1
	rc=$?
	secs=$(($(date +%s) - start))
	if [ "$rc" -eq 0 ]; then
		record "$name" PASS "$secs" "$log" ""
	else
		record "$name" FAIL "$secs" "$log" ""
		failed=1
		echo "--- last 40 lines of $log ---"
		tail -n 40 "$log"
		echo "--- end ---"
		return 1
	fi
}

skip_step() { # name reason
	record "$1" SKIP 0 "" "$2"
}

# --- step bodies ---------------------------------------------------------------

step_fmt() {
	out=$(gofmt -l internal cmd main.go 2>&1)
	if [ -n "$out" ]; then
		echo "gofmt: these files need formatting (run gofmt -w):"
		echo "$out"
		return 1
	fi
	echo "gofmt: clean"
}

step_vet() {
	go vet ./... && go vet -tags integration ./...
}

step_unit() {
	# shellcheck disable=SC2086  # RACE is empty or one flag
	go test $RACE ./...
}

step_integration() {
	# shellcheck disable=SC2086
	go test $RACE -tags integration ./internal/...
}

# `-o rules` tells make the rules target is up to date, so the build does not
# run `go run ./cmd/tools/rules` again. The rules step has already
# regenerated the rules. `-o build` does the same for targets that depend on build.
step_build() { make -o rules build; }
step_blackbox() { make -o rules -o build test-blackbox; }
# The fast subset of the protection matrix; the full run is `make test-matrix`.
step_matrix() { make -o rules -o build test-matrix-fast; }
step_lint() { make lint; }

# Existing expectations changed against the base ref. It only reports: it never
# fails the run. It compares the working tree (committed, uncommitted and
# untracked files) with the base. Files that are new are not listed.
EXPECT_PATHS="tests/blackbox/scenarios/ tests/contract/ tests/matrix/ tests/ftw/ftw.yaml tests/e2e/ tests/ratelimit/"
expectations_changed=""

step_expectations() {
	base=${VERIFY_BASE:-}
	if [ -z "$base" ]; then
		if git rev-parse --verify -q origin/master >/dev/null; then
			base=origin/master
		else
			base=master
		fi
	fi
	if ! git rev-parse --verify -q "$base^{commit}" >/dev/null; then
		echo "expectations: base ref '$base' not found; set VERIFY_BASE"
		return 1
	fi
	echo "base: $base"
	# A temporary index holds the base plus the whole working tree, so the real
	# index is not touched. Renames show as a delete plus an add.
	tmpidx=$(mktemp -u)
	if ! { GIT_INDEX_FILE=$tmpidx git read-tree "$base" &&
		GIT_INDEX_FILE=$tmpidx git add -A .; }; then
		rm -f "$tmpidx"
		return 1
	fi
	changed=$(GIT_INDEX_FILE=$tmpidx git diff --cached --no-renames --name-only --diff-filter=MDT "$base")
	rm -f "$tmpidx"
	expectations_changed=$(printf '%s\n' "$changed" | while IFS= read -r f; do
		[ -n "$f" ] || continue
		case "$f" in
		*_test.go) echo "$f" ;;
		*)
			for p in $EXPECT_PATHS; do
				case "$p" in
				*/) case "$f" in "$p"*) echo "$f"; break ;; esac ;;
				*) if [ "$f" = "$p" ]; then echo "$f"; break; fi ;;
				esac
			done
			;;
		esac
	done)
	if [ -n "$expectations_changed" ]; then
		printf '%s\n' "$expectations_changed"
	else
		echo "none"
	fi
}

run_expectations() {
	log="$OUT/expectations.log"
	if skipped expectations; then
		record expectations SKIP 0 "" "VERIFY_SKIP"
		return 0
	fi
	start=$(date +%s)
	step_expectations >"$log" 2>&1
	rc=$?
	secs=$(($(date +%s) - start))
	if [ "$rc" -ne 0 ]; then
		# Could not compare. Say so, but never fail the run.
		record expectations REVIEW "$secs" "$log" "could not compare, see log"
	elif [ -n "$expectations_changed" ]; then
		record expectations REVIEW "$secs" "$log" ""
	else
		record expectations PASS "$secs" "$log" ""
	fi
}

# --- run -----------------------------------------------------------------------

run_expectations

# Always regenerate the rules: rules left over from another branch or CRS
# version would otherwise be embedded in the build. A cached run takes well
# under a second: it reuses the downloaded tarball and checks its checksum.
if skipped rules; then
	record rules SKIP 0 "" "VERIFY_SKIP"
else
	run_step rules make rules
fi

run_step fmt step_fmt
run_step vet step_vet
run_step unit step_unit

if skipped build; then
	record build SKIP 0 "" "VERIFY_SKIP"
	build_ok=0
elif ! run_step build step_build; then
	build_ok=0
fi

if [ "$build_ok" -eq 1 ]; then
	run_step integration step_integration
	run_step blackbox step_blackbox
	run_step matrix step_matrix
else
	skip_step integration "build did not pass"
	skip_step blackbox "build did not pass"
	skip_step matrix "build did not pass"
fi

run_step lint step_lint

# --- summary -------------------------------------------------------------------

ok=true
[ "$failed" -eq 0 ] || ok=false

{
	printf '{\n  "ok": %s,\n  "race_detector": %s,\n  "expectations_changed": [' "$ok" "$race_detector"
	efirst=1
	while IFS= read -r f; do
		[ -n "$f" ] || continue
		[ "$efirst" -eq 1 ] || printf ','
		efirst=0
		printf '\n    "%s"' "$f"
	done <<VEOF
$expectations_changed
VEOF
	[ "$efirst" -eq 1 ] || printf '\n  '
	printf '],\n  "steps": [\n'
	first=1
	printf '%s' "$results" | while IFS='|' read -r n s t l; do
		[ -n "$n" ] || continue
		[ "$first" -eq 1 ] || printf ',\n'
		first=0
		printf '    {"name": "%s", "status": "%s", "seconds": %s, "log": "%s"}' "$n" "$s" "$t" "$l"
	done
	printf '\n  ]\n}\n'
} >"$OUT/summary.json"

echo
echo "Summary"
echo "-------"
printf '%s' "$results" | while IFS='|' read -r n s t l; do
	[ -n "$n" ] || continue
	printf '%-12s %-5s %4ss  %s\n' "$n" "$s" "$t" "$l"
done
if [ -n "$expectations_changed" ]; then
	echo
	echo "Existing expectations changed (need maintainer approval):"
	printf '%s\n' "$expectations_changed" | sed 's/^/  /'
	echo "(list: $OUT/expectations.log)"
fi
if [ "$race_detector" = false ]; then
	echo "NOTE: race detector SKIPPED (no C compiler)"
fi
echo "result: $([ "$failed" -eq 0 ] && echo OK || echo FAILED)  (details: $OUT/summary.json)"

[ "$failed" -eq 0 ]
