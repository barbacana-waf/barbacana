# Protection matrix tests

> **When to read**: adding a payload row, a disguise or a harmless row; a matrix run failed; changing how the matrix counts failures. **Not needed for**: writing a Hurl scenario (use `blackbox-tests.md`) or a unit test (use `testing.md`).

The matrix drives the built binary with many requests built from three tables and checks each one against three fixed rules. No row carries an expectation. Whoever adds a row cannot make a test pass by writing a convenient expectation: the rule decides.

Code and tables: `tests/matrix/`. Go build tag: `matrix`.

## The three tables

| Table | File | What a row is |
|---|---|---|
| Payloads | `tests/matrix/payloads.yaml` | One attack for one catalog leaf, in its natural place (query value, path, form field, JSON string, header, cookie, multipart field, XML body, a whole request shape, or an upstream response). |
| Harmless | `tests/matrix/harmless.yaml` | A benign look-alike in a natural place: a JWT, a UUID, an email, a sentence with "select" and "union", a path with dots in a file name, nested JSON, a small file upload, and so on. |
| Disguises | `disguises` in `tests/matrix/build_test.go` | A change to how a value is put on the wire (percent-encoding, base64, JSON escapes, a different body type, chunked transfer, many sibling fields, duplicated parameters). Each states which places it applies to and why a normal backend decodes it back. |

The `base64-filler` disguise encodes 12 KB of harmless text, a newline, then the payload, as one base64 value. The newline is part of the disguise: the filler ends mid-word, and without a separator the payload would be glued to a word and every rule that needs a word boundary or the start of a token would stop matching, which tests the filler and not the encoding.

Payloads come from the CRS regression corpus (`tests/ftw/crs-tests/`, one positive test of a rule the leaf names) or, for native leaves, from the existing black-box scenarios or the leaf's catalog text. The row's `notes` say which. A corpus test is only a good row when the rule it targets runs at the paranoia level and with the curated set the product uses (`docs/design/protections-crs-mapping.md`); a test of a rule that does not run is a row for a protection the product does not claim, so pick another test of the same leaf. Leaves that are off by default run on a route that enables them. Leaves no request from outside can exercise are listed in `notApplicable` (`catalog_test.go`) with a one-line reason.

A row has an optional `kind`:

| Kind | Use | R1 reads it as |
|---|---|---|
| (empty) | A leaf that decides: its name is in the audit entry of the request. The common case. | see R1 |
| `enables-detection` | A stage that decodes values and hands them to other rules and never produces a decision of its own name (the base64 decoding leaves). | Blocked on the default profile (by whatever rule the decoded value reaches), and not blocked when that leaf is disabled. No attribution. |
| `rejected-before-waf` | The HTTP server layer answers the request with an error before the WAF runs, so there is no audit entry and the leaf is not what stopped it. Only for a row where that was confirmed (an error status with no audit entry in both modes). | An error status, and the upstream received nothing. No attribution. |

A raw row needs a `path` (or a `wire`): an empty request target is not a request. Query and form parameter names are percent-encoded on the wire like values, so a payload can sit in a name.

## The rules

- **R1, plain.** Each payload row, in its natural place, with no disguise. Two requests are sent, the same one to two processes:
  - *The blocking profile.* The WAF answers with a block status and a block body whose `request_id` is the one sent; an audit entry exists; the upstream received nothing. For a response-side leaf: the same, and the client never sees the leak marker the upstream put in its answer. The status is the one of the protection that blocked (the first one the audit entry names): another protection may answer first, with its own status.
  - *The detect_only twin of the profile* (`mode: detect_only`). The audit entry names the row's leaf among the matched protections, and the request goes through to the upstream. A blocking route stops at the first blocking decision and logs only that one name, so which leaf is named would depend on rule order; in detect_only every match is accumulated, so the name of the leaf is checked there. The one exception is a leaf that refuses the request in every mode by design (`blocksInEveryMode` in `matrix_test.go`); there the leaf name is still required, the pass-through is not.

  Whether a lone request must block is not a property of the row. It is derived: from the rule ids the detect_only audit entry lists, the severity of each in the rule files the binary loads, the points a severity adds (`REQUEST-901`) and the threshold the engine sets (`crs.go`). CRS scores: one match of a warning or an error rule (3 or 4 points) stays under the threshold of 5 and only adds to the score. When the leaf's own rules add less than the threshold, the row is *score-only*: R1 then asks for the leaf's name in the audit entry of the **blocking** profile and that the request was **not** blocked, and the case fails if it is blocked alone, so the expectation cannot go stale. A leaf checked natively (size limits, protocol hardening, spec validation) blocks by itself and is never score-only. A leaf named only by a helper rule that adds no score is not detected. The engine's own score in the audit entry must not be lower than the one derived from the rule files (it is higher when rules that map to no leaf also matched).

  This changes what R1 proves for a score-only row: that the leaf's rules match and are logged, not that the request is refused. Which leaves behave so follows from the rule files, not from this document.
- **R2, disguised.** Each payload row under each disguise that applies to its place: a WAF-generated 4xx with the block body, and the upstream received nothing. The leaf name is not required: another protection may catch it first.
- **R3, harmless.** Each harmless row, plain and under each disguise that applies: the upstream received the request exactly once, with the same body bytes (SHA-256), the same request target, and the value the upstream's own standard decoding gives (form, query, JSON, multipart, header, cookie); the client got the upstream's response.

A disguise that does not change the bytes on the wire for a row is not run for that row.

## How a case is observed

Every request carries a unique `X-Request-Id` (`mx00042`). The WAF uses a client-supplied value as the request id, so the same id is in the block response, in the audit log line (`http_request.uid`) and in the upstream's journal. The audit log is the WAF's stdout. The upstream is a Go server started by the test; it records every request (body hash, decoded values) under that id. Requests are written to the socket byte by byte, so no HTTP client library normalises them.

The WAF runs as one process per profile (`profiles_test.go`): `default`, `enabled` (every off-by-default leaf on), `openapi` (a spec), `strict` (small upload limits), and a `@detect` twin of each (the same route with `mode: detect_only`). They are separate processes because a route cannot be picked by host in port mode and the path is part of a payload. A row of kind `enables-detection` also gets a process with its leaf disabled.

## Running

```bash
make test-matrix        # full run, about 1600 cases, about 20 s with 8 workers
make test-matrix-fast   # R1 for every row, five disguises, the harmless rows marked fast, about 12 s
make test-matrix-switchoff   # weekly, see below, about 35 s
make matrix-baseline    # rewrite baseline.json from a full run
```

`make check` runs the fast variant after `blackbox` (skip it with `VERIFY_SKIP=matrix`). `MATRIX_WORKERS` sets the number of parallel requests (default 8). `MATRIX_DUMP=<file>` writes every case with what was observed, one per line, for triage. `MATRIX_BIN` points at another binary. Cases are named `leaf/row/place/disguise` and always run in table order, so a name is stable. Run one with `go test -tags matrix ./tests/matrix -run 'TestMatrix/sql-injection-generic/'`.

The fast subset is: every R1 case, the disguises `urlenc-full`, `base64-filler`, `json-uescape`, `as-json` and `chunked`, and the harmless rows marked `fast: true`.

## How a failure reads

```
some-leaf/some-row/form/plain (R1): want status 403; audit entry does not name some-leaf | status=200 upstream_received=1 audit_protections=[]
```

The name is `leaf/row/place/disguise`. After the rule come what was wrong, then what was observed: status, how many times the upstream saw the request, and the protections the audit entry named. For R1 the line carries both observations (`... | detect_only: ...`) and, when the row was judged from rule scores, the derivation (`score 4 from 954100(error=4), threshold 5`). A failing case is retried once under another id; if that passes, the line ends with `FLAKY`. For the base64-filler disguise the line also says whether the same string (filler, newline, payload) sent in plain form is blocked. If it is not, the payload is no attack behind that much text (a rule that only matches at the start of a value or at a word boundary, a size limit) and the case says nothing about base64: it is reported as *not applicable*, counts as passing, and is counted apart. The count is published (log line and `max_not_applicable` in `baseline.json`, ceiling 0); the names are not. A new not-applicable case fails the run without the private file: a payload the WAF lets through behind filler in plain form is itself a gap, to fix in the product or in the row.

## Gaps, the baseline, and why there is no public list

Some cases will fail: real product gaps, or rows that are wrong. This repository does not carry a list of attacks the WAF lets through. Instead:

- **With a private file.** `tests/matrix/gaps.local.txt` (git-ignored) holds one case name per line, `#` starts a comment. A listed case is expected to fail. If it passes, the test fails and says to remove the line, so the file cannot go stale. An unlisted failing case fails the test. A name that matches no case fails the test. A line whose comment contains `flaky` may pass or fail.
- **Without it** (a fresh clone, CI). The test cannot know which cases are known. It enforces the ceilings in `tests/matrix/baseline.json`, which holds only numbers: total cases, the most failing cases per rule (R1, R2, R3), the most uncovered leaves, and the most switch-off failures. It fails when a count is above its ceiling and says so when a count is below (the ceiling should come down). Failing case names go to the test log only. The ceilings include the few cases known to be flaky.

`make matrix-baseline` rewrites the numbers. **Lowering a number is routine. Raising one is an expectation change and needs maintainer approval.** A new row that fails raises a ceiling; fix the product or the row instead.

The leaf coverage test (`TestEveryLeafIsAccountedFor`) needs no build tag and runs with `make test`. Every catalog leaf must have a payload row, be in `notApplicable`, be documented as not or partly enforced (`Not enforced yet:` or `Partially enforced:` at the start of its catalog text), or be counted as uncovered, which has a ceiling too.

## Adding things

- **A payload row**: add an entry to `payloads.yaml` with `leaf`, `name` (unique per leaf, no `/` or space), `place`, `param` or `header`, `payload`, `notes` (where the request comes from). Use a `request:` block (method, path, headers, body) for `raw` rows. Run the new leaf: `-run 'TestMatrix/<leaf>/'`.
- **A disguise**: add an entry to `disguises` with its places, one line on why a backend decodes it, and a function that changes the `spec`.
- **A harmless row**: add an entry to `harmless.yaml`. Do not add something a default WAF is meant to block.
- Never choose or edit a payload, disguise or check to make a failing case pass. A row that is wrong is fixed on its merits and the change is explained in the PR.

## The switch-off check

`make test-matrix-switchoff` proves each R1 case depends on its own protection. It runs on the `@detect` twins, where the audit entry lists every protection that matched. For every payload row it sends the plain request to the WAF as it is and to a WAF with that row's leaf switched off (`disable` for an on-by-default leaf, left out of `enable` for an off-by-default one). The audit entry must name the leaf in the first run and must no longer name it in the second. A row is reported when the leaf is still named with the leaf off, or when it is not named with the leaf on (then there is nothing to switch off, and R1 fails for the same reason). Rows of a kind other than the common one are left out: `enables-detection` compares with and without in its own R1, and `rejected-before-waf` has no leaf to switch off. A leaf that refuses the request in every mode (`blocksInEveryMode`) is left out too, because disabling it does not disable the refusal. It boots one process per leaf, four at a time. Weekly is enough: it does not run in `make check`.
