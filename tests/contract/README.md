# Config contract corpus

Frozen YAML configs, each with a verdict, checked by `TestConfigContract`
(`cmd/config_contract_test.go`, part of `go test ./...`). The test runs each
file through the same code as `barbacana --validate`.

- `configs/must-load/`: must load. Includes the example configs of release
  v0.10.2 (`v0.10.2-*`): a config that loaded before must keep loading.
- `configs/must-fail/`: must be rejected. The first line is
  `# expect-error: <substring>`; the load error must contain it.
- `fixtures/`: files the configs refer to. Paths are relative to this directory.

These files are expectations. See the rule in `CLAUDE.md`: add files freely,
but never edit or delete one without maintainer approval.
