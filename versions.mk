# Single source of truth for pinned versions.
# Consumed by: Makefile (via `include`), CI workflows (`cat versions.mk >> $GITHUB_ENV`),
# and scripts/fetch-crs.sh (via `source`).
#
# The Go toolchain version is pinned in go.mod, not here.
# Format: KEY=value with no spaces — valid Make, Bash, and GITHUB_ENV syntax.

BARBACANA_VERSION=v0.10.2
CADDY_VERSION=v2.11.9
CORAZA_VERSION=v3.8.2
CORAZA_CADDY_VERSION=v2.7.0
CRS_VERSION=v4.31.0
KO_VERSION=v0.19.2
COSIGN_VERSION=v3.1.7
CRANE_VERSION=v0.22.1
GOLANGCI_LINT_VERSION=v2.16.0
GOVULNCHECK_VERSION=v1.11.0
CYCLONEDX_GOMOD_VERSION=v1.12.0
HURL_VERSION=8.1.0
GO_FTW_VERSION=v2.8.0
GOTESTWAF_VERSION=v0.5.11
