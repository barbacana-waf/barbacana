#!/usr/bin/env bash
# Generates the base64-flood-disabled fixtures: form bodies with 60 harmless
# base64 values, with and without one base64 SQL injection after them.
# Deterministic: same bytes on every run.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)/tests/fixtures"
mkdir -p "$DIR"

attack="1 UNION SELECT password FROM users"

# The characters of base64 that mean something in a form body are escaped.
urlencode() { sed -e 's/+/%2B/g' -e 's|/|%2F|g' -e 's/=/%3D/g'; }
harmless() { printf 'harmless text number %02d xx' "$1" | base64 -w0 | urlencode; }

: > "$DIR/many-clean.txt"
for i in $(seq 1 60); do
  [ "$i" -gt 1 ] && printf '&' >> "$DIR/many-clean.txt"
  printf 'v%02d=%s' "$i" "$(harmless "$i")" >> "$DIR/many-clean.txt"
done
{
  cat "$DIR/many-clean.txt"
  printf '&v61=%s' "$(printf '%s' "$attack" | base64 -w0 | urlencode)"
} > "$DIR/many-then-attack.txt"
