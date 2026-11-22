#!/usr/bin/env bash
# Generates the base64-behind-filler fixtures. Deterministic: same bytes on
# every run. Each value is base64 of about 12KB of harmless text, optionally
# followed by a SQL injection string.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)/tests/fixtures"
mkdir -p "$DIR"

attack="1 UNION SELECT password FROM users"

# filler prints N bytes of harmless text. yes dies of SIGPIPE when head is
# satisfied, which pipefail would report as a failure.
filler() { yes "the quick brown fox jumps over the lazy dog" | head -c "$1" || true; }

# b64 reads stdin and prints base64 on one line.
b64() { base64 -w0; }

# urlencode escapes the three characters of base64 that mean something in a
# form body.
urlencode() { sed -e 's/+/%2B/g' -e 's|/|%2F|g' -e 's/=/%3D/g'; }

clean_value="$(filler 12000 | b64)"
attack_value="$({ filler 12000; printf '%s' "$attack"; } | b64)"

printf 'comment=%s' "$(printf '%s' "$attack_value" | urlencode)" > "$DIR/form-attack.txt"
printf 'comment=%s' "$(printf '%s' "$clean_value" | urlencode)" > "$DIR/form-clean.txt"
printf '{"comment":"%s"}' "$attack_value" > "$DIR/json-attack.json"
printf '{"comment":"%s"}' "$clean_value" > "$DIR/json-clean.json"
