#!/usr/bin/env bash
# Negative tests of the setup guide checks in validate.py: the real extension passes, and each
# broken copy is refused with the expected message.
set -euo pipefail
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
validator=scripts/validate.py

python3 -I "$validator" > /dev/null || fail "the extension itself is invalid"

# fresh: a copy of what the validator reads (not the Rust sources).
fresh() {
  rm -rf "$tmp/r"
  mkdir -p "$tmp/r"
  cp -r lid-extension.yaml setup.md integrations "$tmp/r/"
  # What validate.py reads for hooks (epic 230): the hooks files, their guide, and the
  # component crate's manifest at the declared built-in path.
  for d in files scripts hooks docs; do [ -d "$d" ] && cp -r "$d" "$tmp/r/"; done
  for c in credential-types/*/Cargo.toml hooks-components/*/Cargo.toml; do
    [ -f "$c" ] || continue
    mkdir -p "$tmp/r/$(dirname "$c")"
    cp "$c" "$tmp/r/$c"
  done
  return 0
}
# expect NAME MESSAGE: the copy must be refused with MESSAGE.
expect() {
  if python3 -I "$validator" "$tmp/r" > /dev/null 2> "$tmp/err"; then fail "$1: passed"; fi
  grep -qF -- "$2" "$tmp/err" || { cat "$tmp/err" >&2; fail "$1: expected '$2'"; }
}

fresh; rm "$tmp/r/setup.md"
expect missing-file "does not exist"

fresh; sed -i '/^setup:/d' "$tmp/r/lid-extension.yaml"
expect no-key "setup is missing"

fresh; sed -i 's|^setup: .*|setup: ../setup.md|' "$tmp/r/lid-extension.yaml"
expect path-escape "leaves the repo"

fresh; cp "$tmp/r/setup.md" "$tmp/outside.md"; ln -sf "$tmp/outside.md" "$tmp/r/setup.md"
expect symlink-out "leaves the repo"

# Padded with two-byte characters to under 16384 characters but over 16384 bytes.
fresh; python3 -I -c '
import sys
p = sys.argv[1]
t = open(p, encoding="utf-8").read()
t += "\u00e9" * (16300 - len(t))
assert len(t) < 16384 and len(t.encode()) > 16384
open(p, "w", encoding="utf-8").write(t)' "$tmp/r/setup.md"
expect too-big-in-bytes "more than 16384"

fresh; head -c 17000 /dev/zero | tr '\0' 'a' >> "$tmp/r/setup.md"
expect too-big "more than 16384"

fresh; printf '\n{{credentials.x}}\n' >> "$tmp/r/setup.md"
expect template "contains a template"

fresh; sed -i 's/^## Failures$/## Problems/' "$tmp/r/setup.md"
expect no-failures "no '## Failures' section"

fresh; printf '\xff\xfe' >> "$tmp/r/setup.md"
expect not-utf8 "not UTF-8"

# Dedup declaration (epic 230, IN5): aws.cloudwatch_alarm must name the
# EventBridge envelope `id` as its delivery-id source, or lid-hooks cannot
# dedupe EventBridge's at-least-once redeliveries.
fresh; sed -i '/delivery_id_field:/d' "$tmp/r/hooks/aws.yaml"
expect no-delivery-id "delivery_id_header or delivery_id_field"

fresh; sed -i 's/delivery_id_field: id/delivery_id_field: nope/' "$tmp/r/hooks/aws.yaml"
expect bad-delivery-id-field "is not a declared schema property"

fresh; sed -i 's/delivery_id_field: id/delivery_id_field: detail.nope/' "$tmp/r/hooks/aws.yaml"
expect bad-dotted-delivery-id-field "is not a declared schema property"

fresh; sed -i 's/^        field: detail-type/        payload_field: detail-type/' "$tmp/r/hooks/aws.yaml"
expect noncanonical-match-key "canonical field/header"

echo "setup guide tests passed"
