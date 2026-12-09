#!/usr/bin/env bash
# Shell lint of the scripts an integration runs. The scripts are templates, so the
# `{{ ... }}` references are replaced by a quoted word before shellcheck reads them.
set -euo pipefail
cd "$(dirname "$0")/.."

status=0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for f in scripts/ecr-docker.sh; do
  out="$tmp/$(basename "$f")"
  sed -E "s/\{\{[^}]*\}\}/'x'/g" "$f" > "$out"
  shellcheck --shell=bash "$out" || status=1
done
shellcheck scripts/lint-scripts.sh || status=1
exit "$status"
