#!/usr/bin/env bash
# Shell lint of the scripts an integration runs. The scripts are templates, so the
# `{{ ... }}` references are replaced by a quoted word before shellcheck reads them.
set -euo pipefail
cd "$(dirname "$0")/.."

status=0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sed -E "s/\{\{[^}]*\}\}/'x'/g" scripts/ecr-docker.sh > "$tmp/ecr-docker.sh"
shellcheck --shell=bash "$tmp/ecr-docker.sh" || status=1
shellcheck scripts/lint-scripts.sh scripts/test-setup-guide.sh || status=1
exit "$status"
