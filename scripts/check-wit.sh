#!/usr/bin/env bash
# Checks that wit/ is identical to lid-credentials' wit/: lid-credentials owns the interface and
# this repository vendors it unchanged (contract §2, §4).
#
#   scripts/check-wit.sh [branch]
#
# Compares with lid-credentials' branch of the same name when it has one (an epic's branch, such
# as epic-96-wasm-credential-types), and with its main otherwise. lid-credentials is private, so
# this needs `gh` with read access to it (in CI: GH_TOKEN). A README.md in wit/ is this
# repository's own note and is not compared.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
repo=heylid/lid-credentials
branch=${1:-main}
ref=main
if [ "$branch" != main ] && gh api "repos/$repo/branches/$branch" --silent 2>/dev/null; then
  ref=$branch
fi
echo "comparing wit/ with $repo@$ref"

remote=$(mktemp -d)
trap 'rm -rf "$remote"' EXIT
mkdir "$remote/wit"
gh api "repos/$repo/contents/wit?ref=$ref" --jq '.[] | select(.type == "file") | .name' >"$remote/names"
while read -r name; do
  case $name in
    README.md) continue ;;
    */* | .* | '') echo "error: unexpected file name in $repo's wit/" >&2; exit 1 ;;
  esac
  gh api -H "Accept: application/vnd.github.raw" "repos/$repo/contents/wit/$name?ref=$ref" >"$remote/wit/$name"
done <"$remote/names"

if ! diff -ru --exclude=README.md "$remote/wit" "$root/wit"; then
  echo "error: wit/ differs from $repo@$ref's; copy it again (and update wit/README.md)" >&2
  exit 1
fi
echo "wit/ is identical"
