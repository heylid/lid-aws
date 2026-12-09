#!/usr/bin/env bash
# Checks that each version of wit/ vendored here is identical to lid-credentials' copy:
# lid-credentials owns the interface and this repository vendors it unchanged (contract §2, §4).
#
#   scripts/check-wit.sh [branch]
#
# Compares with lid-credentials' branch of the same name when it has one (an epic's branch, such
# as epic-117-aws-gcp-sandboxes), and with its main otherwise. Only the versions in wit/ are
# compared (wit/0.3.0/ today); lid-credentials has others. lid-credentials is private, so this
# needs `gh` with read access to it (in CI: GH_TOKEN). A README.md in wit/ is this repository's
# own note and is not compared.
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
shopt -s nullglob
versions=("$root"/wit/*/)
if [ ${#versions[@]} -eq 0 ]; then
  echo "error: no version directory in wit/" >&2
  exit 1
fi
for dir in "${versions[@]}"; do
  version=$(basename "$dir")
  case $version in
    [0-9]*.[0-9]*.[0-9]*) ;;
    *) echo "error: wit/$version is not a version directory" >&2; exit 1 ;;
  esac
  mkdir -p "$remote/$version"
  gh api "repos/$repo/contents/wit/$version?ref=$ref" --jq '.[] | select(.type == "file") | .name' >"$remote/names"
  while read -r name; do
    case $name in
      README.md) continue ;;
      */* | .* | '') echo "error: unexpected file name in $repo's wit/$version" >&2; exit 1 ;;
    esac
    gh api -H "Accept: application/vnd.github.raw" "repos/$repo/contents/wit/$version/$name?ref=$ref" >"$remote/$version/$name"
  done <"$remote/names"
  if ! diff -ru --exclude=README.md "$remote/$version" "$root/wit/$version"; then
    echo "error: wit/$version differs from $repo@$ref's; copy it again (and update wit/README.md)" >&2
    exit 1
  fi
  echo "wit/$version is identical"
done
