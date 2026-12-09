#!/usr/bin/env bash
# Runs on every boot, so running it twice changes nothing.
#
# Lets Docker pull from and push to the account's ECR in the integration's region without
# `docker login`: installs docker-credential-ecr-login (a pinned release, checked against its
# sha256) and adds one `credHelpers` entry for `<account>.dkr.ecr.<region>.amazonaws.com` to
# ~/.docker/config.json. It does nothing when Docker is not installed. It never sets
# `credsStore`, and it does not change an entry for that registry that something else set.
set -euo pipefail

export PATH="$HOME/.local/bin:$PATH"

tmp=
new=
trap 'rm -f "$tmp" "$new"' EXIT

region={{params.region | shell}}
version=0.13.0
base=https://amazon-ecr-credential-helper-releases.s3.us-east-2.amazonaws.com/$version
sha256_amd64=4278f07192fe63b5432dec9d0e3326b2bc11296c8954b7afec1eb1a9b198e015
sha256_arm64=f0669e1666c6e1c70f9484df2cbd01c89b82f687f63dc55c50b05e8d20ebd2e1

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is not installed; nothing to set up"
  exit 0
fi
if ! command -v jq >/dev/null 2>&1; then
  echo "jq is not installed; cannot set up Docker's ECR login" >&2
  exit 1
fi

# The registry: the account of the signed-in credential, in the integration's region.
account=$(aws sts get-caller-identity --query Account --output text 2>/dev/null || true)
if ! [[ $account =~ ^[0-9]{12}$ ]]; then
  echo "could not read the AWS account (aws sts get-caller-identity); ECR login not set up" >&2
  exit 0
fi
registry=$account.dkr.ecr.$region.amazonaws.com

# The credential helper, from a pinned release.
helper=docker-credential-ecr-login
if ! command -v "$helper" >/dev/null 2>&1; then
  case "$(uname -m)" in
    x86_64) arch=amd64; want=$sha256_amd64 ;;
    aarch64 | arm64) arch=arm64; want=$sha256_arm64 ;;
    *) echo "unsupported architecture $(uname -m) for $helper" >&2; exit 1 ;;
  esac
  # /usr/local/bin when it is writable, else ~/.local/bin (on PATH above).
  if [ -w /usr/local/bin ]; then
    bindir=/usr/local/bin
  else
    bindir=$HOME/.local/bin
    mkdir -p "$bindir"
  fi
  tmp=$(mktemp)
  curl -fsSL --retry 3 -o "$tmp" "$base/linux-$arch/$helper"
  got=$(sha256sum "$tmp" | cut -d' ' -f1)
  if [ "$got" != "$want" ]; then
    echo "$helper $version: checksum mismatch; not installed" >&2
    exit 1
  fi
  install -m 0755 "$tmp" "$bindir/$helper"
fi
# Docker finds the helper on its PATH (this script's PATH has ~/.local/bin; Docker's must too).
if ! command -v "$helper" >/dev/null 2>&1; then
  echo "$helper is not on PATH after installing it" >&2
  exit 1
fi

# ~/.docker/config.json: only the one credHelpers entry.
config=$HOME/.docker/config.json
mkdir -p "$HOME/.docker"
[ -f "$config" ] || echo '{}' > "$config"
if ! jq -e 'type == "object"' "$config" >/dev/null 2>&1; then
  echo "$config is not a JSON object; not changing it" >&2
  exit 1
fi
current=$(jq -r --arg r "$registry" '.credHelpers[$r] // ""' "$config")
if [ -n "$current" ] && [ "$current" != ecr-login ]; then
  echo "Docker's credential helper for $registry is already set by something else; not changing it" >&2
  exit 1
fi
if [ "$current" != ecr-login ]; then
  new=$(mktemp "$config.XXXXXX")
  jq --arg r "$registry" '.credHelpers = ((.credHelpers // {}) + {($r): "ecr-login"})' "$config" > "$new"
  chmod --reference="$config" "$new"
  mv "$new" "$config"
fi
echo "Docker logs in to $registry with $helper"
