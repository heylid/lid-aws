#!/usr/bin/env bash
# Builds the components, then runs every test (the harness loads dist/aws.wasm).
#   scripts/test.sh [cargo test args...]      CARGO_CMD picks the cargo (default `cargo`).
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
cargo=${CARGO_CMD:-cargo}
scripts/build.sh
LID_AWS_WASM="$root/dist/aws.wasm" $cargo test --locked --workspace "$@"
