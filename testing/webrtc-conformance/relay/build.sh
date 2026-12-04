#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build only the fixture image in CI. The caller supplies the gate's already-healed,
# qualified streaming checkout and a new output directory. No signing key is needed.
set -euo pipefail
companion=${1:?expected the qualified streaming checkout}
output=${2:?expected a new output directory}
mkdir -- "$output"
output=$(realpath "$output")
src=$(mktemp -d "$output/source.XXXXXXXX")
trap 'rm -rf -- "$src"' EXIT

# Reuse the qualified companion's library manifest, lock and signaling crate.
# Only the exported plane entry point in this private build directory differs.
git -C "$companion" archive HEAD | tar -x -C "$src"
cp -- "$companion/Cargo.toml" "$companion/Cargo.lock" "$src/"
cp -- "$(dirname "$0")/relay.rs" "$src/plane-streams-plugin/src/lib.rs"
cargo build --manifest-path "$src/Cargo.toml" --release --locked --offline \
    --package busbar-plane-streams-plugin --lib \
    --target-dir "$src/target" --message-format=json-render-diagnostics > "$src/artifacts.jsonl"
lib=$(jq -ers '[.[] | select(.reason == "compiler-artifact" and .target.name == "busbar_plane_streams_plugin") |
    .filenames[] | select(endswith(".so"))] | select(length == 1) | .[0]' "$src/artifacts.jsonl")
cp -- "$lib" "$output/libwebrtc_conformance_relay.so"
