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

# Keep the producer's source and signed pack intact. Compile an example against
# the same logic crate and locked SDK as the qualified SDP companion.
git -C "$companion" archive HEAD | tar -x -C "$src"
cp -- "$companion/Cargo.toml" "$companion/Cargo.lock" "$src/"
mkdir -p "$src/plane-streams-plugin/examples"
cp -- "$(dirname "$0")/relay.rs" "$src/plane-streams-plugin/examples/rtc_relay.rs"
cat >> "$src/plane-streams-plugin/Cargo.toml" <<'TOML'

[[example]]
name = "rtc_relay"
crate-type = ["cdylib"]
TOML
cargo build --manifest-path "$src/Cargo.toml" --release --locked --offline \
    --package busbar-plane-streams-plugin --example rtc_relay \
    --target-dir "$src/target" --message-format=json-render-diagnostics > "$src/artifacts.jsonl"
lib=$(jq -ers '[.[] | select(.reason == "compiler-artifact" and .target.name == "rtc_relay") |
    .filenames[] | select(endswith(".so"))] | select(length == 1) | .[0]' "$src/artifacts.jsonl")
cp -- "$lib" "$output/libwebrtc_conformance_relay.so"
