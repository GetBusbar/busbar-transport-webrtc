#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# The webrtc-browser instrument stager (busbar-release ci/instruments.tsv runs it from this checkout with OUT, DL and P,
# the policy checkout, set). A launcher only (BLD-6: no Python; third-party tools run in pinned images). $OUT gets the
# Playwright image pinned by digest (linux/amd64: node, Chromium 1248, Firefox 1555), tagged and saved for the job's
# instrument cache, and package-lock.json's packages, each checked against its sha512 integrity before it is unpacked.
# Both come through the Artifact Registry pull-through repositories (P/ci/instruments/registry.sh), upstream last.
# webrtc-inputs.json beside $OUT lists every staged file's sha256 (busbar.native-conformance-inputs/1).
set -eu
. "$P/ci/instruments/registry.sh"
D=mcr.microsoft.com/playwright@sha256:bc72a8df40831ded821e3cbc79c318c21b44d6e51dff9fd89ace7a8249c5b462 I=busbar-conformance/playwright:1.64.0-bc72a8df
mkdir -p "$OUT" "$DL"
# The token goes to curl in a private config file, never on a command line or into OUT/DL.
H=$(mktemp); trap 'rm -f "$H"' EXIT; t=$(ar_token); [ -z "$t" ] || printf 'header = "Authorization: Bearer %s"\n' "$t" > "$H"
# The lockfile is read first, so a jq failure ends the script (set -e) instead of feeding the loop nothing.
pkgs=$(jq -r '.packages | to_entries[] | select(.key != "") | "\(.key) \(.value.resolved) \(.value.integrity)"' testing/webrtc-conformance/package-lock.json)
printf '%s\n' "$pkgs" | while read -r p u s; do [ -n "$p" ] || continue
  f="$DL/${u##*/}"; [ -f "$f" ] || { [ -s "$H" ] && curl -fsSL -K "$H" -o "$f" "https://us-west1-npm.pkg.dev/$AR_PROJECT/npmjs/${u#https://registry.npmjs.org/}" && echo "registry: fetched ${u##*/} from us-west1-npm.pkg.dev"; } ||
    { echo "registry: ${u##*/} from $u"; curl -fsSLo "$f" "$u"; }
  [ "sha512-$(openssl dgst -sha512 -binary "$f" | base64 -w0)" = "$s" ] || { rm -f "$f"; echo "stage-browsers: $u does not match its lockfile integrity (removed from the cache)" >&2; exit 1; }
  mkdir -p "$OUT/$p"
  tar -xzf "$f" -C "$OUT/$p" --strip-components=1 --no-same-owner
done
# One command per line: under set -e a failure of a non-final && member, or of docker save ahead of a
# pipe (no pipefail in sh), would otherwise go unnoticed and stage a missing or truncated image.
pull_pinned "$D"
docker tag "$img" "$I"
echo "$I" > "$OUT/image"
rm -f "$OUT/playwright.tar" "$OUT/playwright.tar.gz"
docker save -o "$OUT/playwright.tar" "$I"
gzip -1 "$OUT/playwright.tar"
# Again one command per line: a find, sha256sum or sort failure, or a line jq cannot read, ends the script.
S=$(mktemp); trap 'rm -f "$H" "$S"' EXIT
(cd "$OUT" && find . -type f -exec sha256sum {} +) > "$S"
sort -k 2 -o "$S" "$S"
jq -Rn --arg p "$OUT" '{schema: "busbar.native-conformance-inputs/1", bundles: {webrtc: {path: $p,
  files: ([inputs | (capture("^(?<h>[0-9a-f]{64})  [.]/(?<f>.+)$") // error("stage-browsers: unreadable checksum line")) | {(.f): {sha256: .h}}] | add)}}}' < "$S" > "${OUT%/*}/webrtc-inputs.json"
