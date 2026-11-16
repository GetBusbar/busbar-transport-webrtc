#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# The webrtc-browser instrument stager (busbar-release ci/instruments.tsv runs it from this checkout with OUT and DL set).
# A launcher only (BLD-6: no Python; third-party tools run in pinned images). $OUT gets the Playwright image pinned by
# digest (linux/amd64: node, Chromium 1248, Firefox 1555), tagged and saved for the job's instrument cache, and
# package-lock.json's packages, each checked against its sha512 integrity before it is unpacked. webrtc-inputs.json
# beside $OUT lists every staged file's sha256 (busbar.native-conformance-inputs/1).
set -eu
D=mcr.microsoft.com/playwright@sha256:bc72a8df40831ded821e3cbc79c318c21b44d6e51dff9fd89ace7a8249c5b462 I=busbar-conformance/playwright:1.64.0-bc72a8df
mkdir -p "$OUT" "$DL"
jq -r '.packages | to_entries[] | select(.key != "") | "\(.key) \(.value.resolved) \(.value.integrity)"' testing/webrtc-conformance/package-lock.json | while read -r p u s; do
  f="$DL/${u##*/}"; [ -f "$f" ] || curl -fsSLo "$f" "$u"
  [ "sha512-$(openssl dgst -sha512 -binary "$f" | base64 -w0)" = "$s" ] || { echo "stage-browsers: $u does not match its lockfile integrity" >&2; exit 1; }
  mkdir -p "$OUT/$p" && tar -xzf "$f" -C "$OUT/$p" --strip-components=1 --no-same-owner; done
docker pull -q "$D" >/dev/null && docker tag "$D" "$I" && echo "$I" > "$OUT/image" && docker save "$I" | gzip -1 > "$OUT/playwright.tar.gz"
(cd "$OUT" && find . -type f | sort | xargs sha256sum) | jq -Rn --arg p "$OUT" '{schema: "busbar.native-conformance-inputs/1", bundles: {webrtc: {path: $p,
  files: ([inputs | capture("^(?<h>[0-9a-f]{64})  [.]/(?<f>.+)$") | {(.f): {sha256: .h}}] | add)}}}' > "${OUT%/*}/webrtc-inputs.json"
