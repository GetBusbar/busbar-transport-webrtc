#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The `webrtc-browser` conformance suite: headless Chromium and Firefox (Playwright 1.64.0) against
# busbar's terminating datagram path, using this repo's own harness (testing/webrtc-conformance).
# Legs: CONTROL (the browser against itself), NEGATIVE CONTROL (the subject with its line echo broken
# must grade red on media alone) and SUBJECT (armed or red). Pass only when all three hold.
#
# The subject is a test-only workspace member of this repo (webrtc-conformance-subject): a host that
# serves this repo's webrtc door through the connector library and echoes. It is no plane, no plugin and
# never shipped, and nothing here builds core. The digest-pinned Playwright browsers run from a read-only
# offline bundle in the same candidate-private network namespace.
# Needs CONFORMANCE_OUT and CARGO_TARGET_DIR (the test job provides them), jq and node.
set -uo pipefail

BROWSER_TOOLS=/opt/busbar-conformance/webrtc
REPO="$(pwd)"
H="$REPO/testing/webrtc-conformance"
PW_VERSION="$(jq -r '.devDependencies.playwright' "$H/package.json")"
OUT="${CONFORMANCE_OUT:?}"
TARGET="${CARGO_TARGET_DIR:-$REPO/target}"
export CARGO_TARGET_DIR="$TARGET"
REPORTS="$OUT/reports"
W="$(mktemp -d "${TMPDIR:-/tmp}/webrtc-browser.XXXXXX")"
trap 'rm -rf "$W"' EXIT
REAL_NODE="$(command -v node)"
LOG="$OUT/log.txt"
: >"$LOG"
say() { printf 'webrtc-browser: %s\n' "$*" | tee -a "$LOG" >&2; }

verdict() { # <status> <armed> <reason>
  jq -n --arg status "$1" --arg armed "$2" --arg reason "$3" --arg ver "$PW_VERSION" \
    '{suite:"webrtc-browser", status:$status, armed:($armed=="true"), standard:"W3C WebRTC / RFC 8825 (ICE, DTLS-SRTP, SCTP data channels), browser interop", plan:"Playwright headless Chromium and Firefox: control, negative control, subject", spec_version:("playwright " + $ver), reason:($reason[0:2000])}' >"$OUT/verdict.json"
}

# ---- the instruments first: a missing one fails in seconds, before any build ----
missing=""
[ -n "$REAL_NODE" ] || missing="$missing node"
[ -f "$BROWSER_TOOLS/node_modules/playwright/index.mjs" ] || missing="$missing $BROWSER_TOOLS/node_modules/playwright/index.mjs"
[ -x "$BROWSER_TOOLS/bin/chromium" ] || missing="$missing $BROWSER_TOOLS/bin/chromium"
[ -x "$BROWSER_TOOLS/bin/firefox" ] || missing="$missing $BROWSER_TOOLS/bin/firefox"
if [ -n "$missing" ]; then
  say "the pinned offline browser bundle (playwright $PW_VERSION) is unavailable on this runner; missing:$missing"
  verdict fail true "controller-staged pinned offline browser bundle is unavailable; missing:$missing"
  exit 1
fi

# The subject builds with the test job's own flags (workspace, all features), so it reuses the graph
# the tests just compiled instead of resolving a second feature set.
say "building webrtc-conformance-subject (a test-only member of this workspace)"
if ! cargo build --locked --workspace --all-features --example webrtc_conformance_subject >>"$LOG" 2>&1; then
  tail -n 40 "$LOG" >&2
  verdict fail true "the webrtc-conformance-subject did not build: see log.txt"
  exit 1
fi
export PLAYWRIGHT_BROWSERS_PATH="$BROWSER_TOOLS/browsers"
# The subject and browsers share only the candidate's private loopback namespace.
export WEBRTC_SUBJECT_HOST=127.0.0.1

# ---- the three legs, through the repo's own run.sh ----
rm -rf "$REPORTS"
fails=""; notrun=""
leg() { # <name> <run.sh mode>
  say "=== leg $1"
  local rc=0
  bash "$H/scripts/run.sh" "$2" >"$W/leg.log" 2>&1 || rc=$?
  # Native artifacts retain this stderr; include bounded underlying launch errors.
  tee -a "$LOG" <"$W/leg.log" | tail -c 65536 >&2
  say "leg $1: exit $rc"
  case "$rc" in
    0) ;;
    3) notrun="$notrun $1" ;;
    *) fails="$fails $1" ;;
  esac
}
rc=0; bash "$H/scripts/run.sh" --selftest >>"$LOG" 2>&1 || rc=$?
[ "$rc" -eq 0 ] || fails="$fails judgement-selftest"
leg control --control
leg negative-control --negative-control
leg subject --subject

detail="$("$REAL_NODE" -e '
  const fs = require("fs");
  for (const t of ["control", "negative-control", "negative-close-control", "subject"]) {
    try { const v = JSON.parse(fs.readFileSync(process.argv[1] + "/" + t + "/verdict.json", "utf8"));
      console.log(t + ": " + v.status + " (" + v.reason + ")"); } catch (e) { console.log(t + ": no verdict"); }
  }' "$REPORTS" | tr '\n' ' ')"
if [ -n "$fails" ]; then
  verdict fail true "legs failed:$fails. $detail"; exit 1
elif [ -n "$notrun" ]; then
  verdict not-run true "legs not run:$notrun. $detail"; exit 3
fi
verdict pass true "control, negative control and subject held for chromium and firefox. $detail"
