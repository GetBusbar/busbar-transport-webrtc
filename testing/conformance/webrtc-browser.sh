#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# The `webrtc-browser` suite of testing/conformance/suites.tsv. A launcher only (BLD-6): the harness,
# testing/webrtc-conformance/bin/drive.mjs, runs natively on the job's loopback with the bundle busbar-release
# conformance/instruments/playwright-stage.sh (native-v2) staged into /opt/busbar-conformance/webrtc: the locked
# Playwright npm packages under node_modules and the browsers of the digest-pinned Playwright image under browsers,
# unchanged. It boots core's PUBLISHED binary (BUSBAR_BIN, or BUSBAR_TEST_HARNESS_BIN with this job's key) with this
# repo's pack. No Docker image is loaded (the stager no longer saves one); nothing is built; no Python runs.
set -eu
B=/opt/busbar-conformance/webrtc
: "${BUSBAR_BIN:?}" "${CONFORMANCE_OUT:?}"
[ -f "$B/node_modules/playwright/index.mjs" ] && [ -d "$B/browsers" ] || {
  echo "webrtc-browser: the staged Playwright bundle (node_modules/playwright, browsers) is missing under $B" >&2; exit 1;
}
command -v node >/dev/null 2>&1 || { echo "webrtc-browser: node is not on PATH" >&2; exit 1; }
PLAYWRIGHT_BROWSERS_PATH="$B/browsers" HOME="${HOME:-/tmp}" exec node testing/webrtc-conformance/bin/drive.mjs --suite
