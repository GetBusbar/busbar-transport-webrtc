#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Busbar Inc and contributors
#
# The `webrtc-browser` suite of testing/conformance/suites.tsv. A launcher only (BLD-6): the harness,
# testing/webrtc-conformance/bin/drive.mjs, runs in the digest-pinned Playwright image stage-browsers.sh saved
# into /opt/busbar-conformance/webrtc, on the job's loopback, and boots core's PUBLISHED binary (BUSBAR_BIN, or
# BUSBAR_TEST_HARNESS_BIN with this job's key) with this repo's pack. Nothing is built; no Python runs.
set -eu
B=/opt/busbar-conformance/webrtc; I=$(cat "$B/image"); R=$(dirname "${BUSBAR_BIN:?}")
docker image inspect "$I" >/dev/null 2>&1 || docker load -qi "$B/playwright.tar.gz" >/dev/null
exec docker run --rm --init --network host --ipc host -u "$(id -u):$(id -g)" -e HOME=/tmp -w "$PWD" \
  -v "$PWD:$PWD:ro" -v "${CONFORMANCE_OUT:?}:$CONFORMANCE_OUT" -v "$B:$B:ro" -v "$R:$R:ro" \
  -e CONFORMANCE_OUT -e BUSBAR_BIN -e BUSBAR_TEST_HARNESS_BIN -e BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY \
  -e BUSBAR_CONFORMANCE_SELF_PACK -e BUSBAR_CONFORMANCE_PLUGINS_DIR \
  "$I" node testing/webrtc-conformance/bin/drive.mjs --suite
