// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//
// $CONFORMANCE_OUT/report.json (busbar.conformance.report/1), built from the driver's own per-scenario results:
// the cells each leg graded. Counts are the SUBJECT leg's cells (2 browsers x 7 cells); the control leg and the
// two negative-control legs only set `controls`. A cell no leg graded (a browser that did not launch, an unarmed
// subject) is skipped, never passed.

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

const BROWSERS = ["chromium", "firefox"];
const CELLS = ["answer", "connected", "channel-text", "channel-binary", "media-round-trip", "media-codec", "close"];

/** passed/failed/skipped/total of one leg verdict (`judge`'s shape). Cells outside the list (a page-level
 *  failure) that were graded FAIL count as extra failed cases. */
export function tally(verdict) {
  const t = { passed: 0, failed: 0, skipped: 0, total: BROWSERS.length * CELLS.length };
  const browsers = (verdict && verdict.browsers) || {};
  for (const b of BROWSERS) {
    const graded = browsers[b] || {};
    for (const c of CELLS) {
      if (!graded[c]) t.skipped++;
      else if (graded[c].pass) t.passed++;
      else t.failed++;
    }
    for (const [c, r] of Object.entries(graded)) {
      if (!CELLS.includes(c) && !r.pass) {
        t.failed++;
        t.total++;
      }
    }
  }
  return t;
}

/** The repository's HEAD commit, read from .git without running git (none is in the Playwright image). */
export function headCommit(repo) {
  try {
    const head = readFileSync(join(repo, ".git/HEAD"), "utf8").trim();
    const ref = /^ref: (.+)$/.exec(head);
    if (!ref) return head;
    const loose = join(repo, ".git", ref[1]);
    if (existsSync(loose)) return readFileSync(loose, "utf8").trim();
    const packed = readFileSync(join(repo, ".git/packed-refs"), "utf8").split("\n")
      .find((l) => l.endsWith(` ${ref[1]}`));
    return packed ? packed.split(" ")[0] : "unknown";
  } catch {
    return "unknown";
  }
}

function controlState(verdict) {
  if (!verdict || verdict.status === "not-run") return "not-run";
  return verdict.status === "pass" ? "pass" : "fail";
}

/** `bites` is true / false / null (null: the leg did not run). Both negative legs must bite. */
function negativeState(bites) {
  const { media, close } = bites || {};
  if (media == null || close == null) return "not-run";
  return media && close ? "graded-red" : "not-red";
}

export function buildReport({ verdicts, bites, version, commit, baseline }) {
  const t = tally(verdicts && verdicts.subject);
  return {
    schema: "busbar.conformance.report/1",
    suite: { name: "webrtc-browser", version, commit },
    origin: "ours",
    instrument: `${version} (browser driver only; the harness and every check are Busbar-written)`,
    passed: t.passed,
    total: t.total,
    failed: t.failed,
    skipped: t.skipped,
    controls: {
      control: controlState(verdicts && verdicts.control),
      negative_control: negativeState(bites),
      baseline: baseline || null,
    },
  };
}
