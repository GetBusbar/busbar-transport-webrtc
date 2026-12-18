// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//
// $CONFORMANCE_OUT/report.json (busbar.conformance.report/1), built from the driver's own per-scenario results:
// the cells each leg graded. Counts are the SUBJECT leg's cells (2 browsers x 7 cells); the control leg and the
// two negative-control legs only set `controls`. A cell no leg graded (a browser that did not launch, an unarmed
// subject) is skipped, never passed.

import { existsSync, readFileSync, realpathSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";

export const BROWSERS = ["chromium", "firefox"];
export const CELLS = ["answer", "connected", "channel-text", "channel-binary", "media-round-trip", "media-codec", "close"];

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

/** Reads `name` under `gitDir`, refusing any path (`..`, absolute, symlink) that resolves outside it. */
function readInside(gitDir, name) {
  const root = realpathSync(gitDir);
  const target = realpathSync(resolve(root, name));
  const rel = relative(root, target);
  if (rel === "" || rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    throw new Error(`${name} resolves outside ${gitDir}`);
  }
  return readFileSync(target, "utf8");
}

/** The repository's HEAD commit, read from .git without running git (none is in the Playwright image).
 *  Every read is confined to the repository's own .git directory; anything else is "unknown". */
export function headCommit(repo) {
  try {
    const gitDir = join(repo, ".git");
    const head = readInside(gitDir, "HEAD").trim();
    const ref = /^ref: (.+)$/.exec(head);
    if (!ref) return head;
    const name = ref[1];
    if (!/^refs\/[A-Za-z0-9._\/-]+$/.test(name) || name.split("/").some((p) => p === ".." || p === "." || p === "")) {
      return "unknown";
    }
    if (existsSync(join(gitDir, name))) return readInside(gitDir, name).trim();
    const packed = readInside(gitDir, "packed-refs").split("\n")
      .find((l) => l.endsWith(` ${name}`));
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
  if (media === false || close === false) return "not-red";
  if (media == null || close == null) return "not-run";
  return "graded-red";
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
