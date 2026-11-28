// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//
// The gate's report ($CONFORMANCE_OUT/report.json, busbar.conformance.report/1) is built from the driver's own
// per-scenario results: the cells each leg graded (`webrtc-conformance: <browser> <cell> PASS|FAIL`). These tests
// shape the legs' verdicts exactly as drive.mjs's `judge` returns them.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { buildReport, headCommit, tally } from "./report.mjs";

const BROWSERS = ["chromium", "firefox"];
const CELLS = ["answer", "connected", "channel-text", "channel-binary", "media-round-trip", "media-codec", "close"];

/** A leg verdict as `judge` returns it; `red` lists "<browser>/<cell>" graded FAIL, `absent` ones never graded. */
function leg(status, { red = [], absent = [], armed = true } = {}) {
  const browsers = {};
  for (const b of BROWSERS) {
    for (const c of CELLS) {
      const k = `${b}/${c}`;
      if (absent.includes(k)) continue;
      (browsers[b] ||= {})[c] = { pass: !red.includes(k), detail: "x" };
    }
  }
  return { armed, status, reason: "r", browsers };
}

const baseline = { file: "testing/webrtc-conformance/fixtures/good.txt", sha256: "ab".repeat(32), cases: 14 };
const held = {
  control: leg("pass"),
  "negative-control": leg("fail", { red: BROWSERS.map((b) => `${b}/media-round-trip`).concat(BROWSERS.map((b) => `${b}/media-codec`)) }),
  "negative-close-control": leg("fail", { red: BROWSERS.map((b) => `${b}/close`) }),
  subject: leg("pass"),
};
const bites = { media: true, close: true };
const make = (verdicts, b = bites, extra = {}) =>
  buildReport({ verdicts, bites: b, version: "playwright 1.64.0", commit: "c0ffee", baseline, ...extra });

test("a clean run reports every subject cell passed and both controls held", () => {
  const r = make(held);
  assert.equal(r.schema, "busbar.conformance.report/1");
  assert.deepEqual(r.suite, { name: "webrtc-browser", version: "playwright 1.64.0", commit: "c0ffee" });
  assert.equal(r.origin, "ours");
  assert.match(r.instrument, /browser driver only/);
  assert.deepEqual([r.passed, r.total, r.failed, r.skipped], [14, 14, 0, 0]);
  assert.equal(r.controls.control, "pass");
  assert.equal(r.controls.negative_control, "graded-red");
  assert.deepEqual(r.controls.baseline, baseline);
});

test("counts come from the subject leg's graded cells, not the controls'", () => {
  const r = make({ ...held, subject: leg("fail", { red: ["firefox/close", "chromium/media-codec"] }) });
  assert.deepEqual([r.passed, r.total, r.failed, r.skipped], [12, 14, 2, 0]);
});

test("a browser that never launched leaves its cells skipped, not passed", () => {
  const absent = CELLS.map((c) => `firefox/${c}`);
  assert.deepEqual(tally(leg("not-run", { absent })), { passed: 7, failed: 0, skipped: 7, total: 14 });
});

test("a page-level failure outside the cell list counts as a failed case", () => {
  const v = leg("fail", { absent: CELLS.map((c) => `chromium/${c}`) });
  v.browsers.chromium = { page: { pass: false, detail: "boom" } };
  assert.deepEqual(tally(v), { passed: 7, failed: 1, skipped: 7, total: 15 });
});

test("an unarmed or missing subject is all skipped", () => {
  assert.deepEqual(tally(undefined), { passed: 0, failed: 0, skipped: 14, total: 14 });
  const r = make({ ...held, subject: { armed: false, status: "not-run", reason: "no boot", browsers: {} } });
  assert.deepEqual([r.passed, r.failed, r.skipped, r.total], [0, 0, 14, 14]);
});

test("a control that failed is fail; one that did not run is not-run", () => {
  assert.equal(make({ ...held, control: leg("fail", { red: ["chromium/close"] }) }).controls.control, "fail");
  assert.equal(make({ ...held, control: leg("not-run") }).controls.control, "not-run");
  assert.equal(make({ ...held, control: undefined }).controls.control, "not-run");
});

test("the negative control is graded-red only when both negative legs bite", () => {
  assert.equal(make(held, { media: true, close: false }).controls.negative_control, "not-red");
  assert.equal(make(held, { media: false, close: true }).controls.negative_control, "not-red");
  assert.equal(make(held, { media: null, close: true }).controls.negative_control, "not-run");
  assert.equal(make(held, { media: true, close: null }).controls.negative_control, "not-run");
  assert.equal(make(held, { media: false, close: null }).controls.negative_control, "not-red");
  assert.equal(make(held, {}).controls.negative_control, "not-run");
});

test("a leg that disarmed the control reports a null baseline only when none was given", () => {
  assert.equal(make(held, bites, { baseline: null }).controls.baseline, null);
});

test("headCommit reads a detached or symbolic HEAD without git", () => {
  const dir = mkdtempSync(join(tmpdir(), "webrtc-head-"));
  try {
    const sha = "0123456789abcdef0123456789abcdef01234567";
    mkdirSync(join(dir, ".git/refs/heads"), { recursive: true });
    writeFileSync(join(dir, ".git/HEAD"), `${sha}\n`);
    assert.equal(headCommit(dir), sha);
    writeFileSync(join(dir, ".git/HEAD"), "ref: refs/heads/dev\n");
    writeFileSync(join(dir, ".git/refs/heads/dev"), `${sha}\n`);
    assert.equal(headCommit(dir), sha);
    assert.equal(headCommit(join(dir, "nowhere")), "unknown");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the baseline file is the control's captured cell list: 14 cases", () => {
  const f = new URL("../fixtures/good.txt", import.meta.url);
  const lines = readFileSync(f, "utf8").split("\n").filter((l) => l.startsWith("webrtc-conformance: "));
  assert.equal(lines.length, 14);
  assert.match(createHash("sha256").update(readFileSync(f)).digest("hex"), /^[0-9a-f]{64}$/);
});

test("headCommit never reads outside the repository's .git directory", () => {
  const outer = mkdtempSync(join(tmpdir(), "webrtc-head-escape-"));
  try {
    const sha = "0123456789abcdef0123456789abcdef01234567";
    const secret = join(outer, "secret.txt");
    writeFileSync(secret, `${sha}\n`);
    const repo = join(outer, "repo");
    mkdirSync(join(repo, ".git/refs/heads"), { recursive: true });
    // A HEAD whose ref climbs out of .git, an absolute ref, and a ref that is a symlink out.
    writeFileSync(join(repo, ".git/HEAD"), "ref: ../../../secret.txt\n");
    assert.equal(headCommit(repo), "unknown");
    writeFileSync(join(repo, ".git/HEAD"), `ref: ${secret}\n`);
    assert.equal(headCommit(repo), "unknown");
    writeFileSync(join(repo, ".git/HEAD"), "ref: refs/heads/linked\n");
    symlinkSync(secret, join(repo, ".git/refs/heads/linked"));
    assert.equal(headCommit(repo), "unknown");
    // packed-refs may not be a symlink out either.
    rmSync(join(repo, ".git/refs/heads/linked"));
    writeFileSync(secret, `${sha} refs/heads/linked\n`);
    symlinkSync(secret, join(repo, ".git/packed-refs"));
    assert.equal(headCommit(repo), "unknown");
    // A HEAD that is a symlink out.
    rmSync(join(repo, ".git/HEAD"));
    writeFileSync(secret, `${sha}\n`);
    symlinkSync(secret, join(repo, ".git/HEAD"));
    assert.equal(headCommit(repo), "unknown");
  } finally {
    rmSync(outer, { recursive: true, force: true });
  }
});
