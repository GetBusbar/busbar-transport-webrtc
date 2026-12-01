#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//
// THE WEBRTC-BROWSER CHECK (origin ours; Playwright is only the browser driver): headless Chromium and Firefox (Playwright, pinned in package.json; the browsers come
// with the digest-pinned Playwright image testing/conformance/webrtc-browser.sh runs this in) against core's
// PUBLISHED binary terminating a browser's WebRTC session through MIN-3 MediaRendezvous (IF §12.13) and this
// repo's transport. Every graded cell is one line
//
//   webrtc-conformance: <browser> <cell> PASS|FAIL <detail>
//
// and a leg's verdict is judged from those lines alone (`judge`), so the selftest proves the same judgement on
// captured fixtures without a browser.
//
// THE LEGS (`--suite`; all run, `pass` only when every one holds):
//   selftest                 the judgement, the page's close cell and the negative-control predicates bite
//   control                  the page against itself (two of the browser's own connections): must PASS
//   negative-control         the subject path with the far end's media echo broken: MUST be red on media alone
//   negative-close-control   the subject path with the far end's channel END never reported: MUST be red on close
//   subject                  the subject path: armed, and every cell PASS
//
// THE SUBJECT PATH. The gate's core boots with this repo's pack, its signed RTC relay fixture,
// the supporting plugins and testing/webrtc-conformance/core/. The page's offer goes to the
// fixture's streaming SDP door; core terminates it (RV_ACCEPT) and the plane posts a mirrored
// offer to its provider, which is this harness: a second page in the same browser
// answers and echoes. So every cell reads busbar's media path both ways, and `close` passes only when the far end
// saw the channel END the browser sent through core.
//
// MODES
//   --suite                                       every leg; writes $CONFORMANCE_OUT/verdict.json, reports/, log.txt
//   --judge <lines> --armed true|false --out <f>  judge captured lines
//   --selftest                                    the judgement bites (no browser)
// Exit 0 pass, 1 fail, 3 not-run.

import { spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  appendFileSync, closeSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync,
  writeFileSync,
} from "node:fs";
import { createServer, request } from "node:http";
import { createServer as tcpServer } from "node:net";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { BROWSERS, CELLS, buildReport, headCommit, tally } from "./report.mjs";

export { BROWSERS, CELLS };
const PREFIX = "webrtc-conformance: ";

const HERE = dirname(dirname(fileURLToPath(import.meta.url)));
const REPO = dirname(dirname(HERE));
const PAGE = join(HERE, "page/index.html");
const BUNDLE = "/opt/busbar-conformance/webrtc";
const PLAYWRIGHT = `${BUNDLE}/node_modules/playwright/index.mjs`;
// The runner's architecture: the image's browser builds and the companion packs are per architecture.
const ARM64 = process.arch === "arm64";
// The browser revisions Playwright 1.64.0 drives, as the pinned image carries them (PLAYWRIGHT_BROWSERS_PATH).
const BROWSER_ROOT = process.env.PLAYWRIGHT_BROWSERS_PATH || "/ms-playwright";
const EXECUTABLE = {
  // The full build in its headless mode: the headless shell ignores the secure-origin switch. Playwright 1.64.0
  // lays it out as chrome-linux64 on x64 and chrome-linux-arm64 on arm64.
  chromium: `${BROWSER_ROOT}/chromium-1248/${ARM64 ? "chrome-linux-arm64" : "chrome-linux64"}/chrome`,
  firefox: `${BROWSER_ROOT}/firefox-1555/firefox/firefox`,
};
// How long core gets to answer on its listener after it is started.
const BOOT_MS = 30000;

// Preserve actionable browser stderr, while bounding native evidence size.
function launchDiagnostic(error) {
  return Buffer.from(String(error?.message ?? error)).subarray(0, 16384).toString("utf8");
}

/** The verdict a run's lines earn: every browser, every cell, PASS; a browser that did not launch,
 *  or an unarmed subject, is not-run, never pass, unless a browser that did launch graded a cell
 *  FAIL, which is a fail. */
export function judge(lines, armed) {
  const browsers = {};
  const unavailable = [];
  for (const raw of lines) {
    if (!raw.startsWith(PREFIX)) continue;
    const [browser, cell, result, ...rest] = raw.slice(PREFIX.length).split(" ");
    if (!BROWSERS.includes(browser)) continue;
    if (cell === "launch" && result === "FAIL") {
      unavailable.push(`${browser}: ${rest.join(" ")}`);
      continue;
    }
    const cells = (browsers[browser] ||= Object.create(null));
    const prior = cells[cell];
    const pass = result === "PASS";
    const detail = rest.join(" ");
    if (!prior) cells[cell] = { pass, detail };
    else if (prior.pass !== pass) {
      cells[cell] = { pass: false, conflict: true, detail: `conflicting grades: ${prior.detail}; ${detail}` };
    } else if (!pass) prior.detail += "; " + detail;
  }
  if (!armed) {
    return { armed: false, status: "not-run", reason: "the subject was not armed", browsers };
  }
  const failed = Object.entries(browsers).flatMap(([b, cells]) =>
    Object.entries(cells).filter(([, r]) => !r.pass).map(([c, r]) => `${b}/${c}: ${r.detail}`));
  if (unavailable.length && failed.length) {
    return { armed: true, status: "fail", reason: `${failed.join("; ")}; browser unavailable: ${unavailable.join("; ")}`, browsers, unavailable };
  }
  if (unavailable.length) {
    return { armed: true, status: "not-run", reason: `browser unavailable: ${unavailable.join("; ")}`, browsers };
  }
  for (const b of BROWSERS) {
    for (const c of CELLS) {
      const got = browsers[b] && browsers[b][c];
      if (!got) failed.push(`${b}/${c}: not graded`);
    }
  }
  return failed.length
    ? { armed: true, status: "fail", reason: failed.join("; "), browsers }
    : { armed: true, status: "pass", reason: `${BROWSERS.length * CELLS.length} cell(s) passed`, browsers };
}

/** The negative control bites: red, and red on the media cells alone. The channel cells passing shows the
 *  instrument reached the subject; the media cells failing shows it catches a broken line. */
export function bitesOnMedia(v) {
  return isolatedFailure(v, "media-round-trip");
}

/** The negative close control bites: red on `close` while the channel itself echoed. */
export function bitesOnClose(v) {
  return isolatedFailure(v, "close");
}

function isolatedFailure(v, target) {
  return v.status === "fail" && !v.unavailable?.length && BROWSERS.every((browser) => {
    const cells = v.browsers[browser];
    if (!cells || Object.entries(cells).some(([c, r]) => r.conflict || (!r.pass && !CELLS.includes(c)))) return false;
    return CELLS.every((cell) => {
      const pass = cells[cell]?.pass;
      // With no returned packets, a browser can report either the negotiated
      // codec or no inbound codec. Both outcomes must have been graded.
      if (target === "media-round-trip" && cell === "media-codec") {
        return pass === true || (pass === false && cells[cell].detail === "codec null");
      }
      return pass === (cell !== target);
    });
  });
}

function exitFor(v) {
  return v.status === "pass" ? 0 : v.status === "fail" ? 1 : 3;
}

function write(out, v) {
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, JSON.stringify(v, null, 2) + "\n");
}

function selftest() {
  const all = (browser, result) => CELLS.map((c) => `${PREFIX}${browser} ${c} ${result} x`);
  const good = [...all("chromium", "PASS"), ...all("firefox", "PASS")];
  const failing = (cell) => good.map((l) => (l.includes(` ${cell} `) ? l.replace(" PASS ", " FAIL ") : l));
  const pageError = judge([...good, `${PREFIX}chromium page FAIL after grading`], true);
  const conflict = judge([`${PREFIX}chromium close FAIL early`, ...good], true);
  const checks = [
    ["page errors fail the verdict and report", pageError.status === "fail" && tally(pageError).failed === 1],
    ["a later pass cannot erase a failure", conflict.status === "fail" && tally(conflict).failed === 1],
    ["contradictory close grades cannot satisfy the negative control",
      !bitesOnClose(judge([...good, ...failing("close")], true))],
    ["launch diagnostics retain the underlying multiline error",
      launchDiagnostic(new Error("launch failed\nmissing native dependency")) === "launch failed\nmissing native dependency"],
    ["launch diagnostics are bounded", launchDiagnostic(new Error("x".repeat(20000))).length === 16384],
    ["good lines pass", judge(good, true).status === "pass"],
    ["unarmed never passes", judge(good, false).status === "not-run"],
    ["one failed cell fails", judge(good.map((l, i) => (i === 4 ? l.replace(" PASS ", " FAIL ") : l)), true).status === "fail"],
    ["a missing cell fails", judge(good.slice(1), true).status === "fail"],
    ["a missing browser fails", judge(all("chromium", "PASS"), true).status === "fail"],
    ["a browser that did not launch is not-run", judge([...good, `${PREFIX}firefox launch FAIL no binary`], true).status === "not-run"],
    ["a graded failure is a fail even when another browser did not launch", judge([...all("chromium", "FAIL"), `${PREFIX}firefox launch FAIL no binary`], true).status === "fail"],
    ["foreign lines are ignored", judge(["noise", ...good], true).status === "pass"],
    ["the media negative control bites on a broken media echo", bitesOnMedia(judge(failing("media-round-trip"), true))],
    ["the media negative control does not bite on a passing run", !bitesOnMedia(judge(good, true))],
    ["the media negative control does not bite when the channel failed too",
      !bitesOnMedia(judge(failing("media-round-trip").map((l) => (l.includes(" channel-text ") ? l.replace(" PASS ", " FAIL ") : l)), true))],
    ["the close negative control bites on a missing END", bitesOnClose(judge(failing("close"), true))],
    ["the close negative control does not bite on a passing run", !bitesOnClose(judge(good, true))],
    ["the media negative control requires an observed media failure",
      !bitesOnMedia(judge(good.filter((l) => !l.includes(" media-round-trip ")), true))],
    ["the media negative control requires both far closes",
      !bitesOnMedia(judge(failing("media-round-trip").map((l) => l.includes("firefox close ") ? l.replace(" PASS ", " FAIL ") : l), true))],
    ["the close negative control requires the binary echo",
      !bitesOnClose(judge(failing("close").filter((l) => !l.includes("chromium channel-binary ")), true))],
  ];
  let red = 0;
  for (const [name, held] of checks) {
    console.log(`  ${held ? "ok" : "RED"}: ${name}`);
    if (!held) red++;
  }
  return red === 0 ? 0 : 1;
}

// ---- the suite ----

let LOG = null;
function say(line) {
  const text = `webrtc-browser: ${line}`;
  console.error(text);
  if (LOG) appendFileSync(LOG, text + "\n");
}

function body(req) {
  return new Promise((resolve, reject) => {
    const parts = [];
    req.on("data", (c) => parts.push(c));
    req.on("end", () => resolve(Buffer.concat(parts).toString("utf8")));
    req.on("error", reject);
  });
}

/** One POST over loopback HTTP/1.1 (core's door and the plane's provider dial are plain HTTP here). */
function post(url, type, text, token) {
  return new Promise((resolve, reject) => {
    const headers = { "content-type": type };
    if (token) headers.authorization = `Bearer ${token}`;
    const req = request(url, { method: "POST", headers }, (res) => {
      body(res).then((b) => resolve({ status: res.statusCode, type: res.headers["content-type"], text: b }), reject);
    });
    req.on("error", reject);
    req.setTimeout(30000, () => req.destroy(new Error("no answer in 30 s")));
    req.end(text);
  });
}

// Record the negotiated sections without retaining SDP credentials, addresses or fingerprints.
function offerSections(sdp) {
  const sections = [];
  for (const section of sdp.split(/^m=/m).slice(1)) {
    const media = /^(audio|application) (\d+) /.exec(section);
    if (media) sections.push(`${media[1]}(port=${media[2]},bundle-only=${/^a=bundle-only\r?$/m.test(section)})`);
  }
  return sections.join(" ");
}

/** The harness's server: the page, the subject's offer relay, the far end's provider door and the close receipt.
 *  `state.core` holds the subject's origin and caller token; `state.far` is the far page, `state.brk` what the
 *  far end breaks on purpose ("", "media" or "close"). */
function harness(state) {
  const page = readFileSync(PAGE);
  const server = createServer(async (req, res) => {
    const reply = (status, type, text, headers = {}) => {
      res.writeHead(status, { "content-type": type, "cache-control": "no-store", ...headers });
      res.end(text);
    };
    try {
      const text = await body(req);
      const path = new URL(req.url, "http://h").pathname;
      if (req.method === "GET" && (path === "/" || path === "/index.html")) return reply(200, "text/html", page);
      if (req.method === "POST" && path === "/offer") {
        // The page's offer goes to the subject's SDP door as it is; its answer comes back as it is, and the
        // receipt the close cell polls is the far end's.
        if (!state.core) return reply(503, "text/plain", "no subject is running");
        const calls = `${state.core.url}/v1/realtime/calls`;
        say(`caller offer sections: ${offerSections(text)}`);
        let r;
        try {
          if (!state.brk) {
            const anonymous = await post(calls, "application/sdp", text);
            if (anonymous.status !== 403 || !anonymous.text.includes("a media session needs a verified caller")) {
              return reply(502, "text/plain", `anonymous offer: expected the verified-caller refusal (403), got HTTP ${anonymous.status}`);
            }
            say("anonymous offer refused by the verified-caller guard (403)");
          }
          r = await post(calls, "application/sdp", text, state.core.callerToken);
        } catch (e) {
          return reply(502, "text/plain", `the subject's SDP door did not answer: ${e.message}`);
        }
        if (!state.brk && r.status !== 201) {
          return reply(r.status, "text/plain", `verified offer: expected HTTP 201, got HTTP ${r.status}: ${r.text}`);
        }
        return reply(r.status, r.type || "text/plain", r.text, { location: "/receipt" });
      }
      if (req.method === "GET" && path === "/receipt") {
        // Read the current provider page's observation on every poll. A lost one-shot
        // POST from a closing channel must not erase an END the provider actually saw.
        const closed = await state.far?.evaluate(() => farEnds.at(-1)?.closed === true);
        return reply(closed ? 200 : 409, "text/plain", "");
      }
      if (req.method === "POST" && path.endsWith("/calls")) {
        // The provider's call form carries the dialled leg's SDP beside the session settings.
        if (!state.far) return reply(503, "text/plain", "no far end is open");
        const type = req.headers["content-type"] || "";
        let offer = text;
        if (type.toLowerCase().startsWith("multipart/form-data;")) {
          try {
            const form = await new Response(text, { headers: { "content-type": type } }).formData();
            offer = form.get("sdp");
          } catch {
            return reply(400, "text/plain", "the provider call form is malformed");
          }
        }
        if (typeof offer !== "string" || !offer.startsWith("v=0")) {
          return reply(400, "text/plain", "the provider call has no SDP offer");
        }
        say(`provider offer sections: ${offerSections(offer)}`);
        const answer = await state.far.evaluate(([sdp, brk]) => window.answerFar(sdp, brk), [offer, state.brk]);
        say(`provider answer sections: ${offerSections(answer)}`);
        return reply(201, "application/sdp", answer, { location: "/v1/realtime/calls/rtc_far_end" });
      }
      return reply(404, "text/plain", "not found");
    } catch (e) {
      say(`harness: ${req.method} ${req.url}: ${e.message}`);
      if (!res.headersSent) reply(500, "text/plain", String(e.message));
    }
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server)));
}

function freeTcp() {
  return new Promise((resolve, reject) => {
    const s = tcpServer();
    s.on("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

function fill(template, fields) {
  return readFileSync(template, "utf8").replace(/@([A-Z_]+)@/g, (_, k) => fields[k] ?? "");
}

function tail(file, bytes = 4000) {
  try {
    const b = readFileSync(file);
    return b.subarray(Math.max(0, b.length - bytes)).toString("utf8");
  } catch {
    return "";
  }
}

/** The plugins.fetch block pinning each of `files` in `dir` to its SHA-256 (served from `dir`). */
function fetchPins(dir, files) {
  const pins = files.map((f) => {
    const sha256 = createHash("sha256").update(readFileSync(join(dir, f))).digest("hex");
    return `    - { url: "http://127.0.0.1/${f}", sha256: "${sha256}" }`;
  });
  return ["  fetch:", ...pins].join("\n");
}

async function mintCaller(adminUrl, operatorToken) {
  const r = await post(`${adminUrl}/api/v1/admin/keys`, "application/json", JSON.stringify({
    name: "webrtc-conformance-caller",
    allowed_streams: ["realtime"],
  }), operatorToken);
  if (r.status < 200 || r.status >= 300) throw new Error(`admin key mint returned HTTP ${r.status}`);
  let minted;
  try {
    minted = JSON.parse(r.text);
  } catch {
    throw new Error("admin key mint did not return JSON");
  }
  if (typeof minted?.token !== "string" || !minted.token) {
    throw new Error("admin key mint did not return a caller token");
  }
  return minted.token;
}

/** Boot the subject and mint its caller for one leg. Resolves { url, callerToken, stop, log } or { error }. */
async function bootCore(dir, farOrigin) {
  const harnessBin = process.env.BUSBAR_TEST_HARNESS_BIN;
  const signed = Boolean(harnessBin && process.env.BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY);
  const bin = signed ? harnessBin : process.env.BUSBAR_BIN;
  const self = process.env.BUSBAR_CONFORMANCE_SELF_PACK;
  if (!bin || !existsSync(bin)) return { error: "core's published binary (BUSBAR_BIN) is not here" };
  if (!self || !existsSync(self)) {
    return { error: "this repository's pack (BUSBAR_CONFORMANCE_SELF_PACK) was not made: see the job's harness: lines" };
  }
  const plugins = join(dir, "plugins");
  mkdirSync(plugins, { recursive: true });
  const packs = [basename(self)];
  copyFileSync(self, join(plugins, basename(self)));
  const listed = readFileSync(join(REPO, "testing/conformance/plugins"), "utf8")
    .split("\n").map((l) => l.replace(/#.*/, "").trim()).filter(Boolean);
  const missing = [];
  // The fixture links the gate's qualified streaming logic. Only the fixture may mount
  // its SDP door: the production companion claims the same root term and route.
  const companions = listed.filter((name) => name !== "busbar-plane-streaming");
  for (const name of [...companions, "webrtc-conformance-relay"]) {
    // the gate seals each companion for this runner as <BUSBAR_CONFORMANCE_PLUGINS_DIR>/<name>.tar.gz (busbar-release gate.rs)
    const pack = join(process.env.BUSBAR_CONFORMANCE_PLUGINS_DIR || "/nonexistent", `${name}.tar.gz`);
    if (existsSync(pack)) {
      copyFileSync(pack, join(plugins, basename(pack)));
      packs.push(basename(pack));
    } else missing.push(name);
  }
  if (missing.length) {
    return { error: `the conformance gate did not provide required pack(s): ${missing.join(", ")}` };
  }
  const signingKey = spawnSync(bin, ["--generate-signing-key"], {
    stdio: ["ignore", "pipe", "ignore"], timeout: BOOT_MS,
  });
  if (signingKey.status !== 0 || !signingKey.stdout?.length) {
    return { error: `core (${basename(bin)}) could not generate a signing key` };
  }
  const operatorToken = randomBytes(32).toString("hex");
  const fields = {
    CORE_PORT: String(await freeTcp()),
    ADMIN_PORT: String(await freeTcp()),
    FAR_PORT: new URL(farOrigin).port,
    PLUGINS_DIR: plugins,
    ADMIN_TOKEN_DIGEST: createHash("sha256").update(operatorToken).digest("hex"),
    // Every archive core opens before its Store is up (the planes it binds at start, the store, the
    // transports) loads only when the base config pins its exact SHA-256 in plugins.fetch (core
    // appbuild::validate_bootstrap_archive, root/boot.rs authorize_native_image). A pin the file in
    // plugins.dir already hashes to is served from there: nothing is fetched.
    FETCH: fetchPins(plugins, packs),
  };
  writeFileSync(join(dir, "config.yaml"), fill(join(HERE, "core/config.yaml"), fields));
  writeFileSync(join(dir, "providers.yaml"), fill(join(HERE, "core/providers.yaml"), fields));
  const log = join(dir, "core.log");
  const fd = openSync(log, "a");
  let child;
  try {
    child = spawn(bin, [], {
      cwd: dir,
      env: {
        ...process.env,
        BUSBAR_CONFIG: join(dir, "config.yaml"),
        BUSBAR_STATE_FILE: "",
        WEBRTC_SIGNING_KEY: signingKey.stdout.toString("utf8").trim(),
        WEBRTC_FAR_END_KEY: "webrtc-conformance-far-end",
      },
      stdio: ["ignore", fd, fd],
    });
  } finally {
    closeSync(fd);
  }
  let exited = null;
  child.on("exit", (code, signal) => { exited = signal || `exit ${code}`; });
  child.on("error", (e) => { exited = `did not start (${e.message})`; });
  const url = `http://127.0.0.1:${fields.CORE_PORT}`;
  const stop = () => new Promise((resolve) => {
    if (exited) return resolve();
    child.once("exit", () => resolve());
    child.kill("SIGTERM");
    setTimeout(() => child.kill("SIGKILL"), 5000).unref();
  });
  const until = Date.now() + BOOT_MS;
  while (Date.now() < until) {
    if (exited) return { error: `core (${basename(bin)}) ${exited} at boot: ${tail(log)}` };
    const up = await new Promise((resolve) => {
      const req = request(`${url}/healthz`, (res) => { res.resume(); resolve(true); });
      req.on("error", () => resolve(false));
      req.setTimeout(1000, () => req.destroy());
      req.end();
    });
    if (up) {
      let callerToken;
      try {
        callerToken = await mintCaller(`http://127.0.0.1:${fields.ADMIN_PORT}`, operatorToken);
      } catch (e) {
        await stop();
        return { error: `core could not mint the WebRTC caller: ${e.message}` };
      }
      say(`subject: ${basename(bin)} (${signed ? "harness-signed packs" : "unsigned packs, allow_unsigned"}) at ${url}, media listener 127.0.0.1 (one UDP port per media session)`);
      return { url, callerToken, stop, log };
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  await stop();
  return { error: `core did not answer on ${url} within ${BOOT_MS / 1000} s: ${tail(log)}` };
}

/** Drive both browsers through one leg; `mode` is the page's `cell` or `control`. Returns the leg's verdict. */
async function drive(pw, state, origin, mode, out) {
  const lines = [];
  const record = (l) => {
    lines.push(l);
    say(l.slice(PREFIX.length));
  };
  // Each browser reaches signaling and ICE over loopback; enable loopback ICE explicitly.
  const launch = {
    chromium: () =>
      pw.chromium.launch({
        headless: true,
        executablePath: EXECUTABLE.chromium,
        args: [
          "--allow-loopback-in-peer-connection",
          "--use-fake-ui-for-media-stream",
          "--use-fake-device-for-media-stream",
          `--unsafely-treat-insecure-origin-as-secure=${origin}`,
        ],
      }),
    firefox: () =>
      pw.firefox.launch({
        headless: true,
        executablePath: EXECUTABLE.firefox,
        firefoxUserPrefs: {
          "media.peerconnection.ice.loopback": true,
          "media.navigator.streams.fake": true,
          "media.navigator.permission.disabled": true,
          // Fake capture must count as permitted capture for Firefox's ICE
          // address policy; otherwise it requires a non-loopback default route.
          "media.navigator.permission.fake": true,
          "dom.securecontext.allowlist": "127.0.0.1",
          "media.devices.insecure.enabled": true,
          "media.getusermedia.insecure.enabled": true,
        },
      }),
  };
  for (const b of BROWSERS) {
    let browser;
    try {
      browser = await launch[b]();
    } catch (e) {
      const diagnostic = launchDiagnostic(e);
      mkdirSync(dirname(out), { recursive: true });
      writeFileSync(join(dirname(out), `${b}-launch.log`), diagnostic + "\n");
      say(`${b} launch diagnostics:\n${diagnostic}`);
      record(`${PREFIX}${b} launch FAIL ${String(e.message).split("\n")[0]}`);
      continue;
    }
    try {
      const context = await browser.newContext();
      if (mode === "cell") {
        state.far = await context.newPage();
        await state.far.goto(origin);
        if (b === "firefox") {
          // Firefox checks capture permission per window when gathering host ICE candidates.
          // Hold a fake input on the provider page as on the caller. It is never sent to the peer.
          await state.far.evaluateHandle(() => navigator.mediaDevices.getUserMedia({ audio: true }));
        }
      }
      const page = await context.newPage();
      await page.goto(origin);
      const cells = await page.evaluate((m) => (m === "control" ? window.runControl() : window.runCell()), mode);
      for (const c of Object.keys(cells)) {
        const r = cells[c];
        record(`${PREFIX}${b} ${c} ${r.pass ? "PASS" : "FAIL"} ${String(r.detail).replace(/\s+/g, " ").slice(0, 300)}`);
      }
      if (state.far && Object.values(cells).some((cell) => !cell.pass)) {
        const caller = await page.evaluate(() => window.callerCounters);
        if (caller) say(`${b} caller before close: ${JSON.stringify(caller)}`);
        const stats = await state.far.evaluate(async () => {
          const pc = farEnds.at(-1)?.pc;
          return pc ? peerCounters(pc) : { providerPeer: false };
        }).catch(() => ({ statsUnavailable: true }));
        say(`${b} provider peer: ${JSON.stringify(stats)}`);
      }
    } catch (e) {
      record(`${PREFIX}${b} page FAIL ${String(e.message).split("\n")[0]}`);
    } finally {
      state.far = null;
      await browser.close();
    }
  }
  const v = judge(lines, true);
  write(out, v);
  say(`${mode}: ${v.status}: ${v.reason}`);
  return v;
}

/** One leg over the subject path: core boots fresh, the far end breaks `brk`. */
async function subjectLeg(pw, state, origin, brk, out) {
  const dir = mkdtempSync(join(tmpdir(), "webrtc-core-"));
  try {
    const core = await bootCore(dir, origin);
    if (core.error) {
      say(`subject: ${core.error}`);
      if (existsSync(join(dir, "core.log"))) {
        mkdirSync(dirname(out), { recursive: true });
        copyFileSync(join(dir, "core.log"), join(dirname(out), "core.log"));
      }
      const v = { armed: false, status: "not-run", reason: `the subject did not boot: ${core.error}`.slice(0, 2000), browsers: {} };
      write(out, v);
      return v;
    }
    state.core = core;
    state.brk = brk;
    try {
      return await drive(pw, state, origin, "cell", out);
    } finally {
      state.core = null;
      state.brk = "";
      await core.stop();
      // The report directory may not exist yet if the leg threw early: a copy must not mask that error.
      mkdirSync(dirname(out), { recursive: true });
      copyFileSync(core.log, join(dirname(out), "core.log"));
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// What the legs graded, for report.json (written once the suite has returned, whatever its verdict).
const RES = { verdicts: {}, bites: {} };
const BASELINE = "testing/webrtc-conformance/fixtures/good.txt";

function writeReport(out) {
  const version = JSON.parse(readFileSync(join(HERE, "package.json"), "utf8")).devDependencies.playwright;
  const file = join(REPO, BASELINE);
  const baseline = existsSync(file)
    ? {
        file: BASELINE,
        sha256: createHash("sha256").update(readFileSync(file)).digest("hex"),
        cases: readFileSync(file, "utf8").split("\n").filter((l) => l.startsWith(PREFIX)).length,
      }
    : null;
  const report = buildReport({ verdicts: RES.verdicts, bites: RES.bites, version: `playwright ${version}`, commit: headCommit(REPO), baseline });
  write(join(out, "report.json"), report);
  say(`report: ${report.passed}/${report.total} passed, ${report.failed} failed, ${report.skipped} skipped; control ${report.controls.control}, negative control ${report.controls.negative_control}`);
}

function suiteVerdict(out, status, reason, version) {
  write(join(out, "verdict.json"), {
    suite: "webrtc-browser",
    status,
    armed: RES.verdicts.subject?.armed === true,
    standard: "W3C WebRTC / RFC 8825 (ICE, DTLS-SRTP, SCTP data channels), browser interop",
    plan: "Busbar's own check, not third-party conformance: our drive.mjs drives headless Chromium and Firefox through Playwright: control, negative controls, subject (core's published binary through MediaRendezvous)",
    spec_version: `Busbar harness drive.mjs (origin ours); instrument: playwright ${version}, browser driver only`,
    reason: reason.slice(0, 2000),
  });
  say(`verdict: ${status}: ${reason.slice(0, 2000)}`);
  return status === "pass" ? 0 : status === "fail" ? 1 : 3;
}

async function suite() {
  const out = process.env.CONFORMANCE_OUT;
  if (!out) {
    console.error("drive.mjs --suite: CONFORMANCE_OUT is not set");
    return 2;
  }
  const version = JSON.parse(readFileSync(join(HERE, "package.json"), "utf8")).devDependencies.playwright;
  const reports = join(out, "reports");
  rmSync(reports, { recursive: true, force: true });
  mkdirSync(reports, { recursive: true });
  LOG = join(out, "log.txt");
  writeFileSync(LOG, "");

  const fails = [];
  const notrun = [];

  say("=== leg selftest");
  let held = selftest() === 0;
  const close = spawnSync(process.execPath, ["--test", join(HERE, "page/close_test.mjs"), join(HERE, "bin/report_test.mjs")], { encoding: "utf8" });
  appendFileSync(LOG, close.stdout + close.stderr);
  held &&= close.status === 0;
  const fixture = (f, armed) => judge(readFileSync(join(HERE, "fixtures", f), "utf8").split("\n"), armed).status;
  held &&= fixture("good.txt", true) === "pass" && fixture("bad.txt", true) === "fail" && fixture("good.txt", false) === "not-run";
  say(`leg selftest: ${held ? "held" : "RED"}`);
  if (!held) fails.push("judgement-selftest");

  let pw;
  try {
    pw = await import(PLAYWRIGHT);
  } catch (e) {
    const why = `the pinned browser instrument (playwright ${version}) is unavailable: ${e.message}`;
    say(why);
    return suiteVerdict(out, "fail", `${why}${fails.length ? `; legs failed: ${fails.join(" ")}` : ""}`, version);
  }

  const state = { core: null, far: null, brk: "" };
  const server = await harness(state);
  const origin = `http://127.0.0.1:${server.address().port}`;
  try {
    say("=== leg control");
    const control = await drive(pw, state, origin, "control", join(reports, "control/verdict.json"));
    RES.verdicts.control = control;
    if (control.status === "not-run") notrun.push("control");
    else if (control.status !== "pass") fails.push("control");

    say("=== leg negative-control");
    const media = await subjectLeg(pw, state, origin, "media", join(reports, "negative-control/verdict.json"));
    RES.verdicts["negative-control"] = media;
    RES.bites.media = media.status === "not-run" ? null : bitesOnMedia(media);
    if (media.status === "not-run") notrun.push("negative-control");
    else {
      const bites = RES.bites.media;
      say(`negative-control ${bites ? "bites" : "DOES NOT BITE"}: ${media.reason}`);
      if (!bites) fails.push("negative-control");
    }

    say("=== leg negative-close-control");
    const closing = await subjectLeg(pw, state, origin, "close", join(reports, "negative-close-control/verdict.json"));
    RES.verdicts["negative-close-control"] = closing;
    RES.bites.close = closing.status === "not-run" ? null : bitesOnClose(closing);
    if (closing.status === "not-run") notrun.push("negative-close-control");
    else {
      const bites = RES.bites.close;
      say(`negative-close-control ${bites ? "bites" : "DOES NOT BITE"}: ${closing.reason}`);
      if (!bites) fails.push("negative-close-control");
    }

    say("=== leg subject");
    const subject = await subjectLeg(pw, state, origin, "", join(reports, "subject/verdict.json"));
    RES.verdicts.subject = subject;
    if (subject.status === "not-run" && subject.armed) notrun.push("subject");
    else if (subject.status !== "pass") fails.push("subject");
  } finally {
    server.close();
  }

  const detail = ["control", "negative-control", "negative-close-control", "subject"].map((t) => {
    try {
      const v = JSON.parse(readFileSync(join(reports, t, "verdict.json"), "utf8"));
      return `${t}: ${v.status} (${v.reason})`;
    } catch {
      return `${t}: no verdict`;
    }
  }).join(" ");
  if (fails.length) return suiteVerdict(out, "fail", `legs failed: ${fails.join(" ")}. ${detail}`, version);
  if (notrun.length) return suiteVerdict(out, "not-run", `legs not run: ${notrun.join(" ")}. ${detail}`, version);
  return suiteVerdict(out, "pass", `control, negative controls and subject held for chromium and firefox. ${detail}`, version);
}

const args = process.argv.slice(2);
const opt = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
if (args.includes("--selftest")) {
  process.exit(selftest());
} else if (opt("--judge")) {
  const v = judge(readFileSync(opt("--judge"), "utf8").split("\n"), opt("--armed") === "true");
  write(opt("--out"), v);
  process.exit(exitFor(v));
} else if (args.includes("--suite")) {
  const code = await suite();
  if (process.env.CONFORMANCE_OUT) writeReport(process.env.CONFORMANCE_OUT);
  process.exit(code);
} else {
  console.error("usage: drive.mjs --suite | --judge <f> --armed <b> --out <f> | --selftest");
  process.exit(2);
}
