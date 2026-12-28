// Headless check for the static cognitive demo (website/demo.html).
//
//   node website/tests/demo-check.mjs
//   node website/tests/demo-check.mjs --screenshot /tmp/opencode/demo-desktop.png
//
// Uses the repository's playwright-core + cached Chromium, serves website/ on a
// random local port, verifies every family against the public demo answer key,
// checks mobile overflow, the opt-in live-widget loader (with a local mock
// widget; no external requests) and runs axe-core when available.
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import assert from "node:assert/strict";
import { chromium } from "playwright-core";

const SITE = path.resolve(import.meta.dirname, "..");
function findChrome() {
  if (process.env.VERITY_CHROMIUM_PATH) return process.env.VERITY_CHROMIUM_PATH;
  const expected = chromium.executablePath();
  if (fs.existsSync(expected)) return expected;
  const cache = path.join(os.homedir(), ".cache", "ms-playwright");
  if (fs.existsSync(cache)) {
    const dirs = fs.readdirSync(cache).filter((d) => d.startsWith("chromium-")).sort().reverse();
    for (const d of dirs) {
      for (const sub of ["chrome-linux64", "chrome-linux"]) {
        const p = path.join(cache, d, sub, "chrome");
        if (fs.existsSync(p)) return p;
      }
    }
  }
  return expected;
}
const CHROME = findChrome();
const SHOT = process.argv.includes("--screenshot") ? process.argv[process.argv.indexOf("--screenshot") + 1] : "";

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".svg": "image/svg+xml",
  ".mp3": "audio/mpeg",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
};

const MOCK_WIDGET = `/* local test mock, not shipped */\nwindow.Verity = {
  render: function (sel, opts) {
    var el = document.querySelector(sel);
    if (!el) throw new Error("missing mount");
    el.dataset.sitekey = opts.sitekey || "";
    el.dataset.apiBase = opts.apiBase || "";
    el.innerHTML = '<button type="button" id="mock-widget-btn">I am not a bot</button>';
    setTimeout(function () { if (opts.callback) opts.callback("vfy_demo_mock_token_1234567890"); }, 60);
    return { destroy: function () { el.innerHTML = ""; } };
  }
};`;

function startServer() {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    if (url.pathname === "/mock/widget.js") {
      res.writeHead(200, { "Content-Type": "text/javascript; charset=utf-8", "Cache-Control": "no-store" });
      res.end(MOCK_WIDGET);
      return;
    }
    if (url.pathname.startsWith("/missing/")) {
      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("not found");
      return;
    }
    let rel = decodeURIComponent(url.pathname);
    if (rel === "/") rel = "/index.html";
    const file = path.join(SITE, rel);
    if (!file.startsWith(SITE) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
      res.writeHead(404, { "Content-Type": "text/plain" });
      res.end("not found");
      return;
    }
    res.writeHead(200, {
      "Content-Type": MIME[path.extname(file)] || "application/octet-stream",
      "Cache-Control": "no-store",
    });
    fs.createReadStream(file).pipe(res);
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, port: server.address().port })));
}

async function run() {
  assert.ok(fs.existsSync(CHROME), `Chromium not found at ${CHROME}; set VERITY_CHROMIUM_PATH`);
  const { server, port } = await startServer();
  const base = `http://127.0.0.1:${port}`;
  const browser = await chromium.launch({ executablePath: CHROME, args: ["--no-sandbox"] });
  const failures = [];
  let axeResult = "skipped (axe unavailable)";
  try {
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, deviceScaleFactor: 1 });
    const page = await ctx.newPage();
    const consoleErrors = [];
    const pageErrors = [];
    const initialRequests = [];
    page.on("console", (msg) => { if (msg.type() === "error") consoleErrors.push(msg.text()); });
    page.on("pageerror", (err) => pageErrors.push(String(err)));
    page.on("request", (req) => {
      if (initialRequests.length < 200) initialRequests.push(req.url());
    });

    await page.goto(`${base}/demo.html`, { waitUntil: "load" });
    await page.waitForSelector("#tab-hidden_clicks[aria-selected='true']");
    await page.waitForSelector("#cog-stage");

    // Default is local-only: no live widget or external requests on load.
    const external = initialRequests.filter((u) => !u.startsWith(base));
    assert.deepEqual(external, [], "demo page made external requests on load");
    assert.ok(!initialRequests.some((u) => u.endsWith("/widget.js") || u.includes("/mock/")), "live widget loaded before opt-in");
    assert.equal(await page.locator("#live-status").textContent(), "No live server configured. Nothing has been requested.");

    const samples = await page.evaluate(() => window.VERITY_DEMO_SAMPLES);
    assert.equal(samples.length, 16, "expected 16 samples (2 per family)");
    const families = ["hidden_clicks", "path_trace", "rotate_match", "click_order", "dot_count", "block_fit", "slider_fit", "sequence_recall"];
    for (const fam of families) {
      assert.equal(samples.filter((s) => s.family === fam).length, 2, `${fam} samples`);
    }

    // One interaction per family using the generated answer key.
    for (const fam of families) {
      await page.click(`#tab-${fam}`);
      await page.waitForFunction((f) => document.querySelector(`#tab-${f}`).getAttribute("aria-selected") === "true" && document.querySelector("#cog-result"), fam);
      // The demo resets to sample index 0 when a family is first opened.
      const cur = samples.find((s) => s.family === fam);
      const meta = cur.answer;
      if (fam === "dot_count") {
        await page.fill("#cog-count", "999");
        await page.click("[data-cog-check]");
        await page.waitForFunction(() => document.querySelector("#cog-result").dataset.state === "err");
        await page.fill("#cog-count", String(meta.count));
        await page.click("[data-cog-check]");
      } else if (fam === "block_fit") {
        await page.click(`[data-cog-choice="${meta.choice}"]`);
        await page.click("[data-cog-check]");
      } else if (fam === "rotate_match") {
        await page.evaluate((angle) => {
          const el = document.querySelector("#cog-slider");
          el.value = String(angle);
          el.dispatchEvent(new Event("input", { bubbles: true }));
        }, meta.angle);
        await page.click("[data-cog-check]");
      } else if (fam === "slider_fit") {
        const rawT = await page.evaluate((s) => {
          const w = s.width;
          const pw = s.piece_width || 0;
          const tx = s.answer.target_x;
          const t = (tx * w - pw / 2) / (w - pw);
          return Math.max(0, Math.min(1000, Math.round(t * 1000)));
        }, cur);
        await page.evaluate((t) => {
          const el = document.querySelector("#cog-slider");
          el.value = String(t);
          el.dispatchEvent(new Event("input", { bubbles: true }));
        }, rawT);
        await page.click("[data-cog-check]");
      } else if (fam === "sequence_recall") {
        const locked = await page.locator("#cog-seq-grid .cog-seq-cell:disabled").count();
        assert.equal(locked, 9, "sequence grid should stay locked until duration_ms");
        await page.waitForFunction(() => {
          const cells = [...document.querySelectorAll("#cog-seq-grid .cog-seq-cell")];
          return cells.length === 9 && cells.every((c) => !c.disabled);
        }, null, { timeout: 10000 });
        // Wrong order must fail locally.
        await page.click(`[data-seq-cell="${meta.sequence[1]}"]`);
        await page.click("[data-cog-check]");
        await page.waitForFunction(() => document.querySelector("#cog-result").dataset.state === "err");
        // Repeats are ignored; Clear resets pins.
        await page.click("[data-cog-clear]");
        await page.click(`[data-seq-cell="${meta.sequence[0]}"]`);
        await page.click(`[data-seq-cell="${meta.sequence[0]}"]`);
        assert.equal(await page.locator(".cog-seq-pin:not([hidden])").count(), 1, "repeat tile tap should be ignored");
        await page.click("[data-cog-clear]");
        assert.equal(await page.locator(".cog-seq-pin:not([hidden])").count(), 0, "Clear should clear sequence pins");
        // Replay clears pins and relocks the grid for duration_ms.
        await page.click("[data-cog-replay]");
        assert.equal(await page.locator("#cog-seq-grid .cog-seq-cell:disabled").count(), 9, "Replay should relock the grid");
        await page.waitForFunction(() => {
          const cells = [...document.querySelectorAll("#cog-seq-grid .cog-seq-cell")];
          return cells.length === 9 && cells.every((c) => !c.disabled);
        }, null, { timeout: 10000 });
        for (const idx of meta.sequence) await page.click(`[data-seq-cell="${idx}"]`);
        await page.click("[data-cog-check]");
      } else if (fam === "path_trace") {
        const target = meta.targets[0];
        await page.locator("#cog-img").scrollIntoViewIfNeeded();
        const box = await page.locator("#cog-img").boundingBox();
        await page.mouse.click(box.x + target[0] * box.width, box.y + target[1] * box.height);
        await page.click("[data-cog-check]");
      } else {
        await page.locator("#cog-img").scrollIntoViewIfNeeded();
        const box = await page.locator("#cog-img").boundingBox();
        for (const t of meta.targets) {
          await page.mouse.click(box.x + t[0] * box.width, box.y + t[1] * box.height);
        }
        await page.click("[data-cog-check]");
      }
      await page.waitForFunction(() => document.querySelector("#cog-result").dataset.state === "ok", null, { timeout: 5000 });
      const state = await page.getAttribute("#cog-result", "data-state");
      assert.equal(state, "ok", `${fam} should verify locally`);
      console.log(`ok ${fam}: ${cur.id} verified locally`);
    }

    // Hidden clicks: keyboard crosshair can place a pin, clear removes it.
    await page.click("#tab-hidden_clicks");
    await page.locator("#cog-stage").focus();
    await page.keyboard.press("Enter");
    assert.equal(await page.locator(".cog-pin[data-pin]").count(), 1, "keyboard Space/Enter should place a pin");
    await page.click("[data-cog-clear]");
    assert.equal(await page.locator(".cog-pin[data-pin]").count(), 0, "Clear should remove pins");

    // Sequence recall: arrow keys move between unlocked grid cells, Enter picks.
    await page.click("#tab-sequence_recall");
    await page.waitForFunction(() => {
      const cells = [...document.querySelectorAll("#cog-seq-grid .cog-seq-cell")];
      return cells.length === 9 && cells.every((c) => !c.disabled);
    }, null, { timeout: 10000 });
    const firstSeq = samples.find((s) => s.family === "sequence_recall");
    await page.locator(`[data-seq-cell="${firstSeq.answer.sequence[0]}"]`).focus();
    await page.keyboard.press("ArrowRight");
    const movedTo = await page.evaluate(() => document.activeElement && document.activeElement.getAttribute("data-seq-cell"));
    assert.equal(movedTo, String((firstSeq.answer.sequence[0] % 3 + 1) % 3 + Math.floor(firstSeq.answer.sequence[0] / 3) * 3), "ArrowRight should move to the next grid cell");
    await page.keyboard.press("Enter");
    assert.equal(await page.locator(".cog-seq-pin:not([hidden])").count(), 1, "keyboard Enter should pick a sequence tile");

    // New sample cycles and reset works.
    await page.click("[data-cog-new]");
    const newSampleText = await page.locator(".cog-head-label").textContent();
    assert.match(newSampleText, /Sample 2 of 2/);

    // Live widget loader: validates input, loads local mock, renders, and errors gracefully.
    await page.fill("#live-api", "not a url");
    await page.fill("#live-sitekey", "pub_demo_mock_key_1234");
    await page.click("#live-submit");
    await page.waitForFunction(() => document.querySelector("#live-status").dataset.state === "err");
    await page.fill("#live-api", `${base}/mock`);
    await page.fill("#live-sitekey", "vsk_secret_should_be_rejected");
    await page.click("#live-submit");
    const secretErr = await page.locator("#live-status").textContent();
    assert.match(secretErr, /secret key/);
    await page.fill("#live-sitekey", "pub_demo_mock_key_1234");
    await page.click("#live-submit");
    await page.waitForSelector("#mock-widget-btn");
    await page.waitForFunction(() => document.querySelector("#live-status").dataset.state === "ok" && document.querySelector("#live-token").textContent.includes("vfy_demo"));
    assert.equal(await page.getAttribute("#live-widget", "data-sitekey"), "pub_demo_mock_key_1234");
    await page.click("#live-clear");
    assert.equal(await page.locator("#mock-widget-btn").count(), 0);
    const errorsBeforeMissing = consoleErrors.slice();
    await page.fill("#live-api", `${base}/missing`);
    await page.fill("#live-sitekey", "pub_demo_mock_key_1234");
    await page.click("#live-submit");
    await page.waitForFunction(() => document.querySelector("#live-status").dataset.state === "err" && /Could not load/.test(document.querySelector("#live-status").textContent), null, { timeout: 5000 });
    if (SHOT) {
      await page.click("#live-clear");
      await page.click("#tab-sequence_recall");
      await page.waitForFunction(() => {
        const cells = [...document.querySelectorAll("#cog-seq-grid .cog-seq-cell")];
        return cells.length === 9 && cells.every((c) => !c.disabled);
      }, null, { timeout: 10000 });
      const seqShot = samples.find((s) => s.family === "sequence_recall");
      for (const idx of seqShot.answer.sequence.slice(0, 2)) await page.click(`[data-seq-cell="${idx}"]`);
      await page.evaluate(() => window.scrollTo(0, 0));
      await page.waitForTimeout(150);
      await fs.promises.mkdir(path.dirname(SHOT), { recursive: true });
      await page.screenshot({ path: SHOT, fullPage: true });
      console.log(`screenshot: ${SHOT}`);
    }

    // Axe scan (WCAG A/AA + best practice) on the workbench view.
    try {
      const mod = await import("@axe-core/playwright");
      const AxeBuilder = mod.default;
      let totalAxe = 0;
      let totalSerious = 0;
      for (const fam of ["hidden_clicks", "sequence_recall"]) {
        await page.click(`#tab-${fam}`);
        if (fam === "sequence_recall") {
          await page.waitForFunction(() => {
            const cells = [...document.querySelectorAll("#cog-seq-grid .cog-seq-cell")];
            return cells.length === 9 && cells.every((c) => !c.disabled);
          }, null, { timeout: 10000 });
        }
        const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"]).analyze();
        const serious = results.violations.filter((v) => ["critical", "serious"].includes(v.impact));
        totalAxe += results.violations.length;
        totalSerious += serious.length;
        if (serious.length) {
          failures.push("axe serious violations on " + fam + ": " + serious.map((v) => `${v.id} (${v.nodes.length})`).join(", "));
        }
      }
      axeResult = `${totalAxe} violations (${totalSerious} serious/critical)`;
    } catch (err) {
      axeResult = `skipped (${err.message.split("\n")[0]})`;
    }

    assert.deepEqual(pageErrors, [], "page errors: " + pageErrors.join("; "));
    assert.deepEqual(errorsBeforeMissing, [], "console errors: " + errorsBeforeMissing.join("; "));
    const extraConsole = consoleErrors.slice(errorsBeforeMissing.length).filter((m) => !/Failed to load resource.*404/.test(m));
    assert.deepEqual(extraConsole, [], "unexpected console errors after deliberate 404: " + extraConsole.join("; "));
    await ctx.close();

    // Mobile width: no horizontal overflow for every family.
    const mctx = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, isMobile: true, hasTouch: true });
    const mp = await mctx.newPage();
    await mp.goto(`${base}/demo.html`, { waitUntil: "load" });
    for (const fam of families) {
      await mp.click(`#tab-${fam}`);
      await mp.waitForFunction((f) => location.hash === `#${f}`, fam);
      const overflow = await mp.evaluate(() => ({
        doc: document.documentElement.scrollWidth,
        win: window.innerWidth,
      }));
      if (overflow.doc > overflow.win + 1) failures.push(`mobile horizontal overflow on ${fam}: ${overflow.doc} > ${overflow.win}`);
      const tab = await mp.locator(`#tab-${fam}`).boundingBox();
      if (!tab || tab.width < 80) failures.push(`mobile tab too narrow on ${fam}`);
    }
    const mshot = SHOT ? SHOT.replace(/\.png$/, "-mobile.png") : "";
    if (mshot) await mp.screenshot({ path: mshot, fullPage: false });
    await mctx.close();
  } finally {
    await browser.close();
    server.close();
  }
  console.log(`axe: ${axeResult}`);
  if (failures.length) {
    console.error("FAIL:\n- " + failures.join("\n- "));
    process.exitCode = 1;
  } else {
    console.log("demo check passed");
  }
}

run().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
