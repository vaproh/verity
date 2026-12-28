// Developer utility: captures the README / docs screenshots from a real Verity
// binary against a throwaway data directory. Not part of CI.
//
//   node web/e2e/capture-docs.mjs
//
// Requires: bin/verity (make build), ImageMagick (`magick`), Python 3 + Pillow
// for the widget state strip, and Playwright's Chromium.
import { spawn, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, rmSync, writeFileSync, copyFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { chromium } from "playwright-core";

const ROOT = path.resolve(import.meta.dirname, "../..");
const OUT = path.join(ROOT, "docs/assets");
const TMP = process.env.VERITY_CAPTURE_TMP || "/tmp/verity-docs-capture";
const PORT = Number(process.env.VERITY_CAPTURE_PORT || 8097);
const CUSTOMER_PORT = Number(process.env.VERITY_CAPTURE_CUSTOMER_PORT || 8099);
const API = `http://127.0.0.1:${PORT}`;
const CUSTOMER = `http://localhost:${CUSTOMER_PORT}`;
const PASSWORD = "docs-capture-password";
const DESKTOP_UA =
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";
const DEVICE_SECRET = "docs-capture-gate-device-secret-9f2c4b7e8a1d6c30";
const CHROME_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const PY_UA = "python-requests/2.32.3";
const CURL_UA = "curl/8.7.1";
const INTERACTIVE_RISK = {
  thresholds: { passive_approve: 1, monitor: 2, challenge: 90, strong: 99 },
  collectors: { useragent: true, headers: false, browser: false, session: false, behavior: false, network: false },
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
rmSync(TMP, { recursive: true, force: true });
mkdirSync(TMP, { recursive: true });
mkdirSync(OUT, { recursive: true });

const children = [];
function cleanup() {
  for (const c of children) {
    try { c.kill("SIGTERM"); } catch {}
  }
}
process.on("exit", cleanup);

function start(cmd, args, env, logfile) {
  const out = writeFileSync(path.join(TMP, logfile), "");
  void out;
  const child = spawn(cmd, args, {
    cwd: ROOT,
    env: { ...process.env, ...env },
    stdio: ["ignore", "pipe", "pipe"],
  });
  const stream = [];
  child.stdout.on("data", (d) => stream.push(d));
  child.stderr.on("data", (d) => stream.push(d));
  children.push(child);
  return { child, stream };
}

async function waitHealth(url, tries = 80) {
  for (let i = 0; i < tries; i++) {
    try {
      const r = await fetch(url);
      if (r.ok) return;
    } catch {}
    await sleep(150);
  }
  throw new Error(`server did not become healthy: ${url}`);
}

// --- admin API helper (cookie + CSRF) ---
let cookie = "";
let csrf = "";
async function adminFetch(method, p, body) {
  const headers = { Accept: "application/json" };
  if (cookie) headers.Cookie = cookie;
  if (method !== "GET") headers["X-CSRF-Token"] = csrf;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(API + p, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await res.text();
  if (!res.ok) throw new Error(`${method} ${p} → ${res.status}: ${text}`);
  return text ? JSON.parse(text) : null;
}

async function main() {
  start(
    path.join(ROOT, "bin/verity"),
    ["serve"],
    {
      VERITY_ENV: "development",
      VERITY_LISTEN: `127.0.0.1:${PORT}`,
      VERITY_BASE_URL: API,
      VERITY_DATA_DIR: path.join(TMP, "data"),
      VERITY_ADMIN_USERNAME: "admin",
      VERITY_ADMIN_PASSWORD: PASSWORD,
      VERITY_GATE_DEVICE_SECRET: DEVICE_SECRET,
      VERITY_TRUSTED_PROXIES: "127.0.0.1/32",
      VERITY_LOG_LEVEL: "warn",
    },
    "verity.log",
  );
  await waitHealth(`${API}/health`);

  start("node", ["web/e2e/customer-app-server.mjs"], { CUSTOMER_APP_PORT: String(CUSTOMER_PORT) }, "customer.log");
  await waitHealth(`${CUSTOMER}/health`);

  // Login (capture cookie manually).
  const loginRes = await fetch(`${API}/api/v1/admin/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: "admin", password: PASSWORD }),
  });
  if (!loginRes.ok) throw new Error("login failed: " + (await loginRes.text()));
  cookie = loginRes.headers.getSetCookie()[0].split(";")[0];
  csrf = (await loginRes.json()).csrf_token;

  async function createSite(name, config) {
    const res = await adminFetch("POST", "/api/v1/admin/sites", { name });
    const site = { id: res.site.id, publicKey: res.keys.public_key, secretKey: res.keys.secret_key };
    if (config) await adminFetch("PATCH", `/api/v1/admin/sites/${site.id}`, { config });
    return site;
  }

  // Primary site (passive, used for embed + dashboard data).
  const primary = await createSite("Acme Cloud", {
    origins: [CUSTOMER],
    widget: { theme: "auto", size: "normal", colors: { primary: "#4f46e5" } },
    risk: { collectors: { behavior: false } },
  });
  const docsSite = await createSite("Docs Portal", { origins: ["https://docs.example.com"] });
  const statusSite = await createSite("Status Page", { origins: ["https://status.example.com"] });
  void docsSite;
  void statusSite;

  const imageSite = await createSite("Shop Image Check", {
    origins: [CUSTOMER],
    risk: INTERACTIVE_RISK,
    challenge: { interactive_order: ["image"], strong_order: ["image"], image: { mode: "pairs", grid_size: 6, max_attempts: 3 } },
  });
  const mathSite = await createSite("Checkout Arithmetic", {
    origins: [CUSTOMER],
    risk: INTERACTIVE_RISK,
    challenge: {
      interactive_order: ["arithmetic"],
      strong_order: ["arithmetic"],
      arithmetic: { operations: ["add", "sub"], difficulty: "easy" },
    },
  });
  const cognitiveSite = await createSite("Cognitive Puzzles", {
    origins: [CUSTOMER],
    risk: INTERACTIVE_RISK,
    challenge: {
      force_challenge: "cognitive",
      interactive_order: ["cognitive"],
      strong_order: ["cognitive"],
      cognitive: { families: ["hidden_clicks"], chain: 1, max_attempts: 3 },
    },
  });

  // Two enrolled native/app devices for the Devices page (plus one enrolled via UI later).
  await adminFetch("POST", "/api/v1/admin/devices", { label: "Living room TV", host: "media.example.com", mode: "url", expires_days: 90 });
  await adminFetch("POST", "/api/v1/admin/devices", { label: "Automation scripts", host: "git.example.com", mode: "header", expires_days: 365 });

  // --- Seed realistic traffic for the analytics/dashboard screenshots ---
  const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");
  async function createChallenge(site, kind, i) {
    const headers = { "Content-Type": "application/json", "X-Forwarded-For": `198.51.100.${(i % 200) + 10}` };
    let body;
    if (kind === "chrome") {
      Object.assign(headers, {
        "User-Agent": CHROME_UA, Accept: "application/json", "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate, br", "Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Dest": "empty", "Sec-CH-UA": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
        "Sec-CH-UA-Mobile": "?0", "Sec-CH-UA-Platform": '"Windows"', Origin: CUSTOMER,
      });
      body = {
        sitekey: site.publicKey, action: "signup", hostname: "localhost",
        browser: { js: true, webcrypto: true, worker: true, init_ms: 11 },
      };
    } else {
      Object.assign(headers, {
        "User-Agent": kind === "python" ? PY_UA : CURL_UA,
        Accept: "*/*", "Accept-Encoding": "identity",
      });
      body = { sitekey: site.publicKey, action: kind === "python" ? "signup" : "login", hostname: "api.example.com" };
    }
    const res = await fetch(`${API}/api/v1/challenges`, { method: "POST", headers, body: JSON.stringify(body) });
    const data = await res.json();
    return { data, headers, status: res.status };
  }

  let issued = 0;
  for (let i = 0; i < 150; i++) {
    const kind = i % 10 < 6 ? "chrome" : i % 10 < 9 ? "python" : "curl";
    const site = kind === "chrome" ? primary : [primary, primary, docsSite, statusSite][i % 4];
    const r = await createChallenge(site, kind, i);
    if (r.data.status === "verified") {
      await fetch(`${API}/api/v1/siteverify`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Forwarded-For": r.headers["X-Forwarded-For"] },
        body: JSON.stringify({ secret: site.secretKey, response: r.data.token }),
      });
    } else if (r.data.status === "challenge") {
      issued++;
      const ch = r.data.challenge;
      const session = r.data.session;
      if (ch.type === "arithmetic") {
        const m = (ch.payload.expression || "").match(/(-?\d+)\s*([+\-*])\s*(-?\d+)/);
        const correct = m ? (m[2] === "+" ? +m[1] + +m[3] : m[2] === "-" ? +m[1] - +m[3] : +m[1] * +m[3]) : 0;
        const wrongFirst = i % 3 === 0;
        const vh = { "Content-Type": "application/json", "X-Verity-Session": session, "X-Forwarded-For": r.headers["X-Forwarded-For"] };
        if (wrongFirst) {
          await fetch(`${API}/api/v1/challenges/${ch.id}/verify`, { method: "POST", headers: vh, body: JSON.stringify({ answer: String(correct + 3) }) });
        }
        const vr = await fetch(`${API}/api/v1/challenges/${ch.id}/verify`, { method: "POST", headers: vh, body: JSON.stringify({ answer: String(correct) }) });
        const vd = await vr.json();
        if (vd.status === "verified") {
          await fetch(`${API}/api/v1/siteverify`, {
            method: "POST",
            headers: { "Content-Type": "application/json", "X-Forwarded-For": r.headers["X-Forwarded-For"] },
            body: JSON.stringify({ secret: site.secretKey, response: vd.token }),
          });
        }
      }
    }
  }
  await sleep(120);
  console.log(`seeded 150 requests (${issued} interactive challenges)`);

  // --- Browser screenshots ---
  const cachedChrome = path.join(os.homedir(), ".cache/ms-playwright/chromium-1259/chrome-linux64/chrome");
  const executablePath = process.env.VERITY_CHROMIUM_PATH || (existsSync(cachedChrome) ? cachedChrome : undefined);
  const browser = await chromium.launch({ executablePath, args: ["--no-sandbox"] });

  // 1. Checkbox idle states (dark host-theme fix) and passive verification.
  {
    const ctx = await browser.newContext({ viewport: { width: 1120, height: 760 }, deviceScaleFactor: 2, colorScheme: "dark" });
    const page = await ctx.newPage();
    await page.goto(`${CUSTOMER}/embed.html?sitekey=${primary.publicKey}&api=${encodeURIComponent(API)}&action=signup&theme=dark`);
    await page.locator("[data-act=start]").waitFor({ timeout: 20000 });
    await page.waitForTimeout(350);
    await page.locator(".v-root").screenshot({ path: path.join(TMP, "state-checkbox.png") });
    await ctx.close();
  }
  {
    const ctx = await browser.newContext({ userAgent: DESKTOP_UA, viewport: { width: 1120, height: 760 }, deviceScaleFactor: 2 });
    const page = await ctx.newPage();
    await page.goto(`${CUSTOMER}/embed.html?sitekey=${primary.publicKey}&api=${encodeURIComponent(API)}&action=signup`);
    await page.locator("[data-act=start]").waitFor({ timeout: 20000 });
    await page.waitForTimeout(350);
    await page.screenshot({ path: path.join(OUT, "widget-embed.png") });
    await page.locator("[data-act=start]").click({ timeout: 20000 }).catch(() => {});
    await page.waitForFunction(() => window.__verity && window.__verity.tokens.length >= 1, null, { timeout: 20000 });
    await page.waitForTimeout(350);
    await page.locator(".v-root").screenshot({ path: path.join(TMP, "state-passive.png") });
    await ctx.close();
  }

  // 2. Image pairs challenge (real built-in assets).
  {
    const ctx = await browser.newContext({ viewport: { width: 1120, height: 900 }, deviceScaleFactor: 2 });
    const page = await ctx.newPage();
    await page.goto(`${CUSTOMER}/embed.html?sitekey=${imageSite.publicKey}&api=${encodeURIComponent(API)}&action=purchase`);
    await page.locator("[data-act=start]").click({ timeout: 20000 }).catch(() => {});
    await page.locator(".v-tile").nth(5).waitFor({ timeout: 20000 });
    // Locator.evaluateAll pierces the widget's shadow root (document.querySelectorAll would not).
    for (let i = 0; i < 60; i++) {
      const loaded = await page.locator(".v-tile img").evaluateAll((imgs) => imgs.length === 6 && imgs.every((img) => img.complete && img.naturalWidth > 0));
      if (loaded) break;
      await new Promise((r) => setTimeout(r, 100));
      if (i === 59) throw new Error("image challenge tiles did not finish loading");
    }
    const srcs = await page.locator(".v-tile img").evaluateAll((imgs) => imgs.map((i) => i.src));
    // Tile URLs are opaque per-response aliases, so identify the matching pair
    // by downloaded image bytes rather than by URL equality.
    const digests = [];
    for (const src of srcs) {
      const rs = await fetch(src);
      if (!rs.ok) throw new Error(`tile fetch failed: ${rs.status}`);
      digests.push(createHash("sha3-512").update(Buffer.from(await rs.arrayBuffer())).digest("hex"));
    }
    const counts = new Map();
    digests.forEach((d, i) => counts.set(d, [...(counts.get(d) || []), i]));
    const pair = [...counts.values()].find((v) => v.length === 2);
    if (!pair) throw new Error(`no matching image pair among ${digests.length} tiles`);
    const tiles = page.locator(".v-tile");
    await tiles.nth(pair[0]).click();
    await tiles.nth(pair[1]).click();
    await page.waitForTimeout(350);
    await page.locator(".v-dialog").screenshot({ path: path.join(TMP, "state-image.png") });
    await ctx.close();
  }

  // 3. Arithmetic challenge in dark theme.
  {
    const ctx = await browser.newContext({ viewport: { width: 1120, height: 760 }, deviceScaleFactor: 2, colorScheme: "dark" });
    const page = await ctx.newPage();
    await page.goto(`${CUSTOMER}/embed.html?sitekey=${mathSite.publicKey}&api=${encodeURIComponent(API)}&action=checkout&theme=dark`);
    await page.locator("[data-act=start]").click({ timeout: 20000 }).catch(() => {});
    await page.locator("[data-input=answer]").waitFor({ timeout: 20000 });
    await page.locator("[data-input=answer]").fill("24");
    await page.waitForTimeout(300);
    await page.locator(".v-dialog").screenshot({ path: path.join(TMP, "state-arithmetic.png") });
    await ctx.close();
  }

  // 4. Cognitive puzzle popups for all eight families.
  {
    async function waitDialogImages(pg) {
      for (let i = 0; i < 80; i++) {
        const ok = await pg.locator(".v-dialog img").evaluateAll((imgs) => imgs.length > 0 && imgs.every((img) => img.complete && img.naturalWidth > 0));
        if (ok) return;
        await sleep(100);
        if (i === 79) throw new Error("cognitive dialog images did not finish loading");
      }
    }
    const clickStage = async (pg, fx, fy) => {
      const stage = pg.locator(".v-cog-stage").first();
      const box = await stage.boundingBox();
      if (!box) throw new Error("cognitive stage has no box");
      await stage.click({ position: { x: box.width * fx, y: box.height * fy } });
    };
    const setRange = async (pg, value) => {
      await pg.locator(".v-cog-slider").evaluate((el, v) => {
        el.value = String(v);
        el.dispatchEvent(new Event("input", { bubbles: true }));
      }, value);
    };
    const states = [
      { family: "hidden_clicks", file: "state-hidden.png", wait: ".v-cog-stage", interact: async (pg) => { await clickStage(pg, 0.35, 0.45); await clickStage(pg, 0.68, 0.52); } },
      { family: "path_trace", file: "state-path.png", wait: ".v-cog-stage", interact: async (pg) => { await clickStage(pg, 0.74, 0.56); } },
      { family: "rotate_match", file: "state-rotate.png", wait: ".v-cog-slider", interact: async (pg) => { await setRange(pg, 128); } },
      { family: "click_order", file: "state-order.png", wait: ".v-cog-stage", interact: async (pg) => { await clickStage(pg, 0.38, 0.42); await clickStage(pg, 0.63, 0.58); } },
      { family: "dot_count", file: "state-count.png", wait: ".v-cog-count", interact: async (pg) => { await pg.locator(".v-cog-count").fill("3"); } },
      { family: "block_fit", file: "state-choose.png", wait: ".v-cog-opt", interact: async (pg) => { await pg.locator(".v-cog-opt").nth(1).click(); } },
      { family: "slider_fit", file: "state-slider.png", wait: ".v-cog-piece", interact: async (pg) => { await setRange(pg, 540); } },
      {
        family: "sequence_recall",
        file: "state-sequence.png",
        wait: ".v-cog-seq-grid",
        interact: async (pg) => {
          // The grid stays locked until the one-shot GIF's duration_ms elapses.
          await pg.locator(".v-cog-seq-cell:not(:disabled)").first().waitFor({ timeout: 15000 });
          await pg.locator(".v-cog-seq-cell").nth(0).click();
          await pg.locator(".v-cog-seq-cell").nth(4).click();
        },
      },
    ];
    for (const st of states) {
      await adminFetch("PATCH", `/api/v1/admin/sites/${cognitiveSite.id}`, {
        config: {
          challenge: {
            force_challenge: "cognitive",
            interactive_order: ["cognitive"],
            strong_order: ["cognitive"],
            cognitive: { families: [st.family], chain: 1, max_attempts: 3 },
          },
        },
      });
      const ctx = await browser.newContext({ viewport: { width: 1120, height: 900 }, deviceScaleFactor: 2 });
      const page = await ctx.newPage();
      await page.goto(`${CUSTOMER}/embed.html?sitekey=${cognitiveSite.publicKey}&api=${encodeURIComponent(API)}&action=signup`);
      await page.locator("[data-act=start]").click({ timeout: 20000 }).catch(() => {});
      await page.locator(".v-dialog").waitFor({ timeout: 20000 });
      await page.locator(st.wait).first().waitFor({ timeout: 20000 });
      await waitDialogImages(page);
      if (st.interact) await st.interact(page);
      await page.waitForTimeout(300);
      await page.locator(".v-dialog").screenshot({ path: path.join(TMP, st.file) });
      if (st.family === "sequence_recall") {
        await page.locator(".v-dialog").screenshot({ path: path.join(OUT, "widget-sequence.png") });
      }
      await ctx.close();
      console.log(`captured cognitive ${st.family}`);
    }
  }

  // Compose widget state strips with Pillow.
  execFileSync("python3", [path.join(ROOT, "web/e2e/compose-strip.py"), TMP, path.join(OUT, "widget-states.png"), "states"], { stdio: "inherit" });
  execFileSync("python3", [path.join(ROOT, "web/e2e/compose-strip.py"), TMP, path.join(OUT, "widget-cognitive.png"), "cognitive"], { stdio: "inherit" });

  // --- Dashboard screenshots against the real backend ---
  {
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 1000 }, deviceScaleFactor: 1 });
    const page = await ctx.newPage();
    await page.goto(`${API}/admin/`);
    await page.locator("#login-username").waitFor({ timeout: 15000 });
    await page.screenshot({ path: path.join(OUT, "dashboard-login.png") });

    await page.locator("#login-username").fill("admin");
    await page.locator("#login-password").fill(PASSWORD);
    await page.locator("#login-password").press("Enter");
    await page.locator('a.nav-link[data-page="overview"]').waitFor({ timeout: 15000 });
    await page.waitForTimeout(1200);

    // Ensure the primary site is selected in the global site selector.
    await page.locator(".site-picker select").waitFor({ timeout: 15000 });
    const pickSite = async (pg) => {
      const sel = pg.locator(".site-picker select");
      const value = await sel.evaluate((el) => {
        const opt = [...el.options].find((o) => (o.textContent || "").includes("Acme Cloud"));
        return opt ? opt.value : "";
      });
      if (value) await sel.selectOption(value);
      await pg.waitForTimeout(700);
    };
    await pickSite(page);

    const tall = await browser.newContext({ viewport: { width: 1440, height: 1560 }, deviceScaleFactor: 1, storageState: await ctx.storageState() });
    const tp = await tall.newPage();
    await tp.goto(`${API}/admin/#/overview`);
    await tp.locator('a.nav-link[data-page="overview"]').waitFor({ timeout: 15000 });
    await pickSite(tp);
    await tp.waitForTimeout(1200);
    await tp.screenshot({ path: path.join(OUT, "dashboard-overview.png"), fullPage: false });

    await tp.goto(`${API}/admin/#/analytics`);
    await tp.waitForTimeout(1600);
    await tp.screenshot({ path: path.join(OUT, "dashboard-analytics.png"), fullPage: false });

    // Appearance editor with live preview (normal viewport height).
    await tp.goto(`${API}/admin/#/challenges`);
    await tp.locator(".provider-block", { hasText: "Cognitive puzzles" }).first().waitFor({ timeout: 15000 });
    await tp.locator(".provider-block", { hasText: "Cognitive puzzles" }).first().evaluate((el) => el.scrollIntoView({ block: "center" }));
    await tp.waitForTimeout(900);
    await tp.screenshot({ path: path.join(OUT, "dashboard-challenges.png"), fullPage: false });

    await tp.goto(`${API}/admin/#/appearance`);
    await tp.locator("[data-preview-mount][data-rendered='1']").waitFor({ timeout: 15000 });
    await tp.waitForTimeout(1000);
    await tp.screenshot({ path: path.join(OUT, "dashboard-appearance.png"), fullPage: false });

    await tp.goto(`${API}/admin/#/intelligence`);
    await tp.locator(".decision-row").first().waitFor({ timeout: 15000 });
    await tp.waitForTimeout(800);
    await tp.screenshot({ path: path.join(OUT, "dashboard-intelligence.png"), fullPage: false });

    await tp.goto(`${API}/admin/#/assets`);
    await tp.locator(".asset-card").first().waitFor({ timeout: 15000 });
    await tp.waitForTimeout(2000);
    await tp.screenshot({ path: path.join(OUT, "assets-packs.png"), fullPage: false });

    // Agent-hardened Access page: top section (action + agent policy).
    await tp.goto(`${API}/admin/#/access`);
    await tp.locator("form[aria-label='Simulate service check']").waitFor({ timeout: 15000 });
    await tp.evaluate(() => window.scrollTo(0, 0));
    await tp.waitForTimeout(1400);
    await tp.screenshot({ path: path.join(OUT, "dashboard-access.png"), fullPage: false });

    // Service check simulator with a live result (GPTBot -> blocked).
    const simForm = tp.locator("form[aria-label='Simulate service check']");
    const simInputs = simForm.locator("input");
    await simInputs.nth(0).fill("Mozilla/5.0 (compatible; GPTBot/1.0; +https://openai.com/gptbot)");
    await simInputs.nth(1).fill("203.0.113.10");
    await simForm.locator("button[type=submit]").click();
    await tp.locator(".sim-result").first().waitFor({ timeout: 15000 });
    await simForm.evaluate((el) => el.closest(".card")?.scrollIntoView({ block: "start" }));
    await tp.waitForTimeout(500);
    await tp.screenshot({ path: path.join(OUT, "dashboard-access-simulator.png"), fullPage: false });

    // v3 policy rules + trace preview section.
    const policyCard = tp.locator(".card", { hasText: "Policy rules" }).first();
    await policyCard.waitFor({ timeout: 15000 });
    await policyCard.evaluate((el) => el.scrollIntoView({ block: "start" }));
    await tp.waitForTimeout(700);
    await tp.screenshot({ path: path.join(OUT, "dashboard-policy.png"), fullPage: false });

    // v3 Integrations: scoped API keys, webhooks, share links, form proxy.
    await tp.goto(`${API}/admin/#/integrations`);
    await tp.locator(".card", { hasText: "Scoped API keys" }).first().waitFor({ timeout: 15000 });
    await tp.waitForTimeout(1000);
    await tp.screenshot({ path: path.join(OUT, "dashboard-integrations.png"), fullPage: false });

    // v3.1 Devices page + enrolled-device credential modal (created via the real admin API/UI).
    await tp.goto(`${API}/admin/#/devices`);
    await tp.locator("#top-action").getByRole("button", { name: "Enroll device" }).waitFor({ timeout: 15000 });
    await tp.locator("[data-devices] tbody tr").first().waitFor({ timeout: 15000 });
    await tp.waitForTimeout(700);
    await tp.locator("#top-action").getByRole("button", { name: "Enroll device" }).click();
    const enrollDlg = tp.getByRole("dialog", { name: "Enroll device" });
    await enrollDlg.waitFor({ timeout: 15000 });
    await enrollDlg.getByLabel("Device label").fill("Bedroom tablet");
    await enrollDlg.getByLabel("App host").fill("media.example.com");
    const postDevice = tp.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/admin/devices"));
    await enrollDlg.getByRole("button", { name: "Enroll device" }).click();
    const postRes = await postDevice;
    if (postRes.status() !== 201) throw new Error(`device enroll failed: ${postRes.status()} ${await postRes.text()}`);
    const credDlg = tp.getByRole("dialog", { name: "Device enrolled" });
    await credDlg.waitFor({ timeout: 15000 });
    await tp.waitForTimeout(600);
    await tp.screenshot({ path: path.join(OUT, "dashboard-devices-modal.png"), fullPage: false });
    await credDlg.getByRole("button", { name: "Done" }).click();
    await credDlg.waitFor({ state: "hidden", timeout: 10000 }).catch(() => {});
    await tp.waitForTimeout(700);
    await tp.screenshot({ path: path.join(OUT, "dashboard-devices.png"), fullPage: false });

    // v3 Accounts risk reporting page.
    await tp.goto(`${API}/admin/#/accounts`);
    await tp.locator("h1", { hasText: "Accounts" }).first().waitFor({ timeout: 15000 });
    await tp.waitForTimeout(1000);
    await tp.screenshot({ path: path.join(OUT, "dashboard-accounts.png"), fullPage: false });

    await tall.close();
    await ctx.close();
  }

  await browser.close();
  console.log("screenshots written to", OUT);
}

main()
  .catch((err) => {
    console.error(err);
    process.exitCode = 1;
  })
  .finally(() => {
    cleanup();
  });
