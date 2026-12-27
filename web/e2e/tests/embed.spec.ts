import { test, expect, request as playwrightRequest, type APIRequestContext, type Page } from "@playwright/test";
import { createHash } from "node:crypto";

const API = "http://127.0.0.1:8097";
const CUSTOMER = "http://localhost:8099";
const PASSWORD = "e2e-admin-password";

declare global {
  interface Window {
    __verity: {
      tokens: string[];
      expired: number;
      errors: { code?: string; message?: string }[];
      statuses: string[];
      widget?: { reset(): Promise<void>; destroy(): void; getResponse(): string | null; execute(): Promise<void> };
      rendered?: boolean;
    };
  }
}

interface Admin {
  ctx: APIRequestContext;
  csrf: string;
}

async function adminLogin(): Promise<Admin> {
  const ctx = await playwrightRequest.newContext({ baseURL: API });
  const res = await ctx.post("/api/v1/admin/login", { data: { username: "admin", password: PASSWORD } });
  expect(res.status(), await res.text()).toBe(200);
  const body = await res.json();
  return { ctx, csrf: body.csrf_token };
}

interface Site {
  id: string;
  publicKey: string;
  secretKey: string;
}

async function createSite(admin: Admin, name: string, config?: Record<string, unknown>): Promise<Site> {
  const res = await admin.ctx.post("/api/v1/admin/sites", {
    headers: { "X-CSRF-Token": admin.csrf },
    data: { name },
  });
  expect(res.status(), await res.text()).toBe(201);
  const body = await res.json();
  const site: Site = { id: body.site.id, publicKey: body.keys.public_key, secretKey: body.keys.secret_key };
  if (config) await patchConfig(admin, site.id, config);
  return site;
}

async function patchConfig(admin: Admin, id: string, config: Record<string, unknown>): Promise<void> {
  const res = await admin.ctx.patch(`/api/v1/admin/sites/${id}`, {
    headers: { "X-CSRF-Token": admin.csrf },
    data: { config },
  });
  expect(res.status(), await res.text()).toBe(200);
}

async function siteverify(request: APIRequestContext, secret: string, token: string, extra: Record<string, string> = {}) {
  const res = await request.post(`${API}/api/v1/siteverify`, { data: { secret, response: token, ...extra } });
  expect(res.status()).toBe(200);
  return res.json();
}

/** Click the "I'm not a bot" checkbox shown by the widget's default checkbox + popup flow. */
async function clickStart(page: Page): Promise<void> {
  const start = page.locator("[data-act=start]");
  await expect(start).toBeVisible({ timeout: 20_000 });
  await start.click();
}

async function waitForToken(page: Page, count = 1): Promise<string> {
  await page.waitForFunction((n) => window.__verity && window.__verity.tokens.length >= n, count, { timeout: 20_000 });
  return page.evaluate(() => window.__verity.tokens[window.__verity.tokens.length - 1]);
}

/**
 * Force headless Chromium (which the risk engine flags through its UA) into the
 * interactive band. Only the User-Agent collector is enabled so repeated test
 * traffic from 127.0.0.1 does not accumulate per-IP behavior signals.
 */
const INTERACTIVE_RISK = {
  thresholds: { passive_approve: 1, monitor: 2, challenge: 90, strong: 99 },
  collectors: { useragent: true, headers: false, browser: false, session: false, behavior: false, network: false },
};

// The whole suite talks to the server from 127.0.0.1, so per-IP behavior
// signals would accumulate across tests. Passive scenarios disable that
// collector; every other check still runs against the real engine.
const PASSIVE_RISK = { collectors: { behavior: false } };

// Headless Chromium advertises "HeadlessChrome" in its user agent, which the
// risk engine rightly treats as automation. For the passive-approval scenarios
// we override the UA to a regular desktop Chrome on Linux (the platform the
// browser actually reports through Sec-CH-UA-Platform).
const DESKTOP_CHROME_UA =
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36";

test.describe("embedded widget against the real Verity server", () => {
  let admin: Admin;

  test.beforeAll(async () => {
    admin = await adminLogin();
  });

  test.afterAll(async () => {
    await admin.ctx.dispose();
  });

  test("passive approval: script tag embed, callback token, siteverify, replay refusal", async ({ browser, request }) => {
    const site = await createSite(admin, "e2e-passive", { origins: [CUSTOMER], risk: PASSIVE_RISK });
    const context = await browser.newContext({ userAgent: DESKTOP_CHROME_UA, viewport: { width: 1100, height: 780 } });
    const page = await context.newPage();
    await page.goto(`${CUSTOMER}/embed.html?sitekey=${site.publicKey}&api=${encodeURIComponent(API)}&action=signup`);
    await clickStart(page);
    const token = await waitForToken(page);

    // The widget shows its verified state and reports the token to the caller.
    await expect(page.locator(".v-title")).toHaveText("Verified");
    await expect(page.locator(".v-branding")).toHaveText("Protected by Verity");
    await expect(page.locator("#email")).toBeVisible();
    expect(await page.evaluate(() => window.__verity.widget?.getResponse())).toBe(token);

    // Server-side redemption works exactly once.
    const first = await siteverify(request, site.secretKey, token, { remoteip: "203.0.113.50" });
    expect(first.success).toBe(true);
    expect(first.action).toBe("signup");
    expect(first.hostname).toBe("localhost");
    expect(first.sitekey).toBe(site.publicKey);
    expect(first.challenge_type).toBe("passive");
    expect(first["error-codes"]).toEqual([]);

    const replay = await siteverify(request, site.secretKey, token);
    expect(replay.success).toBe(false);
    expect(replay["error-codes"]).toEqual(["timeout-or-duplicate"]);

    // A wrong secret never redeems.
    const wrongSecret = await siteverify(request, "vsk_not-a-real-secret", token);
    expect(wrongSecret.success).toBe(false);
    expect(wrongSecret["error-codes"]).toEqual(["invalid-input-secret"]);
    await context.close();
  });

  test("reset() issues a fresh token and getResponse tracks it", async ({ browser, request }) => {
    const site = await createSite(admin, "e2e-reset", { origins: [CUSTOMER], risk: PASSIVE_RISK });
    const context = await browser.newContext({ userAgent: DESKTOP_CHROME_UA });
    const page = await context.newPage();
    await page.goto(`${CUSTOMER}/embed.html?sitekey=${site.publicKey}&api=${encodeURIComponent(API)}`);
    await clickStart(page);
    const first = await waitForToken(page, 1);
    await page.evaluate(() => window.__verity.widget!.reset());
    await clickStart(page);
    const second = await waitForToken(page, 2);
    expect(second).not.toBe(first);
    expect(await page.evaluate(() => window.__verity.widget!.getResponse())).toBe(second);
    expect((await siteverify(request, site.secretKey, second)).success).toBe(true);
    await context.close();
  });

  test("interactive arithmetic challenge solved in the browser", async ({ page, request }) => {
    const site = await createSite(admin, "e2e-arithmetic", {
      origins: [CUSTOMER],
      risk: INTERACTIVE_RISK,
      challenge: {
        interactive_order: ["arithmetic"],
        strong_order: ["arithmetic"],
        arithmetic: { operations: ["add", "sub"], difficulty: "easy" },
      },
    });
    await page.goto(`${CUSTOMER}/embed.html?sitekey=${site.publicKey}&api=${encodeURIComponent(API)}&action=checkout`);
    await clickStart(page);
    await expect(page.locator(".v-dialog")).toBeVisible();
    const prompt = page.locator(".v-dialog .v-prompt");
    await expect(prompt).toContainText("What is", { timeout: 20_000 });
    const text = (await prompt.textContent()) || "";
    const m = text.match(/(-?\d+)\s*([+\-−])\s*(-?\d+)/);
    expect(m, `expression not found in prompt: ${text}`).not.toBeNull();
    const a = Number(m![1]);
    const b = Number(m![3]);
    const answer = m![2] === "+" ? a + b : a - b;

    // A wrong answer decrements attempts and keeps the same challenge alive.
    const input = page.locator("[data-input=answer]");
    await input.fill(String(answer + 7));
    await page.locator("[data-act=verify]").click();
    await expect(page.locator(".v-err")).toBeVisible();
    await expect(page.locator(".v-attempts")).toContainText("2");

    await input.fill(String(answer));
    await input.press("Enter");
    const token = await waitForToken(page);
    await expect(page.locator(".v-title")).toHaveText("Verified");

    const verified = await siteverify(request, site.secretKey, token);
    expect(verified.success).toBe(true);
    expect(verified.action).toBe("checkout");
    expect(verified.challenge_type).toBe("arithmetic");
    expect(verified.hostname).toBe("localhost");
  });

  test("image 'matching pairs' challenge with real built-in assets and audio alternative", async ({ page, request }) => {
    const site = await createSite(admin, "e2e-image", {
      origins: [CUSTOMER],
      risk: INTERACTIVE_RISK,
      challenge: {
        interactive_order: ["image"],
        strong_order: ["image"],
        image: { mode: "pairs", grid_size: 6, max_attempts: 3 },
      },
    });
    await page.goto(`${CUSTOMER}/embed.html?sitekey=${site.publicKey}&api=${encodeURIComponent(API)}`);
    await clickStart(page);
    await expect(page.locator(".v-dialog")).toBeVisible();
    const tiles = page.locator(".v-tile");
    await expect(tiles).toHaveCount(6, { timeout: 20_000 });
    // Real tile URLs are opaque signed aliases on the Verity origin and the images load.
    const srcs = await tiles.locator("img").evaluateAll((imgs) => imgs.map((i) => (i as HTMLImageElement).src));
    for (const src of srcs) expect(src.startsWith(`${API}/api/v1/assets/alt_`)).toBe(true);
    expect(new Set(srcs).size, "tile URLs must be unique opaque aliases").toBe(6);
    await expect
      .poll(() => tiles.locator("img").evaluateAll((imgs) => imgs.every((i) => (i as HTMLImageElement).complete && (i as HTMLImageElement).naturalWidth > 0)))
      .toBe(true);

    // The matching pair is visually identical; identify it by downloaded image bytes.
    const digests: string[] = [];
    for (const src of srcs) {
      const img = await request.get(src);
      expect(img.status()).toBe(200);
      digests.push(createHash("sha3-512").update(await img.body()).digest("hex"));
    }
    const counts = new Map<string, number[]>();
    digests.forEach((d, i) => counts.set(d, [...(counts.get(d) || []), i]));
    const pair = [...counts.values()].find((v) => v.length === 2);
    expect(pair, `no matching image pair among ${JSON.stringify(digests)}`).toBeTruthy();
    await tiles.nth(pair![0]).click();
    await tiles.nth(pair![1]).click();
    await expect(tiles.nth(pair![0])).toHaveAttribute("aria-pressed", "true");
    await page.locator("[data-act=verify]").click();
    const token = await waitForToken(page);
    const verified = await siteverify(request, site.secretKey, token);
    expect(verified.success).toBe(true);
    expect(verified.challenge_type).toBe("image");

    // Accessibility alternative: switch to an audio challenge served by the backend.
    await page.evaluate(() => window.__verity.widget!.reset());
    await clickStart(page);
    const audioSwitch = page.locator(".v-dialog [data-act=audio]");
    await expect(audioSwitch).toBeVisible({ timeout: 20_000 });
    await audioSwitch.click();
    const play = page.locator(".v-dialog [data-act=audio-play]");
    await expect(play).toBeVisible({ timeout: 20_000 });
    const audioSrc = await page.locator(".v-dialog audio").getAttribute("src");
    expect(audioSrc?.startsWith("data:audio/wav;base64,")).toBe(true);
  });

  test("origin allowlist blocks embeds from other sites", async ({ page, request }) => {
    const site = await createSite(admin, "e2e-origins", { origins: [CUSTOMER] });
    // localhost:8099 is allowed; 127.0.0.1:8099 is a different origin and is not.
    await page.goto(`http://127.0.0.1:8099/embed.html?sitekey=${site.publicKey}&api=${encodeURIComponent(API)}`);
    await clickStart(page);
    await page.waitForFunction(() => window.__verity && window.__verity.errors.length > 0, null, { timeout: 20_000 });
    const state = await page.evaluate(() => ({ tokens: window.__verity.tokens.length, errors: window.__verity.errors }));
    expect(state.tokens).toBe(0);
    expect(state.errors[0].code).toBeTruthy();

    // The API itself refuses the disallowed Origin.
    const direct = await request.post(`${API}/api/v1/challenges`, {
      headers: { Origin: "https://evil.example" },
      data: { sitekey: site.publicKey, action: "signup" },
    });
    expect(direct.status()).toBe(403);
    expect((await direct.json()).error.code).toBe("origin_not_allowed");
  });

  test("floating trigger and v3 widget customization options", async ({ browser, request }) => {
    const site = await createSite(admin, "e2e-floating", {
      origins: [CUSTOMER],
      risk: PASSIVE_RISK,
      widget: { trigger: "floating", shape: "pill", density: "compact", position: "bottom-left", accent: "#0f766e", success_animation: false },
    });
    const context = await browser.newContext({ userAgent: DESKTOP_CHROME_UA, viewport: { width: 900, height: 700 } });
    const page = await context.newPage();
    await page.goto(`${CUSTOMER}/embed.html?sitekey=${site.publicKey}&api=${encodeURIComponent(API)}&action=signup`);
    const fab = page.locator(".v-fab");
    await expect(fab).toBeVisible({ timeout: 20_000 });
    await expect(page.locator(".v-root")).toHaveAttribute("data-trigger", "floating");
    await expect(page.locator(".v-root")).toHaveAttribute("data-shape", "pill");
    await expect(page.locator(".v-root")).toHaveAttribute("data-position", "bottom-left");
    await fab.click();
    const start = page.locator(".v-root .v-turnstile");
    await expect(start).toBeVisible({ timeout: 10_000 });
    await start.click();
    const token = await waitForToken(page);
    expect((await siteverify(request, site.secretKey, token)).success).toBe(true);
    await context.close();
  });

  test("admin API smoke: create, rotate keys, analytics and decisions reflect real traffic", async ({ request }) => {
    const res = await admin.ctx.get("/api/v1/admin/analytics?range=24h");
    expect(res.status()).toBe(200);
    const analytics = await res.json();
    expect(analytics.totals.requests).toBeGreaterThanOrEqual(6);
    expect(analytics.series.length).toBe(25);
    expect(analytics.challenge_types.some((t: { type: string }) => t.type === "arithmetic")).toBe(true);
    expect(analytics.challenge_types.some((t: { type: string }) => t.type === "image")).toBe(true);

    // Audit writes are batched with a short delay; poll for the decision feed.
    await expect
      .poll(async () => {
        const r = await admin.ctx.get("/api/v1/admin/risk/decisions?limit=50");
        const body = await r.json();
        return body.decisions.length;
      })
      .toBeGreaterThanOrEqual(6);
    const decisions = await (await admin.ctx.get("/api/v1/admin/risk/decisions?limit=10")).json();
    for (const d of decisions.decisions) {
      expect(Array.isArray(d.signals)).toBe(true);
      expect(typeof d.score).toBe("number");
      expect(typeof d.explanation === "string" || d.summary !== undefined).toBeTruthy();
    }

    // Built-in asset count is the full curated pack.
    const assets = await (await admin.ctx.get("/api/v1/admin/assets?scope=builtin&limit=500")).json();
    expect(assets.total).toBe(154);
    const img = await request.get(`${API}/api/v1/assets/${assets.assets[0].id}/image`);
    expect(img.status()).toBe(200);
    expect(img.headers()["content-type"]).toBe("image/png");

    // Rotating keys invalidates the old pair immediately.
    const site = await createSite(admin, "e2e-rotate");
    const rot = await admin.ctx.post(`/api/v1/admin/sites/${site.id}/keys/rotate`, { headers: { "X-CSRF-Token": admin.csrf } });
    expect(rot.status()).toBe(201);
    const rotated = await rot.json();
    expect(rotated.revoked).toBe(1);
    const oldConfig = await request.get(`${API}/api/v1/sites/${site.publicKey}/config`);
    expect(oldConfig.status()).toBe(404);
    const newConfig = await request.get(`${API}/api/v1/sites/${rotated.keys.public_key}/config`);
    expect(newConfig.status()).toBe(200);
    const oldSecret = await siteverify(request, site.secretKey, "vfy_whatever");
    expect(oldSecret["error-codes"]).toEqual(["invalid-input-secret"]);
  });
});
