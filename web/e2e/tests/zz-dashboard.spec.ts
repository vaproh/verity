import { test, expect, type Page } from "@playwright/test";

// Runs after embed.spec (alphabetical, single worker) against the same real
// Verity binary and SQLite database. These tests drive the dashboard UI and
// compare what it shows with the real admin API — no mocks.

const API = "http://127.0.0.1:8097";
const PASSWORD = "e2e-admin-password";
const NEW_SITE = "Real Stack Site";

const TINY_PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAgAAAAICAYAAADED76LAAAAEklEQVR4nGPwd3v6Hx9mGBkKAEjnnkErZ7XOAAAAAElFTkSuQmCC",
  "base64",
);

async function loginUI(page: Page): Promise<void> {
  await page.goto(`${API}/admin/#/login`);
  await page.getByLabel("Username").fill("admin");
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.locator(".sidebar .nav-link").first()).toBeVisible();
}

async function selectSiteByName(page: Page, name: string): Promise<void> {
  const select = page.locator(".site-picker select");
  await expect(select).toBeEnabled({ timeout: 10_000 });
  await expect
    .poll(async () => select.evaluate((el, n) => [...(el as HTMLSelectElement).options].some((o) => (o.textContent || "").includes(n)), name))
    .toBe(true);
  const value = await select.evaluate((el, n) => {
    const opt = [...(el as HTMLSelectElement).options].find((o) => (o.textContent || "").includes(n));
    return opt ? opt.value : "";
  }, name);
  expect(value, `site "${name}" must exist in the site picker`).not.toBe("");
  await select.selectOption(value);
  await page.waitForTimeout(400);
}

/** Reads the public site config from the real server. */
async function publicConfig(page: Page, publicKey: string): Promise<Record<string, any>> {
  const res = await page.request.get(`${API}/api/v1/sites/${publicKey}/config`);
  expect(res.status(), await res.text()).toBe(200);
  return res.json();
}

interface Created {
  id: string;
  publicKey: string;
  secretKey: string;
}

// State shared between the serial tests below.
let created: Created | undefined;

test.describe.configure({ mode: "serial" });

test("overview renders real metrics, charts and risk decisions", async ({ page }) => {
  await loginUI(page);
  await expect(page.locator(".metric-strip")).toBeVisible();
  await expect(page.locator(".metric")).toHaveCount(5);
  // A site that received interactive traffic from the embed suite.
  await selectSiteByName(page, "e2e-image");
  await expect(page.locator(".decision-item").first()).toBeVisible({ timeout: 10_000 });
  await expect(page.locator(".decision-item").first().locator(".score-pill")).toHaveText(/^\d+$/);
  await expect(page.locator(".ts-chart svg").first()).toBeVisible();
  await expect(page.locator(".ts-chart svg rect.ts-seg").first()).toBeVisible();
  await expect(page.locator(".chart-legend .legend-toggle")).toHaveCount(5);
  await expect(page.locator(".mix-row").first()).toBeVisible();

  const api = await (await page.request.get(`${API}/api/v1/admin/sites`)).json();
  const site = api.sites.find((s: { name: string }) => s.name === "e2e-image");
  expect(site).toBeTruthy();
  const analytics = await (await page.request.get(`${API}/api/v1/admin/analytics?site_id=${site.id}&range=24h`)).json();
  expect(analytics.totals.requests).toBeGreaterThan(0);
});

test("sites: creates a site through the UI and reveals the real secret once", async ({ page }) => {
  await loginUI(page);
  await page.goto(`${API}/admin/#/sites`);
  await expect(page.locator(".page-head")).toBeVisible();

  await page.locator("#top-action").getByRole("button", { name: "Create site" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Create site" })).toBeVisible();

  // Backend allows at most 64 characters; the input caps the length at 64.
  await dialog.getByLabel("Site name").fill("x".repeat(65));
  await expect(dialog.getByLabel("Site name")).toHaveValue("x".repeat(64));

  await dialog.getByLabel("Site name").fill(NEW_SITE);
  const createdResp = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/admin/sites"));
  await dialog.getByRole("button", { name: "Create site" }).click();
  expect((await createdResp).status()).toBe(201);

  await expect(dialog.getByRole("heading", { name: "Site created" })).toBeVisible();
  const secretKey = (await dialog.locator("[data-secret]").textContent())?.trim() || "";
  expect(secretKey).toMatch(/^vsk_[A-Za-z0-9_-]{24,}$/);
  const embed = (await dialog.locator(".code-card").textContent()) || "";
  expect(embed).toContain("widget.js");
  expect(embed).not.toContain(" defer");
  const keyMatch = embed.match(/sitekey: "(pub_[A-Za-z0-9_-]+)"/);
  expect(keyMatch, `public key in embed snippet: ${embed}`).toBeTruthy();
  const publicKey = keyMatch![1];

  // The real backend accepts the public key and the secret shown here.
  const cfg = await publicConfig(page, publicKey);
  expect(cfg.sitekey).toBe(publicKey);
  expect(cfg.widget).toBeTruthy();

  await dialog.getByRole("button", { name: "Done" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.locator(".site-name-btn", { hasText: NEW_SITE })).toBeVisible();

  // Find the site id through the admin API.
  const list = await (await page.request.get(`${API}/api/v1/admin/sites`)).json();
  const site = list.sites.find((s: { name: string; public_key: string }) => s.name === NEW_SITE);
  expect(site).toBeTruthy();
  expect(site.public_key).toBe(publicKey);
  created = { id: site.id, publicKey, secretKey };

  // Reloading never reveals the secret again.
  await page.reload();
  expect(await page.content()).not.toContain(secretKey);
});

test("keys: rotation shows the new real secret and the old key stops working", async ({ page }) => {
  expect(created, "site created in the previous test").toBeTruthy();
  await loginUI(page);
  await selectSiteByName(page, NEW_SITE);
  await page.goto(`${API}/admin/#/keys`);
  await expect(page.locator("[data-public-key]")).toHaveText(created!.publicKey);
  await expect(page.locator(".snippet-panel__body")).toContainText(created!.publicKey);

  await page.locator("#top-action").getByRole("button", { name: "Rotate keys" }).click();
  const confirm = page.getByRole("dialog", { name: "Rotate keys" });
  await confirm.locator("[data-confirm]").click();

  const issued = page.getByRole("dialog", { name: "New keys issued" });
  await expect(issued).toBeVisible();
  const newSecret = (await issued.locator("[data-secret]").textContent())?.trim() || "";
  expect(newSecret).toMatch(/^vsk_[A-Za-z0-9_-]{24,}$/);
  expect(newSecret).not.toBe(created!.secretKey);
  const newPublic = (await issued.locator(".kv__v code").textContent())?.trim() || "";
  expect(newPublic).toMatch(/^pub_/);
  expect(newPublic).not.toBe(created!.publicKey);
  await issued.getByRole("button", { name: "Done" }).click();

  // Real backend: the new public key serves config, the old one is gone.
  expect((await page.request.get(`${API}/api/v1/sites/${newPublic}/config`)).status()).toBe(200);
  expect((await page.request.get(`${API}/api/v1/sites/${created!.publicKey}/config`)).status()).toBe(404);
  // The old secret is rejected by siteverify, the new one is accepted for a known token.
  const old = await page.request.post(`${API}/api/v1/siteverify`, { data: { secret: created!.secretKey, response: "vfy_not-real" } });
  expect((await old.json())["error-codes"]).toEqual(["invalid-input-secret"]);
  const fresh = await page.request.post(`${API}/api/v1/siteverify`, { data: { secret: newSecret, response: "vfy_not-real" } });
  expect((await fresh.json())["error-codes"]).toEqual(["invalid-input-response"]);
  created!.publicKey = newPublic;
});

test("appearance: preview never calls the challenge API and saves validated settings", async ({ page }) => {
  expect(created).toBeTruthy();
  await loginUI(page);
  await selectSiteByName(page, NEW_SITE);

  const calls: string[] = [];
  page.on("request", (r) => {
    const u = r.url();
    if (u.includes("/api/v1/challenges") || u.includes("/api/v1/sites/")) calls.push(`${r.method()} ${u}`);
  });

  await page.goto(`${API}/admin/#/appearance`);
  const mount = page.locator("[data-preview-mount]");
  await expect(mount).toHaveAttribute("data-rendered", "1", { timeout: 10_000 });
  // The preview shows the verified widget state immediately.
  await expect(page.locator("[data-preview-mount] .v-title")).toHaveText("Verified");

  // Change the theme, edit the primary color and the background several times.
  await page.getByRole("radiogroup", { name: "Widget theme" }).getByText("Dark", { exact: true }).click();
  const primary = page.locator('[data-color-text="primary"]');
  await primary.fill("#0f766e");
  await primary.press("Tab");

  const bgField = page.locator(".field", { hasText: "Background CSS" });
  const bg = bgField.locator("input");
  await bg.fill("url(https://evil.example/tracker.png)");
  await expect(bgField.locator(".field__error")).toContainText("Use a color or gradient");
  await bg.fill("linear-gradient(135deg, #f8fafc, #eef2ff)");
  await expect(bgField.locator(".field__error")).toBeHidden();
  await page.waitForTimeout(500);

  // No challenge creation, config fetch or verify request from the live preview.
  expect(calls, "the appearance preview must not call the API").toEqual([]);
  await expect(page.locator("[data-preview-mount] .v-root")).toHaveAttribute("data-theme", "dark");

  await page.locator(".save-bar").getByRole("button", { name: "Save changes" }).click();
  await expect(page.locator(".toast").last()).toContainText("Appearance saved.", { timeout: 10_000 });

  const cfg = await publicConfig(page, created!.publicKey);
  expect(cfg.widget.theme).toBe("dark");
  expect(cfg.widget.colors.primary).toBe("#0f766e");
  expect(cfg.widget.background).toBe("linear-gradient(135deg, #f8fafc, #eef2ff)");
});

test("challenges: edits persist through the real config endpoint", async ({ page }) => {
  expect(created).toBeTruthy();
  await loginUI(page);
  await selectSiteByName(page, NEW_SITE);
  await page.goto(`${API}/admin/#/challenges`);
  await expect(page.locator(".toggle-row", { hasText: "Passive approval" })).toBeVisible();

  // The PoW difficulty control must not offer values the server rejects (max 24).
  const powSlider = page.locator(".provider-block", { hasText: "Proof of work" }).locator("input[type=range]");
  await expect(powSlider).toHaveAttribute("max", "24");

  const passive = page.locator(".toggle-row", { hasText: "Passive approval" }).getByRole("switch");
  await expect(passive).toHaveAttribute("aria-checked", "true");
  await passive.click();
  await expect(passive).toHaveAttribute("aria-checked", "false");
  await page.locator(".save-bar").getByRole("button", { name: "Save changes" }).click();
  await expect(page.locator(".toast").last()).toContainText("Challenge settings saved.", { timeout: 10_000 });

  // The admin config endpoint is the source of truth for the full policy.
  const adminChallenge = async (): Promise<Record<string, any>> => {
    const res = await page.request.get(`${API}/api/v1/admin/sites/${created!.id}`);
    expect(res.status()).toBe(200);
    return (await res.json()).config.challenge;
  };
  expect((await adminChallenge()).passive_approval).toBe(false);

  // Turning it back on also persists.
  await passive.click();
  await page.locator(".save-bar").getByRole("button", { name: "Save changes" }).click();
  await expect(page.locator(".toast").last()).toContainText("Challenge settings saved.", { timeout: 10_000 });
  expect((await adminChallenge()).passive_approval).toBe(true);
});

test("assets: lists the real built-in packs and uploads a PNG to the selected site", async ({ page }) => {
  expect(created).toBeTruthy();
  await loginUI(page);
  await selectSiteByName(page, NEW_SITE);
  await page.goto(`${API}/admin/#/assets`);
  await expect(page.locator(".asset-card").first()).toBeVisible({ timeout: 10_000 });

  const stats = page.locator(".asset-stat");
  await expect(stats.nth(0).locator(".asset-stat__value")).toContainText("154");
  const firstImg = page.locator(".asset-card img").first();
  await expect(firstImg).toHaveAttribute("src", /\/api\/v1\/assets\/ast_.*\/image$/);
  await expect.poll(() => firstImg.evaluate((img: HTMLImageElement) => img.complete && img.naturalWidth > 0)).toBe(true);

  // Upload a real PNG through the UI.
  await page.locator("#top-action").getByRole("button", { name: "Upload" }).click();
  const dialog = page.getByRole("dialog", { name: "Upload assets" });
  await expect(dialog).toBeVisible();
  await dialog.getByLabel("Label").fill("Pixel upload");
  await dialog.locator('input[type="file"]').setInputFiles({ name: "pixel.png", mimeType: "image/png", buffer: TINY_PNG });
  const post = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/admin/assets"));
  await dialog.getByRole("button", { name: "Upload asset" }).click();
  expect((await post).status()).toBe(201);
  await expect(dialog.locator(".callout--ok")).toContainText("Imported 1 asset", { timeout: 10_000 });
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();

  // Real backend now has exactly one upload for this site.
  const listing = await (await page.request.get(`${API}/api/v1/admin/assets?site_id=${created!.id}&scope=site&limit=50`)).json();
  expect(listing.total).toBe(1);
  expect(listing.assets[0].builtin).toBe(false);

  // Switching the scope filter to "Site uploads" shows it.
  await page.getByRole("radiogroup", { name: "Asset scope" }).getByText("Site uploads", { exact: true }).click();
  await expect(page.locator(".asset-card")).toHaveCount(1);
  await expect(page.locator(".asset-card").first()).toContainText("Pixel upload");
  // The thumbnail is served by the real server.
  const cardImg = page.locator(".asset-card img").first();
  await expect.poll(() => cardImg.evaluate((img: HTMLImageElement) => img.complete && img.naturalWidth > 0)).toBe(true);
});

test("analytics: totals on screen match the real analytics endpoint", async ({ page }) => {
  await loginUI(page);
  await selectSiteByName(page, "e2e-image");
  await page.goto(`${API}/admin/#/analytics`);
  await expect(page.locator(".page-head")).toBeVisible();
  await expect(page.locator("svg").first()).toBeVisible({ timeout: 10_000 });

  const list = await (await page.request.get(`${API}/api/v1/admin/sites`)).json();
  const site = list.sites.find((s: { name: string }) => s.name === "e2e-image");
  const data = await (await page.request.get(`${API}/api/v1/admin/analytics?site_id=${site.id}&range=24h`)).json();
  expect(data.totals.requests).toBeGreaterThan(0);
  await expect(page.locator("body")).toContainText(new Intl.NumberFormat("en-US").format(data.totals.requests));
});

test("security: wrong current password shows an inline error and keeps the admin signed in", async ({ page }) => {
  await loginUI(page);
  await page.goto(`${API}/admin/#/security`);
  await expect(page.locator(".posture-tile").first()).toBeVisible();
  const form = page.locator(".password-form");
  const inputs = form.locator('input[type="password"]');
  await inputs.nth(0).fill("definitely-the-wrong-password");
  await inputs.nth(1).fill("a-brand-new-password-123");
  await inputs.nth(2).fill("a-brand-new-password-123");
  await form.getByRole("button", { name: "Update password" }).click();

  await expect(form.locator(".callout--danger")).toContainText("Couldn’t update the password");
  // 401 invalid_credentials must not be treated as an expired session.
  await expect(page.locator(".sidebar .nav-link").first()).toBeVisible();
  await expect(page.locator("#login-username")).toHaveCount(0);
  // The session is still valid: an authenticated admin request succeeds.
  const me = await page.request.get(`${API}/api/v1/admin/me`);
  expect(me.status()).toBe(200);
});
