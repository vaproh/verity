import { test, expect, type Page, type Route } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { loginUI, resetMock, topAction } from "./helpers";

test.use({ reducedMotion: "reduce" });

test.beforeEach(async ({ request }) => {
  await resetMock(request);
});

async function expectAccessible(page: Page, label: string): Promise<void> {
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  const serious = results.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
  const summary = serious.map((v) => ({ id: v.id, impact: v.impact, help: v.help, nodes: v.nodes.slice(0, 3).map((n) => n.target.join(" ")) }));
  expect(summary, `${label}: ${JSON.stringify(summary, null, 2)}`).toEqual([]);
}

async function openDevices(page: Page): Promise<void> {
  await loginUI(page);
  await page.goto("/admin/#/devices");
  await expect(page.getByRole("heading", { name: "Devices", level: 1 })).toBeVisible();
  await expect(page.locator("[data-devices] tbody tr").first()).toBeVisible();
}

test("devices: enrolls a URL device, shows and copies its credential, and lists it", async ({ page }) => {
  await openDevices(page);
  await expect(page.locator("[data-devices] tbody tr")).toHaveCount(4);
  const row = page.locator("[data-devices] tbody tr", { hasText: "Living room TV" });
  await expect(row).toContainText("Device URL");
  await expect(row).toContainText("Active");
  await expect(page.locator("[data-devices] tbody tr", { hasText: "Old kiosk" })).toContainText("Revoked");
  await expect(page.locator("[data-devices] tbody tr", { hasText: "Lobby display" })).toContainText("Expired");

  await topAction(page).getByRole("button", { name: "Enroll device" }).click();
  const dialog = page.getByRole("dialog", { name: "Enroll device" });
  await expect(dialog).toBeVisible();
  await dialog.getByLabel("Device label").fill("Nursery TV");
  await dialog.getByLabel("App host").fill("media.example.com");
  await expect(dialog.getByLabel("Method")).toHaveValue("url");
  await expect(dialog.getByLabel("Lifetime (days)")).toHaveValue("90");

  const postPromise = page.waitForRequest((r) => r.method() === "POST" && r.url().endsWith("/api/v1/admin/devices"));
  const responsePromise = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/admin/devices"));
  await dialog.getByRole("button", { name: "Enroll device" }).click();
  const post = await postPromise;
  expect(post.postDataJSON()).toEqual({ label: "Nursery TV", host: "media.example.com", mode: "url", expires_days: 90 });
  const res = await responsePromise;
  expect(res.status()).toBe(201);
  const created = (await res.json()).device as { id: string; credential: string; mode: string; expires_at: string };
  expect(created.mode).toBe("url");
  expect(created.credential).toMatch(/^http:\/\/localhost:4173\/device\//);

  const credentialDialog = page.getByRole("dialog", { name: "Device enrolled" });
  await expect(credentialDialog).toBeVisible();
  const credential = credentialDialog.locator("[data-device-credential='url']");
  await expect(credential).toHaveText(created.credential);
  await expect(credentialDialog).toContainText("Paste this Device URL as the app’s server URL and log in normally");
  await expect(credentialDialog).toContainText("no Quick Connect is required");
  await expect(credentialDialog).toContainText("dashboard is already Verity-protected");
  const copy = credentialDialog.locator(".secret-block .copy-btn");
  await expect(copy).toContainText("Copy URL");
  await copy.click();
  await expect(copy).toContainText("Copied");
  await expect(copy).toHaveAttribute("aria-label", "Copied");
  await credentialDialog.getByRole("button", { name: "Done" }).click();
  await expect(credentialDialog).toBeHidden();

  const createdRow = page.locator("[data-devices] tbody tr", { hasText: "Nursery TV" });
  await expect(createdRow).toContainText("media.example.com");
  await expect(createdRow).toContainText("Device URL");
  await expect(createdRow).toContainText("Active");
  await expect(page.locator("[data-devices] tbody tr")).toHaveCount(5);

  // Survives reload and the API lists it with its credential.
  await page.reload();
  await expect(page.locator("[data-devices] tbody tr", { hasText: "Nursery TV" })).toBeVisible();
  const api = await page.request.get("/api/v1/admin/devices");
  const body = (await api.json()) as { devices: { id: string; credential: string }[] };
  const listed = body.devices.find((d) => d.id === created.id);
  expect(listed?.credential).toBe(created.credential);
});

test("devices: enrolls a header device, shows X-Verity-Device instructions, and revokes it", async ({ page }) => {
  await openDevices(page);
  await topAction(page).getByRole("button", { name: "Enroll device" }).click();
  const dialog = page.getByRole("dialog", { name: "Enroll device" });
  await dialog.getByLabel("Device label").fill("Kitchen tablet");
  await dialog.getByLabel("App host").fill("App.Example.com");
  await dialog.getByLabel("Method").selectOption("header");
  await dialog.getByLabel("Lifetime (days)").fill("30");

  const postPromise = page.waitForRequest((r) => r.method() === "POST" && r.url().endsWith("/api/v1/admin/devices"));
  await dialog.getByRole("button", { name: "Enroll device" }).click();
  expect((await postPromise).postDataJSON()).toEqual({ label: "Kitchen tablet", host: "app.example.com", mode: "header", expires_days: 30 });

  const credentialDialog = page.getByRole("dialog", { name: "Device enrolled" });
  await expect(credentialDialog).toBeVisible();
  const credential = credentialDialog.locator("[data-device-credential='token']");
  const token = await credential.textContent();
  expect(token).toMatch(/^vdev_[0-9a-f]+$/);
  await expect(credentialDialog).toContainText("X-Verity-Device");
  const copy = credentialDialog.locator(".secret-block .copy-btn");
  await expect(copy).toContainText("Copy token");
  await copy.click();
  await expect(copy).toContainText("Copied");
  await credentialDialog.getByRole("button", { name: "Done" }).click();
  await expect(credentialDialog).toBeHidden();

  const row = page.locator("[data-devices] tbody tr", { hasText: "Kitchen tablet" });
  await expect(row).toContainText("app.example.com");
  await expect(row).toContainText("Device header");
  await expect(row).toContainText("Active");

  await page.getByRole("button", { name: "Revoke device Kitchen tablet" }).click();
  const confirm = page.getByRole("dialog", { name: "Revoke device" });
  await expect(confirm).toBeVisible();
  await expect(confirm).toContainText("Kitchen tablet");
  await expect(confirm).toContainText("no longer be able to verify");
  const deletePromise = page.waitForResponse((r) => r.request().method() === "DELETE" && r.url().includes("/api/v1/admin/devices/dev_"));
  await confirm.locator("[data-confirm]").click();
  const deleted = await deletePromise;
  expect(deleted.status()).toBe(200);
  const revoked = (await deleted.json()).device as { id: string; revoked_at: string | null; credential: string };
  expect(revoked.revoked_at).toBeTruthy();
  expect(revoked.credential).toBe("");
  await expect(confirm).toBeHidden();
  await expect(row).toContainText("Revoked");
  await expect(page.getByRole("button", { name: "Revoke device Kitchen tablet" })).toHaveCount(0);
  await expect(page.locator(".toast").last()).toContainText("Device revoked.");

  await page.reload();
  const reloaded = page.locator("[data-devices] tbody tr", { hasText: "Kitchen tablet" });
  await expect(reloaded).toContainText("Revoked");
  await expect(page.getByRole("button", { name: "Revoke device Kitchen tablet" })).toHaveCount(0);
});

test("devices: validates enrollment fields and keeps edits on a server error", async ({ page }) => {
  await openDevices(page);
  let posts = 0;
  page.on("request", (r) => {
    if (r.method() === "POST" && r.url().endsWith("/api/v1/admin/devices")) posts += 1;
  });
  await topAction(page).getByRole("button", { name: "Enroll device" }).click();
  const dialog = page.getByRole("dialog", { name: "Enroll device" });

  await dialog.getByRole("button", { name: "Enroll device" }).click();
  await expect(dialog.locator(".field").filter({ hasText: "Device label" }).locator(".field__error")).toHaveText("Enter a device label.");
  await expect(dialog.locator(".field").filter({ hasText: "App host" }).locator(".field__error")).toHaveText("Enter the app host.");
  expect(posts).toBe(0);

  await dialog.getByLabel("Device label").fill("Media box");
  await dialog.getByLabel("App host").fill("https://media.example.com");
  await dialog.getByLabel("Lifetime (days)").fill("0");
  await dialog.getByRole("button", { name: "Enroll device" }).click();
  await expect(dialog.locator(".field").filter({ hasText: "App host" }).locator(".field__error")).toContainText("without the scheme");
  await expect(dialog.locator(".field").filter({ hasText: "Lifetime (days)" }).locator(".field__error")).toHaveText("Lifetime must be between 1 and 3650 days.");
  expect(posts).toBe(0);

  await dialog.getByLabel("App host").fill("media.example.com");
  await dialog.getByLabel("Lifetime (days)").fill("90");
  const failOnce = async (route: Route): Promise<void> => {
    if (route.request().method() === "POST") {
      await route.fulfill({ status: 422, contentType: "application/json", body: JSON.stringify({ error: { code: "validation_failed", message: "host is not allowed" } }) });
      return;
    }
    await route.continue();
  };
  await page.route("**/api/v1/admin/devices", failOnce);
  await dialog.getByRole("button", { name: "Enroll device" }).click();
  await expect(dialog.locator(".callout--danger")).toContainText("Couldn’t enroll device");
  await expect(dialog.locator(".callout--danger")).toContainText("host is not allowed");
  await expect(dialog.getByLabel("Device label")).toHaveValue("Media box");
  await expect(dialog.getByLabel("App host")).toHaveValue("media.example.com");
  await page.unroute("**/api/v1/admin/devices", failOnce);

  await dialog.getByRole("button", { name: "Enroll device" }).click();
  await expect(page.getByRole("dialog", { name: "Device enrolled" })).toBeVisible();
  await page.getByRole("dialog", { name: "Device enrolled" }).getByRole("button", { name: "Done" }).click();
  await expect(page.locator("[data-devices] tbody tr", { hasText: "Media box" })).toBeVisible();
});

test("devices: error state retries, and empty state explains browser wall vs device passports", async ({ page }) => {
  await loginUI(page);
  let failGet = true;
  const handler = async (route: Route): Promise<void> => {
    if (route.request().method() === "GET" && failGet) {
      await route.fulfill({ status: 503, contentType: "application/json", body: JSON.stringify({ error: { code: "unavailable", message: "devices unavailable" } }) });
      return;
    }
    await route.continue();
  };
  await page.route("**/api/v1/admin/devices", handler);
  await page.goto("/admin/#/devices");
  await expect(page.locator(".error-state")).toContainText("devices unavailable");
  failGet = false;
  await page.locator(".error-state").getByRole("button", { name: "Try again" }).click();
  await expect(page.locator("[data-devices] tbody tr")).toHaveCount(4);
  await page.unroute("**/api/v1/admin/devices", handler);

  await page.route("**/api/v1/admin/devices", async (route) => {
    if (route.request().method() === "GET") {
      await route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ devices: [] }) });
      return;
    }
    await route.continue();
  });
  await page.reload();
  const empty = page.locator(".empty");
  await expect(empty.locator(".empty__title")).toHaveText("No devices enrolled yet");
  await expect(empty).toContainText("browser wall is automatic");
  await expect(empty).toContainText("Native, mobile, TV and app clients need a device passport");
  await expect(empty).toContainText("no Quick Connect required");
  await expect(empty).toContainText("already Verity-protected");
  await empty.getByRole("button", { name: "Enroll a device" }).click();
  await expect(page.getByRole("dialog", { name: "Enroll device" })).toBeVisible();
  await page.getByRole("dialog", { name: "Enroll device" }).getByRole("button", { name: "Cancel" }).click();
});

test("devices: mobile layout stays in viewport and pages/dialogs pass axe scans", async ({ page }) => {
  await openDevices(page);
  await expectAccessible(page, "devices desktop");

  // Navigation includes Devices in the System group.
  await expect(page.locator(".sidebar").getByRole("link", { name: "Devices" })).toBeVisible();

  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.locator("[data-devices] tbody tr").first()).toBeVisible();
  await expect(topAction(page).getByRole("button", { name: "Enroll device" })).toBeVisible();
  const noOverflow = await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1);
  expect(noOverflow).toBe(true);
  const scrolls = await page.locator(".table-wrap").evaluate((el) => el.scrollWidth > el.clientWidth);
  expect(scrolls).toBe(true);
  await expectAccessible(page, "devices mobile");

  await topAction(page).getByRole("button", { name: "Enroll device" }).click();
  const dialog = page.getByRole("dialog", { name: "Enroll device" });
  await expect(dialog).toBeVisible();
  const box = await dialog.boundingBox();
  expect(box).not.toBeNull();
  expect(box!.x).toBeGreaterThanOrEqual(0);
  expect(box!.x + box!.width).toBeLessThanOrEqual(390 + 1);
  await expectAccessible(page, "enroll device dialog mobile");
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();
});
