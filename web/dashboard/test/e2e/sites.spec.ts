import { test, expect } from "@playwright/test";
import { loginUI, resetMock, topAction } from "./helpers";

test.beforeEach(async ({ request }) => {
  await resetMock(request);
});

test("creates a site, reveals the secret once and lists it with an active key", async ({ page }) => {
  await loginUI(page);
  await page.locator(".sidebar").getByRole("link", { name: "Sites" }).click();
  await expect(page.locator("table tbody tr")).toHaveCount(2);

  await topAction(page).getByRole("button", { name: "Create site" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Create site" })).toBeVisible();
  await dialog.getByLabel("Site name").fill("Checkout Portal");
  const created = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/admin/sites"));
  await dialog.getByRole("button", { name: "Create site" }).click();
  expect((await created).status()).toBe(201);

  await expect(dialog.getByRole("heading", { name: "Site created" })).toBeVisible();
  const secret = await dialog.locator("[data-secret]").textContent();
  expect(secret).toMatch(/^vsk_[A-Za-z0-9_-]{24,}$/);
  const dialogText = await dialog.textContent();
  expect(dialogText).toContain("Store this now — it won’t be shown again");
  const embed = await dialog.locator(".code-card").textContent();
  expect(embed).toContain("http://localhost:4173/widget.js");
  expect(embed).toMatch(/sitekey: "pub_[A-Za-z0-9]+"/);

  const copySecret = dialog.locator(".secret-block .copy-btn");
  await copySecret.click();
  await expect(copySecret).toContainText("Copied");
  await expect(copySecret).toHaveAttribute("aria-label", "Copied");

  await dialog.getByRole("button", { name: "Done" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.locator(".site-name-btn", { hasText: "Checkout Portal" })).toBeVisible();
  await expect(page.locator("table tbody tr")).toHaveCount(3);
  const row = page.locator("table tbody tr", { hasText: "Checkout Portal" });
  await expect(row.locator(".key-cell code")).toContainText("pub_");
  await expect(row.locator(".site-id")).toContainText("site_");

  // The new site is auto-selected only if nothing was selected; here the existing selection stays.
  // The secret is gone after a reload.
  await page.reload();
  await expect(page.locator(".site-name-btn", { hasText: "Checkout Portal" })).toBeVisible();
  await expect(page.locator("[data-secret]")).toHaveCount(0);
  const html = await page.content();
  expect(html).not.toContain(secret!);
});

test("opens the detail drawer and follows a configuration shortcut", async ({ page }) => {
  await loginUI(page);
  await page.goto("/admin/#/sites");
  await page.locator(".site-name-btn", { hasText: "Harbor Docs" }).click();
  const drawer = page.getByRole("dialog", { name: "Site details" });
  await expect(drawer).toBeVisible();
  await expect(drawer.locator(".sheet-title")).toHaveText("Harbor Docs");
  await expect(drawer.locator(".sheet-id-row code")).toHaveText("site_harbor");
  await expect(drawer).toContainText("pub_hb5Vd8mS1cK6zE2rXn4k");
  await expect(drawer.locator(".detail-stat")).toHaveCount(3);
  await expect(drawer.locator(".link-row")).toHaveCount(6);

  // Escape closes the drawer.
  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();

  await page.locator(".site-name-btn", { hasText: "Harbor Docs" }).click();
  await drawer.getByRole("button", { name: /Challenges/ }).click();
  await expect(drawer).toBeHidden();
  await expect(page).toHaveURL(/#\/challenges$/);
  await expect(page.locator(".crumb-page")).toHaveText("Challenges");
  await expect(page.locator(".site-picker select")).toHaveValue("site_harbor");
  await expect(page.locator(".page-head .lede")).toContainText("Harbor Docs");
  await expect(page.locator(".toggle-row", { hasText: "Passive approval" })).toBeVisible();
});

test("deletes a site only after typing its name", async ({ page }) => {
  await loginUI(page);
  await page.goto("/admin/#/sites");
  await expect(page.locator(".site-name-btn", { hasText: "Harbor Docs" })).toBeVisible();

  await page.getByRole("button", { name: "Delete Harbor Docs" }).click();
  const dialog = page.getByRole("dialog", { name: "Delete site" });
  await expect(dialog).toBeVisible();
  const confirm = dialog.locator("[data-confirm]");
  await expect(confirm).toBeDisabled();
  await expect(dialog).toContainText("permanently deletes");

  await dialog.getByRole("textbox").fill("Harbor");
  await expect(confirm).toBeDisabled();
  await dialog.getByRole("textbox").fill("Harbor Docs");
  await expect(confirm).toBeEnabled();

  // Cancel leaves the site alone.
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.locator(".site-name-btn", { hasText: "Harbor Docs" })).toBeVisible();

  await page.getByRole("button", { name: "Delete Harbor Docs" }).click();
  await dialog.getByRole("textbox").fill("Harbor Docs");
  const deleted = page.waitForResponse((r) => r.request().method() === "DELETE" && r.url().includes("/api/v1/admin/sites/site_harbor"));
  await dialog.locator("[data-confirm]").click();
  expect((await deleted).status()).toBe(204);
  await expect(dialog).toBeHidden();
  await expect(page.locator(".site-name-btn", { hasText: "Harbor Docs" })).toHaveCount(0);
  await expect(page.locator("table tbody tr")).toHaveCount(1);
  await expect(page.locator(".site-picker select option")).toHaveCount(1);
  await expect(page.locator("[data-toast]").last()).toContainText("Deleted “Harbor Docs”.");
});
