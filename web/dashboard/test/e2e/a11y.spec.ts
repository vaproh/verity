import { test, expect, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { enableLoginChallenge, loginUI, resetMock } from "./helpers";

// Reduced motion makes enter animations (which fade dialogs/pages from opacity 0)
// instant, so colour-contrast scans always see the final rendered styles.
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

test("login screen passes an axe scan", async ({ page }) => {
  await page.goto("/admin/#/login");
  await expect(page.getByRole("heading", { name: "Sign in to the console" })).toBeVisible();
  await expectAccessible(page, "login");
});

test("every console page passes an axe scan", async ({ page }) => {
  test.setTimeout(120_000);
  await loginUI(page);
  const pages: [string, string][] = [
    ["#/overview", ".metric-strip"],
    ["#/analytics", ".ts-chart svg"],
    ["#/accounts", "[data-accounts] tbody tr"],
    ["#/sites", "table tbody tr"],
    ["#/keys", ".snippet-panel .code"],
    ["#/challenges", ".provider-block"],
    ["#/appearance", "[data-preview-mount][data-rendered='1']"],
    ["#/intelligence", ".decision-row"],
    ["#/assets", ".asset-card"],
    ["#/access", ".traffic-current"],
    ["#/integrations", "[data-api-keys] tbody tr"],
    ["#/devices", "[data-devices] tbody tr"],
    ["#/security", ".audit-row"],
  ];
  for (const [hash, ready] of pages) {
    await page.goto(`/admin/${hash}`);
    await expect(page.locator(ready).first()).toBeVisible();
    await page.waitForTimeout(450);
    await expectAccessible(page, hash);
  }
});

test("dialogs pass an axe scan (create site and delete confirmation)", async ({ page }) => {
  await loginUI(page);
  await page.goto("/admin/#/sites");
  await expect(page.locator(".site-name-btn").first()).toBeVisible();
  await page.locator("#top-action").getByRole("button", { name: "Create site" }).click();
  const dialog = page.getByRole("dialog", { name: "Create site" });
  await expect(dialog).toBeVisible();
  await expectAccessible(page, "create site dialog");
  await dialog.getByRole("button", { name: "Create site" }).click();
  await expect(dialog.locator(".field__error")).toBeVisible();
  await expectAccessible(page, "create site dialog with error");

  await dialog.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("button", { name: "Delete Harbor Docs" }).click();
  await expect(page.getByRole("dialog", { name: "Delete site" })).toBeVisible();
  await expectAccessible(page, "delete site dialog");
});

test("the expanded risk decision and mobile drawer state pass axe scans", async ({ page }) => {
  await loginUI(page);
  await page.goto("/admin/#/intelligence");
  await expect(page.locator(".decision-row").first()).toBeVisible();
  await page.locator(".decision-row .row-expander").first().click();
  await expect(page.locator(".decision-detail").first()).toBeVisible();
  await expectAccessible(page, "intelligence with expanded decision");

  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole("button", { name: "Open navigation" }).click();
  await expect(page.getByRole("button", { name: "Open navigation" })).toHaveAttribute("aria-expanded", "true");
  await page.waitForTimeout(300);
  await expectAccessible(page, "mobile drawer open");
});

test("login screen with the Verity challenge passes axe scans in light and dark", async ({ page }) => {
  await page.goto("/admin/#/login");
  await expect(page.getByRole("heading", { name: "Sign in to the console" })).toBeVisible();
  await enableLoginChallenge(page);
  await page.reload();
  await expect(page.locator(".login__verify")).toBeVisible();
  const start = page.locator("#login-verity-widget [data-act=start]");
  await expect(start).toBeVisible({ timeout: 15_000 });
  await start.click();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeEnabled({ timeout: 15_000 });
  await page.waitForTimeout(450);
  await expectAccessible(page, "login with challenge light");

  await page.locator(".login__theme").getByRole("group", { name: "Theme mode" }).getByRole("button", { name: "Dark" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(start).toBeVisible({ timeout: 15_000 });
  await start.click();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeEnabled({ timeout: 15_000 });
  await page.waitForTimeout(450);
  await expectAccessible(page, "login with challenge dark");
});
