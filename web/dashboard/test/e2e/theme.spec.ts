import { test, expect, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { ADMIN_PASS, ADMIN_USER, loginUI, resetMock } from "./helpers";

test.use({ reducedMotion: "reduce" });

test.beforeEach(async ({ request }) => {
  await resetMock(request);
});

async function expectNoA11yViolations(page: Page, label: string): Promise<void> {
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  const serious = results.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
  const summary = serious.map((v) => ({ id: v.id, impact: v.impact, help: v.help, nodes: v.nodes.slice(0, 3).map((n) => n.target.join(" ")) }));
  expect(summary, `${label}: ${JSON.stringify(summary, null, 2)}`).toEqual([]);
}

const html = (page: Page) => page.locator("html");

test("dark mode toggles, persists across reload and applies on login and console", async ({ page }) => {
  await page.goto("/admin/#/login");
  await expect(page.getByRole("heading", { name: "Sign in to the console" })).toBeVisible();
  await expect(html(page)).toHaveAttribute("data-theme", "light");
  await expect(html(page)).toHaveAttribute("data-theme-mode", "system");
  await expect(html(page)).toHaveAttribute("data-accent", "indigo");

  const loginModes = page.locator(".login__theme").getByRole("group", { name: "Theme mode" });
  await loginModes.getByRole("button", { name: "Dark" }).click();
  await expect(html(page)).toHaveAttribute("data-theme", "dark");
  await expect(html(page)).toHaveAttribute("data-theme-mode", "dark");
  await expect(loginModes.getByRole("button", { name: "Dark" })).toHaveAttribute("aria-pressed", "true");
  expect(await page.evaluate(() => localStorage.getItem("verity.theme"))).toBe("dark");
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(16, 17, 20)");

  await page.reload();
  await expect(page.getByRole("heading", { name: "Sign in to the console" })).toBeVisible();
  await expect(html(page)).toHaveAttribute("data-theme", "dark");
  await expect(page.locator(".login__theme").getByRole("group", { name: "Theme mode" }).getByRole("button", { name: "Dark" })).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator("body")).toHaveCSS("background-color", "rgb(16, 17, 20)");

  await page.getByLabel("Username").fill(ADMIN_USER);
  await page.getByLabel("Password", { exact: true }).fill(ADMIN_PASS);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.locator(".sidebar .nav-link").first()).toBeVisible();
  await expect(html(page)).toHaveAttribute("data-theme", "dark");
  await expect(page.locator(".sidebar .theme-controls")).toBeVisible();
  const sidebarModes = page.locator(".sidebar .theme-controls").getByRole("group", { name: "Theme mode" });
  await expect(sidebarModes.getByRole("button", { name: "Dark" })).toHaveAttribute("aria-pressed", "true");

  // Switching back to Light persists as well.
  await sidebarModes.getByRole("button", { name: "Light" }).click();
  await expect(html(page)).toHaveAttribute("data-theme", "light");
  expect(await page.evaluate(() => localStorage.getItem("verity.theme"))).toBe("light");
  await page.reload();
  await expect(page.locator(".metric-strip")).toBeVisible();
  await expect(html(page)).toHaveAttribute("data-theme", "light");
});

test("System mode follows prefers-color-scheme live", async ({ page }) => {
  await page.goto("/admin/#/login");
  await expect(page.getByRole("heading", { name: "Sign in to the console" })).toBeVisible();
  await expect(html(page)).toHaveAttribute("data-theme", "light");
  await expect(html(page)).toHaveAttribute("data-theme-mode", "system");

  await page.emulateMedia({ colorScheme: "dark" });
  await expect(html(page)).toHaveAttribute("data-theme", "dark");
  await expect(html(page)).toHaveAttribute("data-theme-mode", "system");

  await page.emulateMedia({ colorScheme: "light" });
  await expect(html(page)).toHaveAttribute("data-theme", "light");

  // An explicit choice wins over the OS preference.
  await page.locator(".login__theme").getByRole("group", { name: "Theme mode" }).getByRole("button", { name: "Dark" }).click();
  await expect(html(page)).toHaveAttribute("data-theme", "dark");
  await page.emulateMedia({ colorScheme: "light" });
  await expect(html(page)).toHaveAttribute("data-theme", "dark");
  await expect(html(page)).toHaveAttribute("data-theme-mode", "dark");
});

test("color schemes change the accent token, persist, and work in dark mode", async ({ page }) => {
  await page.goto("/admin/#/login");
  await expect(page.getByRole("heading", { name: "Sign in to the console" })).toBeVisible();
  const token = () => page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue("--accent").trim());
  const initial = await token();
  expect(initial).toBe("#4f46e5");

  const swatches = page.locator(".login__theme").getByRole("group", { name: "Color scheme" });
  await expect(swatches.getByRole("button")).toHaveCount(4);
  await swatches.getByRole("button", { name: "Emerald" }).click();
  await expect(html(page)).toHaveAttribute("data-accent", "emerald");
  await expect(swatches.getByRole("button", { name: "Emerald" })).toHaveAttribute("aria-pressed", "true");
  expect(await page.evaluate(() => localStorage.getItem("verity.accent"))).toBe("emerald");
  expect(await token()).toBe("#047857");
  expect(await token()).not.toBe(initial);

  await page.reload();
  await expect(page.getByRole("heading", { name: "Sign in to the console" })).toBeVisible();
  await expect(html(page)).toHaveAttribute("data-accent", "emerald");
  await expect(page.locator(".login__theme").getByRole("group", { name: "Color scheme" }).getByRole("button", { name: "Emerald" })).toHaveAttribute("aria-pressed", "true");
  expect(await token()).toBe("#047857");

  // Same scheme resolves to its dark-mode accent token.
  await page.locator(".login__theme").getByRole("group", { name: "Theme mode" }).getByRole("button", { name: "Dark" }).click();
  await expect(html(page)).toHaveAttribute("data-theme", "dark");
  expect(await token()).toBe("#34d399");

  for (const [name, accent, value] of [
    ["Rose", "rose", "#fb7185"],
    ["Slate", "slate", "#94a3b8"],
  ] as const) {
    await page.locator(".login__theme").getByRole("group", { name: "Color scheme" }).getByRole("button", { name }).click();
    await expect(html(page)).toHaveAttribute("data-accent", accent);
    expect(await token()).toBe(value);
  }
});

async function setDarkScheme(page: Page, scheme: "indigo" | "rose"): Promise<void> {
  await page.goto("/admin/#/login");
  await expect(page.getByRole("heading", { name: "Sign in to the console" })).toBeVisible();
  const controls = page.locator(".login__theme");
  await controls.getByRole("group", { name: "Theme mode" }).getByRole("button", { name: "Dark" }).click();
  if (scheme !== "indigo") await controls.getByRole("group", { name: "Color scheme" }).getByRole("button", { name: scheme === "rose" ? "Rose" : "Emerald" }).click();
  await expect(html(page)).toHaveAttribute("data-theme", "dark");
  await expect(html(page)).toHaveAttribute("data-accent", scheme);
}

async function scanCorePages(page: Page, label: string): Promise<void> {
  await expectNoA11yViolations(page, `${label}: login`);
  await loginUI(page);
  await expect(page.locator(".metric-strip")).toBeVisible();
  await page.waitForTimeout(100);
  await expectNoA11yViolations(page, `${label}: overview`);

  await page.goto("/admin/#/analytics");
  await expect(page.locator(".ts-chart svg")).toBeVisible();
  await page.waitForTimeout(100);
  await expectNoA11yViolations(page, `${label}: analytics`);

  await page.goto("/admin/#/security");
  await expect(page.locator(".audit-row").first()).toBeVisible();
  await page.waitForTimeout(100);
  await expectNoA11yViolations(page, `${label}: security`);

  await page.goto("/admin/#/access");
  await expect(page.locator(".traffic-current")).toBeVisible();
  await expect(page.locator(".integrity-actions").first()).toBeVisible();
  await page.waitForTimeout(100);
  await expectNoA11yViolations(page, `${label}: access`);

  await page.goto("/admin/#/sites");
  await expect(page.locator(".site-name-btn").first()).toBeVisible();
  await page.locator("#top-action").getByRole("button", { name: "Create site" }).click();
  const dialog = page.getByRole("dialog", { name: "Create site" });
  await expect(dialog).toBeVisible();
  await expectNoA11yViolations(page, `${label}: create site dialog`);
}

test("axe scans pass in dark mode (default scheme)", async ({ page }) => {
  test.setTimeout(120_000);
  await setDarkScheme(page, "indigo");
  await scanCorePages(page, "dark indigo");
});

test("axe scans pass in dark mode with a non-default scheme", async ({ page }) => {
  test.setTimeout(120_000);
  await setDarkScheme(page, "rose");
  await scanCorePages(page, "dark rose");
});
