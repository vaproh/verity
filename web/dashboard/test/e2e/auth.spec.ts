import { test, expect } from "@playwright/test";
import { ADMIN_PASS, ADMIN_USER, loginUI, resetMock } from "./helpers";

test.beforeEach(async ({ request }) => {
  await resetMock(request);
});

test("login rejects a wrong password, then signs in with a strict session cookie", async ({ page, context }) => {
  await page.goto("/admin/");
  await expect(page.getByRole("heading", { name: "Sign in to the console" })).toBeVisible();
  await expect(page.locator(".login__headline")).toContainText("Verification, without the surveillance.");

  // Client-side validation fires before any request.
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toContainText("Enter your username and password.");

  await page.getByLabel("Username").fill(ADMIN_USER);
  await page.getByLabel("Password", { exact: true }).fill("definitely-wrong");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toContainText("Incorrect username or password.");
  await expect(page.getByLabel("Password", { exact: true })).toHaveAttribute("aria-invalid", "true");
  await expect(page.getByRole("heading", { name: "Sign in to the console" })).toBeVisible();

  await page.getByLabel("Password", { exact: true }).fill(ADMIN_PASS);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.locator(".sidebar .nav-link").first()).toBeVisible();
  await expect(page).toHaveURL(/#\/overview$/);
  await expect(page.locator(".metric-strip")).toBeVisible();
  await expect(page.locator(".sidebar .admin-chip__name")).toHaveText(ADMIN_USER);
  await expect(page.locator(".env-chip")).toContainText("development");

  const cookies = await context.cookies();
  const session = cookies.find((c) => c.name === "verity_admin");
  expect(session).toBeTruthy();
  expect(session?.httpOnly).toBe(true);
  expect(session?.sameSite).toBe("Strict");
  // CSRF token is kept in memory, never in web storage.
  const storage = await page.evaluate(() => JSON.stringify({ ...localStorage, ...sessionStorage }));
  expect(storage).not.toContain("csrf");
  const fetched = await page.evaluate(async () => (await fetch("/api/v1/admin/me")).json());
  expect(storage).not.toContain(fetched.csrf_token);
});

test("remembers the intended route across sign-in and maps unknown hashes to overview", async ({ page }) => {
  await page.goto("/admin/#/sites");
  await expect(page.getByRole("heading", { name: "Sign in to the console" })).toBeVisible();
  await expect(page).toHaveURL(/#\/login$/);

  await page.getByLabel("Username").fill(ADMIN_USER);
  await page.getByLabel("Password", { exact: true }).fill(ADMIN_PASS);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/#\/sites$/);
  await expect(page.locator(".crumb-page")).toHaveText("Sites");
  await expect(page.getByRole("heading", { name: "Sites", level: 1 })).toBeVisible();
  await expect(page.locator(".site-name-btn", { hasText: "Nimbus Store" })).toBeVisible();

  await page.goto("/admin/#/not-a-real-page");
  await expect(page).toHaveURL(/#\/overview$/);
  await expect(page.getByRole("heading", { name: "Overview", level: 1 })).toBeVisible();
  await expect(page.locator(".metric-strip")).toBeVisible();

  // Visiting #/login while signed in redirects to the console.
  await page.goto("/admin/#/login");
  await expect(page).toHaveURL(/#\/overview$/);
  await expect(page.locator(".sidebar .nav-link").first()).toBeVisible();
});

test("signs out and returns to the sign-in screen", async ({ page }) => {
  await loginUI(page);
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { name: "Sign in to the console" })).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: "You have been signed out." })).toBeVisible();
  await page.goto("/admin/#/security");
  await expect(page.getByRole("heading", { name: "Sign in to the console" })).toBeVisible();
});

test("an expired session anywhere returns to login and then to the intended page", async ({ page, context }) => {
  await loginUI(page);
  await page.goto("/admin/#/sites");
  await expect(page.locator(".site-name-btn", { hasText: "Nimbus Store" })).toBeVisible();

  // Drop the session cookie, then trigger an API call through in-app navigation.
  await context.clearCookies();
  await page.locator(".sidebar").getByRole("link", { name: "API keys" }).click();
  await expect(page.getByRole("heading", { name: "Sign in to the console" })).toBeVisible();
  await expect(page.locator(".login__alert")).toContainText("Your session ended. Sign in again to continue.");
  await expect(page).toHaveURL(/#\/login$/);

  await page.getByLabel("Username").fill(ADMIN_USER);
  await page.getByLabel("Password", { exact: true }).fill(ADMIN_PASS);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/#\/keys$/);
  await expect(page.locator(".crumb-page")).toHaveText("API keys");
  await expect(page.locator("[data-public-key]")).toHaveText("pub_nm7Qk3xR2vL9pA4tYw8s");
});

test("a boot-time 401 shows the login screen without an error page", async ({ page, context }) => {
  await loginUI(page);
  await context.clearCookies();
  await page.goto("/admin/#/challenges");
  await expect(page.getByRole("heading", { name: "Sign in to the console" })).toBeVisible();
  // Let the optional sign-in configuration settle before filling so a late
  // config render cannot replace the form mid-fill.
  await expect(page.getByLabel("Password", { exact: true })).toBeEnabled();
  await page.waitForTimeout(300);
  await page.getByLabel("Username").fill(ADMIN_USER);
  await page.getByLabel("Password", { exact: true }).fill(ADMIN_PASS);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/#\/challenges$/);
  await expect(page.getByRole("heading", { name: "Challenges", level: 1 })).toBeVisible();
});

test("mobile navigation drawer: hamburger, focus, Escape, overlay and route change", async ({ page }) => {
  await loginUI(page);
  await page.setViewportSize({ width: 390, height: 844 });
  const hamburger = page.getByRole("button", { name: "Open navigation" });
  await expect(hamburger).toBeVisible();
  const sidebar = page.locator("#sidebar");

  // Closed drawer is off-screen and inert.
  await expect(sidebar).toHaveAttribute("inert", "");
  await expect.poll(async () => {
    const box = await sidebar.boundingBox();
    return box ? Math.round(box.x + box.width) : 0;
  }).toBeLessThanOrEqual(0);

  await hamburger.click();
  await expect(hamburger).toHaveAttribute("aria-expanded", "true");
  await expect(sidebar).not.toHaveAttribute("inert", "");
  await expect(sidebar.getByRole("link", { name: "Overview" })).toBeFocused();

  // Focus is trapped inside the drawer.
  await page.keyboard.press("Shift+Tab");
  expect(await page.evaluate(() => Boolean(document.activeElement && document.activeElement.closest("#sidebar")))).toBe(true);
  await page.keyboard.press("Tab");
  expect(await page.evaluate(() => Boolean(document.activeElement && document.activeElement.closest("#sidebar")))).toBe(true);

  // Escape closes and returns focus to the hamburger.
  await page.keyboard.press("Escape");
  await expect(hamburger).toHaveAttribute("aria-expanded", "false");
  await expect(hamburger).toBeFocused();

  // Overlay click closes.
  await hamburger.click();
  await page.locator(".sidebar__scrim").click({ position: { x: 360, y: 400 } });
  await expect(hamburger).toHaveAttribute("aria-expanded", "false");

  // Navigating from the drawer goes to the page and closes it.
  await hamburger.click();
  await sidebar.getByRole("link", { name: "Assets" }).click();
  await expect(page).toHaveURL(/#\/assets$/);
  await expect(hamburger).toHaveAttribute("aria-expanded", "false");
  await expect(page.locator(".crumb-page")).toHaveText("Assets");
  await expect(page.locator(".filter-bar")).toBeVisible();

  // The global site selector is reachable on mobile in the top bar.
  const siteSelect = page.locator(".site-picker select");
  await expect(siteSelect).toBeVisible();
  const selectBox = await siteSelect.boundingBox();
  expect((selectBox?.width ?? 0) > 120).toBeTruthy();
  await siteSelect.selectOption({ label: "Harbor Docs" });
  await expect(page.locator(".asset-stat__caption", { hasText: "Uploaded for Harbor Docs" })).toBeVisible();
});
