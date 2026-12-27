import { test, expect, type Page } from "@playwright/test";
import { loginUI, resetMock, topAction } from "./helpers";

test.beforeEach(async ({ request }) => {
  await resetMock(request);
});

async function openSecurity(page: Page): Promise<void> {
  await loginUI(page);
  await page.goto("/admin/#/security");
  await expect(page.locator(".posture-tile").first()).toBeVisible();
  await expect(page.locator(".audit-row").first()).toBeVisible();
}

test("security: posture, rate limits and hardening checklist match GET /admin/security", async ({ page }) => {
  await openSecurity(page);
  const info = await (await page.request.get("/api/v1/admin/security")).json();

  const tiles = page.locator(".posture-tile");
  await expect(tiles).toHaveCount(17);
  const tile = (label: string) => page.locator(".posture-tile").filter({ has: page.locator(".overline", { hasText: new RegExp(`^${label}$`) }) });
  await expect(tile("Environment")).toContainText("Development");
  await expect(tile("HTTPS")).toContainText("Disabled");
  await expect(tile("TLS mode")).toContainText("Off");
  await expect(tile("Base URL")).toContainText("http://localhost:4173");
  await expect(tile("Cookie security")).toContainText("Not secure");
  await expect(tile("Cookie security")).toContainText("SameSite=Strict");
  await expect(tile("Admin username")).toContainText("admin");
  await expect(tile("Password source")).toContainText("Config");
  await expect(tile("Sign-in challenge")).toContainText("Disabled");
  await expect(tile("Trusted proxies")).toContainText("0");
  await expect(tile("Token TTL")).toContainText("2 min");
  await expect(tile("Token TTL")).toContainText("120 seconds");
  await expect(tile("Session TTL")).toContainText("12 h");
  await expect(tile("Session TTL")).toContainText("43,200 seconds");
  await expect(tile("Audit retention")).toContainText("30 days");
  await expect(tile("Network feeds")).toContainText("0");
  await expect(tile("Network feeds")).toContainText("Reputation not configured");
  await expect(tile("Version")).toContainText("v3.0.0");
  await expect(tile("IP anonymization")).toContainText("On");

  // Rate limits table.
  const limitRows = page.locator("table[aria-label='Rate limits'] tbody tr");
  await expect(limitRows).toHaveCount(Object.keys(info.posture.rate_limits).length);
  const adminRow = limitRows.filter({ hasText: "Admin sign-in attempts" });
  await expect(adminRow).toContainText("per IP");
  await expect(adminRow.locator("td").last()).toHaveText("10");
  await expect(limitRows.filter({ hasText: "Server-side token redemption" })).toContainText("600");

  // Hardening checklist.
  await expect(page.locator(".check-list li")).toHaveCount(9);
  await expect(page.locator(".check-list")).toContainText("Rotate site keys immediately if a secret key leaks");
});

test("security: changes the password with inline validation and mock-side checks", async ({ page }) => {
  await openSecurity(page);
  const form = page.locator(".password-form");
  const current = form.getByLabel("Current password", { exact: true });
  const next = form.getByLabel("New password", { exact: true });
  const confirm = form.getByLabel("Confirm new password", { exact: true });
  const submit = form.getByRole("button", { name: "Update password" });

  await expect(form.locator(".field__hint")).toContainText("12–200 characters, at least two of: upper case, lower case, digits, symbols; must not contain your username.");

  // Empty submit → three inline errors, no request.
  await submit.click();
  await expect(form.locator(".field__error:not([hidden])")).toHaveText(["Enter your current password.", "Use 12–200 characters.", "The new passwords don’t match."]);
  await expect(current).toHaveAttribute("aria-invalid", "true");

  // Wrong current password → the server rejects it and the form says why.
  await current.fill("not-the-password");
  await next.fill("new-verity-pass-1");
  await confirm.fill("new-verity-pass-1");
  await submit.click();
  await expect(form.locator(".callout--danger")).toContainText("current password is incorrect");
  await expect(form.locator(".callout--danger")).toContainText("Couldn’t update the password");
  await expect(current).toHaveAttribute("aria-invalid", "true");
  await expect(page.locator(".toast").last()).toContainText("current password is incorrect");
  // A 401 from a wrong current password must not sign the admin out.
  await expect(page.locator(".sidebar .nav-link").first()).toBeVisible();

  // Password policy inline errors mirror the server rules.
  await current.fill("verity-admin-123");
  await next.fill("short");
  await confirm.fill("short");
  await submit.click();
  await expect(form.locator(".field__error:not([hidden])")).toHaveText(["Use 12–200 characters."]);
  await next.fill("alllowercaseonly");
  await confirm.fill("alllowercaseonly");
  await submit.click();
  await expect(form.locator(".field__error:not([hidden])")).toHaveText(["Mix at least two of: lower case, upper case, digits, symbols."]);
  await next.fill("another-admin-secret-1");
  await confirm.fill("another-admin-secret-1");
  await submit.click();
  await expect(form.locator(".field__error:not([hidden])")).toHaveText(["Don’t include your username in the password."]);
  await next.fill("password1234");
  await confirm.fill("password1234");
  await submit.click();
  await expect(form.locator(".field__error:not([hidden])")).toHaveText(["Choose a less common password — avoid placeholders like “password” or “changeme”."]);
  // Mismatch, then success.
  await next.fill("new-verity-pass-1");
  await confirm.fill("new-verity-pass-2");
  await submit.click();
  await expect(form.locator(".field__error:not([hidden])")).toHaveText(["The new passwords don’t match."]);

  // Success resets the form and shows confirmation.
  await confirm.fill("new-verity-pass-1");
  const req = page.waitForResponse((r) => r.url().endsWith("/api/v1/admin/password") && r.request().method() === "POST");
  await submit.click();
  expect((await req).status()).toBe(200);
  await expect(form.locator(".callout--ok")).toContainText("Password updated");
  await expect(page.locator(".toast").last()).toContainText("Password updated.");
  await expect(current).toHaveValue("");
  await expect(next).toHaveValue("");
  await expect(confirm).toHaveValue("");

  // The new password is required on the next sign-in.
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("heading", { name: "Sign in to the console" })).toBeVisible();
  await page.getByLabel("Username").fill("admin");
  await page.getByLabel("Password", { exact: true }).fill("verity-admin-123");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.locator(".login__alert")).toContainText("Incorrect username or password.");
  await page.getByLabel("Password", { exact: true }).fill("new-verity-pass-1");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.locator(".sidebar .nav-link").first()).toBeVisible();
});

test("security: filters the audit log by level, expands JSON data and refreshes", async ({ page }) => {
  await openSecurity(page);
  const info = await (await page.request.get("/api/v1/admin/security")).json();
  const audit = info.audit as { level: string; event: string; data: Record<string, unknown> | null }[];
  const warnCount = audit.filter((e) => ["warn", "warning"].includes(e.level.toLowerCase())).length;
  const errorCount = audit.filter((e) => ["error", "critical"].includes(e.level.toLowerCase())).length;

  const rows = page.locator(".audit-row");
  await expect(rows).toHaveCount(audit.length);
  await expect(page.locator(".audit-filter[data-audit-filter='all']")).toContainText(String(audit.length));
  await expect(page.locator(".audit-filter[data-audit-filter='warn']")).toContainText(String(warnCount));
  await expect(page.locator(".audit-filter[data-audit-filter='error']")).toContainText(String(errorCount));

  // Filter: warnings.
  await page.locator(".audit-filter[data-audit-filter='warn']").click();
  await expect(page.locator(".audit-filter[data-audit-filter='warn']")).toHaveAttribute("aria-pressed", "true");
  await expect(rows).toHaveCount(warnCount);
  for (const t of await rows.locator(".pill").allTextContents()) expect(t).toBe("Warn");
  await expect(page.locator(".audit-filter[data-audit-filter='warn']")).toBeFocused();

  // Filter: errors.
  await page.locator(".audit-filter[data-audit-filter='error']").click();
  await expect(rows).toHaveCount(errorCount);
  await expect(rows.first()).toContainText("token.reuse_detected");
  for (const t of await rows.locator(".pill").allTextContents()) expect(t).toBe("Error");

  // Back to all.
  await page.locator(".audit-filter[data-audit-filter='all']").click();
  await expect(rows).toHaveCount(audit.length);

  // Expand a row with JSON data.
  const loginRow = rows.filter({ hasText: "auth.login" }).first();
  const expander = loginRow.locator(".row-expander");
  await expect(expander).toHaveAttribute("aria-expanded", "false");
  await expander.click();
  await expect(expander).toHaveAttribute("aria-expanded", "true");
  const pre = page.locator("pre.audit-json:visible");
  await expect(pre).toHaveCount(1);
  const parsed = JSON.parse((await pre.textContent()) ?? "{}");
  expect(parsed).toHaveProperty("ip_hash");
  // Collapse by clicking the row.
  await loginRow.locator("td").nth(2).click();
  await expect(expander).toHaveAttribute("aria-expanded", "false");
  await expect(page.locator("pre.audit-json:visible")).toHaveCount(0);

  // Refresh re-fetches the security payload.
  const refreshed = page.waitForResponse((r) => r.url().endsWith("/api/v1/admin/security") && r.request().method() === "GET");
  await page.locator("#audit-log").getByRole("button", { name: "Refresh audit log" }).click();
  await refreshed;
  await expect(page.locator(".toast").last()).toContainText("Security data refreshed.");
  await expect(page.locator(".audit-row").first()).toBeVisible();
  await expect(topAction(page).getByRole("button", { name: "Refresh" })).toBeEnabled();
});


test("security: enables the Verity sign-in challenge and login requires a fresh verification", async ({ page }) => {
  await openSecurity(page);
  const toggle = page.locator("#login-challenge-toggle");
  await expect(toggle).toHaveAttribute("aria-checked", "false");
  const tile = page.locator('[data-posture-key="login_challenge"]');
  await expect(tile).toContainText("Disabled");

  // Delay the widget script just long enough to check the disabled submit state.
  await page.route("**/widget.js", async (route) => {
    await new Promise((resolve) => setTimeout(resolve, 350));
    await route.continue();
  });

  await toggle.click();
  await expect(toggle).toHaveAttribute("aria-checked", "true");
  await expect(tile).toContainText("Enabled");
  await expect(page.locator(".toast").last()).toContainText("Sign-in challenge enabled.");
  const info = await (await page.request.get("/api/v1/admin/security")).json();
  expect(info.posture.login_challenge_enabled).toBe(true);
  const loginCfg = await (await page.request.get("/api/v1/admin/login/config")).json();
  expect(loginCfg.challenge_required).toBe(true);
  expect(loginCfg.sitekey).toMatch(/^pub_/);

  // Sign out; the login screen fetches the challenge config and shows the widget.
  const cfgRequest = page.waitForResponse((r) => r.url().endsWith("/api/v1/admin/login/config"));
  await page.getByRole("button", { name: "Sign out" }).click();
  expect((await cfgRequest).ok()).toBe(true);
  await expect(page.getByRole("heading", { name: "Sign in to the console" })).toBeVisible();
  const verify = page.locator(".login__verify");
  await expect(verify).toBeVisible();
  const submit = page.getByRole("button", { name: "Sign in" });
  await expect(submit).toBeDisabled();
  await expect(page.getByText("Complete the verification to continue")).toBeVisible();
  // The widget starts with its "I'm not a bot" checkbox; clicking it completes the mock verification.
  const start = page.locator("#login-verity-widget [data-act=start]");
  await expect(start).toBeVisible({ timeout: 15_000 });
  await start.click();
  await expect(submit).toBeEnabled({ timeout: 15_000 });
  const widgetTheme = () =>
    page.locator("#login-verity-widget").evaluate((host) => host.shadowRoot?.querySelector(".v-root")?.getAttribute("data-theme") ?? "");
  await expect.poll(widgetTheme).toBe("light");

  // Switching the dashboard theme re-renders the widget in dark mode.
  await page.locator(".login__theme").getByRole("group", { name: "Theme mode" }).getByRole("button", { name: "Dark" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect.poll(widgetTheme).toBe("dark");
  // Re-rendering the widget for the new theme returns to the unchecked checkbox.
  await expect(submit).toBeDisabled();
  await expect(start).toBeVisible({ timeout: 15_000 });
  await start.click();
  await expect(submit).toBeEnabled({ timeout: 15_000 });

  // Wrong password consumes the token and resets the widget back to its unchecked checkbox.
  await page.getByLabel("Username").fill("admin");
  await page.getByLabel("Password", { exact: true }).fill("not-the-password");
  await submit.click();
  await expect(page.getByRole("alert")).toContainText("Incorrect username or password.");
  await expect(submit).toBeDisabled();
  await expect(start).toHaveAttribute("aria-checked", "false");
  await start.click();
  await expect(submit).toBeEnabled({ timeout: 15_000 });

  await page.getByLabel("Password", { exact: true }).fill("verity-admin-123");
  const loginResponse = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/admin/login"));
  await submit.click();
  const loginReq = await loginResponse;
  expect(loginReq.status()).toBe(200);
  expect((loginReq.request().postDataJSON() as { verity_token?: string }).verity_token).toMatch(/^vfy_/);
  await expect(page.locator(".sidebar .nav-link").first()).toBeVisible();

  // The setting persists in the security posture.
  await page.goto("/admin/#/security");
  await expect(page.locator(".posture-tile").first()).toBeVisible();
  await expect(page.locator("#login-challenge-toggle")).toHaveAttribute("aria-checked", "true");
  await expect(page.locator('[data-posture-key="login_challenge"]')).toContainText("Enabled");
});
