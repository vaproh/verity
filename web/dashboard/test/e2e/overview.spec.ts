import { test, expect } from "@playwright/test";
import { loginUI, resetMock, topAction } from "./helpers";

test.beforeEach(async ({ request }) => {
  await resetMock(request);
});

test("overview renders 24h metrics, the activity chart, challenge mix, decisions and quick start", async ({ page }) => {
  await loginUI(page);
  await expect(page.locator(".metric-strip")).toBeVisible();
  const api = await page.request.get("/api/v1/admin/analytics?site_id=site_nimbus&range=24h");
  const data = await api.json();
  const fmt = (n: number) => new Intl.NumberFormat("en-US").format(n);

  const tiles = page.locator(".metric");
  await expect(tiles).toHaveCount(5);
  await expect(tiles.nth(0)).toContainText("Requests");
  await expect(tiles.nth(0).locator(".metric__value")).toHaveText(fmt(data.totals.requests));
  await expect(tiles.nth(0)).toContainText("last 24 hours");
  await expect(tiles.nth(1).locator(".metric__value")).toHaveText(fmt(data.totals.challenges_issued));
  await expect(tiles.nth(2).locator(".metric__value")).toHaveText(fmt(data.totals.verified));
  await expect(tiles.nth(3).locator(".metric__value")).toContainText(`${(data.totals.success_rate * 100).toFixed(1)}%`);
  await expect(tiles.nth(4)).toContainText("Avg completion");

  // Chart: 24 hourly bars with envelopes, no fake deltas anywhere.
  const chart = page.locator(".ts-chart").first();
  await expect(chart.locator("svg .ts-envelope")).toHaveCount(24);
  expect(await chart.locator("svg .ts-seg").count()).toBeGreaterThan(20);
  await expect(page.locator(".chart-legend .legend-toggle")).toHaveCount(5);

  // Hover tooltip + keyboard inspection.
  const chartBox = await chart.boundingBox();
  await page.mouse.move(chartBox!.x + chartBox!.width * 0.6, chartBox!.y + chartBox!.height * 0.5);
  const tip = page.locator(".ts-tip");
  await expect(tip).toBeVisible();
  await expect(tip).toContainText("Requests");
  await expect(tip).toContainText("Verified");
  await expect(tip).toContainText("Rate limited");
  await page.mouse.move(5, 5);
  await expect(tip).toBeHidden();
  await chart.focus();
  await page.keyboard.press("ArrowLeft");
  await expect(tip).toBeVisible();

  // Challenge mix rows.
  const mixRows = page.locator(".mix-row");
  await expect(mixRows).toHaveCount(data.challenge_types.filter((c: { issued: number }) => c.issued > 0).length);
  await expect(page.locator(".mix-foot")).toContainText(`${fmt(data.totals.challenges_issued)} challenges issued`);

  // Decisions (limit 6) mirror the API.
  const decRes = await page.request.get("/api/v1/admin/risk/decisions?site_id=site_nimbus&limit=6");
  const dec = await decRes.json();
  await expect(page.locator(".decision-item")).toHaveCount(6);
  await expect(page.locator(".decision-item").first().locator(".score-pill")).toHaveText(String(dec.decisions[0].score));
  await expect(page.locator(".decision-item").first()).toContainText(dec.decisions[0].band === "passive" ? "Passive" : dec.decisions[0].band);

  // Quick start snippet + audit activity + top action.
  await expect(page.locator(".quickstart-snippet")).toContainText("http://localhost:4173/widget.js");
  await expect(page.locator(".quickstart-snippet")).toContainText("pub_nm7Qk3xR2vL9pA4tYw8s");
  await expect(page.locator(".audit-mini__item").first()).toBeVisible();
  await expect(topAction(page).getByRole("button", { name: "New site" })).toBeVisible();

  // Copy button gives visible feedback.
  await page.locator(".quickstart-snippet .copy-btn").click();
  await expect(page.locator(".quickstart-snippet .copy-btn")).toContainText("Copied");
});

test("overview shows onboarding with no sites and creates + auto-selects the first site", async ({ page, request }) => {
  await resetMock(request, { empty: true });
  await page.goto("/admin/#/login");
  await page.getByLabel("Username").fill("admin");
  await page.getByLabel("Password", { exact: true }).fill("verity-admin-123");
  await page.getByRole("button", { name: "Sign in" }).click();

  const onboarding = page.locator(".onboarding");
  await expect(onboarding).toBeVisible();
  await expect(onboarding.getByRole("heading", { name: "Start verifying humans, not surveilling them." })).toBeVisible();
  await expect(onboarding.locator(".onboard-step")).toHaveCount(3);
  await expect(page.locator(".metric-strip")).toHaveCount(0);
  await expect(page.locator(".site-picker select")).toBeDisabled();
  await expect(page.locator(".site-picker select option")).toHaveText("No sites yet");

  await onboarding.getByRole("button", { name: "Create your first site" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Create site" })).toBeVisible();

  // Empty name is rejected inline.
  await dialog.getByRole("button", { name: "Create site" }).click();
  await expect(dialog.locator(".field__error")).toContainText("Enter a name for this site.");

  await dialog.getByLabel("Site name").fill("First App");
  await dialog.getByRole("button", { name: "Create site" }).click();
  await expect(dialog.getByRole("heading", { name: "Site created" })).toBeVisible();
  const secret = await dialog.locator("[data-secret]").textContent();
  expect(secret).toMatch(/^vsk_[A-Za-z0-9_-]{20,}$/);
  await expect(dialog).toContainText("Store this now — it won’t be shown again");
  await expect(dialog.locator(".code-card")).toContainText("widget.js");

  // The page behind the dialog re-renders with the new site selected.
  await expect(page.locator(".site-picker select")).toHaveValue(/site_/);
  await expect(page.locator(".site-picker select option:checked")).toHaveText("First App");
  await dialog.getByRole("button", { name: "Done" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.locator(".metric-strip")).toBeVisible();
  await expect(page.locator(".metric").first().locator(".metric__value")).toHaveText("0");
  await expect(page.locator(".decision-item")).toHaveCount(0);
  await expect(page.locator(".empty__title", { hasText: "No risk decisions yet" })).toBeVisible();

  // The new site is listed on the Sites page; the onboarding is gone for good.
  await page.locator(".sidebar").getByRole("link", { name: "Sites" }).click();
  await expect(page.locator(".site-name-btn", { hasText: "First App" })).toBeVisible();
  await page.locator(".sidebar").getByRole("link", { name: "Overview" }).click();
  await expect(page.locator(".onboarding")).toHaveCount(0);
});
