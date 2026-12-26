import { test, expect, type Page } from "@playwright/test";
import { loginUI, resetMock, topAction } from "./helpers";

test.beforeEach(async ({ request }) => {
  await resetMock(request);
});

const fmt = (n: number) => new Intl.NumberFormat("en-US").format(n);

async function apiAnalytics(page: Page, siteId: string, range: string) {
  const res = await page.request.get(`/api/v1/admin/analytics?site_id=${siteId}&range=${range}`);
  return res.json();
}

async function openAnalytics(page: Page): Promise<void> {
  await loginUI(page);
  await page.goto("/admin/#/analytics");
  await expect(page.locator(".stat-grid")).toBeVisible();
  await expect(page.locator(".ts-chart svg")).toBeVisible();
}

test("analytics: stat cards, chart, legend toggles and the accessible data table match the API", async ({ page }) => {
  await openAnalytics(page);
  const data24 = await apiAnalytics(page, "site_nimbus", "24h");

  const cards = page.locator(".stat-card");
  await expect(cards).toHaveCount(8);
  await expect(cards.nth(0)).toContainText("Requests");
  await expect(cards.nth(0).locator(".stat-card__value")).toHaveText(fmt(data24.totals.requests));
  await expect(cards.nth(1).locator(".stat-card__value")).toHaveText(fmt(data24.totals.challenges_issued));
  await expect(cards.nth(2).locator(".stat-card__value")).toHaveText(fmt(data24.totals.verified));
  await expect(cards.nth(3).locator(".stat-card__value")).toHaveText(fmt(data24.totals.failed));
  await expect(cards.nth(4).locator(".stat-card__value")).toHaveText(`${(data24.totals.success_rate * 100).toFixed(1)}%`);
  await expect(cards.nth(5).locator(".stat-card__value")).toHaveText(fmt(data24.totals.passive_approved));
  await expect(cards.nth(6).locator(".stat-card__value")).toHaveText(fmt(data24.totals.blocked));
  await expect(cards.nth(7).locator(".stat-card__value")).toHaveText(fmt(data24.totals.rate_limited));

  // Chart: 24 hourly envelopes, stacked segments, accessible name.
  const chart = page.locator(".ts-chart");
  await expect(chart).toHaveAttribute("role", "img");
  await expect(chart).toHaveAttribute("aria-label", /Requests over time, 24 hourly buckets/);
  await expect(page.locator(".ts-envelope")).toHaveCount(24);
  expect(await page.locator(".ts-seg").count()).toBeGreaterThan(24);
  await expect(page.locator(".chart-card .card-sub")).toContainText("Hourly buckets");

  // Legend toggles hide and restore the requests envelope and the verified stack.
  const legend = page.locator(".chart-legend");
  await legend.locator(".legend-toggle", { hasText: "Requests" }).click();
  await expect(page.locator(".ts-envelope")).toHaveCount(0);
  await legend.locator(".legend-toggle", { hasText: "Requests" }).click();
  await expect(page.locator(".ts-envelope")).toHaveCount(24);
  await expect(page.locator(".ts-seg").first()).toHaveAttribute("fill", "var(--chart-verified)");
  await legend.locator(".legend-toggle", { hasText: "Verified" }).click();
  await expect(page.locator(".ts-seg").first()).not.toHaveAttribute("fill", "var(--chart-verified)");
  await legend.locator(".legend-toggle", { hasText: "Verified" }).click();
  await expect(page.locator(".ts-seg").first()).toHaveAttribute("fill", "var(--chart-verified)");

  // Tooltip on hover.
  const box = await chart.boundingBox();
  await page.mouse.move(box!.x + box!.width * 0.5, box!.y + box!.height * 0.5);
  await expect(page.locator(".ts-tip")).toBeVisible();
  await expect(page.locator(".ts-tip")).toContainText("Requests");
  await page.mouse.move(4, 4);

  // Expandable data table mirrors the series.
  await page.locator(".data-disclosure > summary").click();
  const table = page.locator("table[aria-label='Requests over time data table']");
  await expect(table).toBeVisible();
  const rows = table.locator("tbody tr");
  await expect(rows).toHaveCount(24);
  const firstCells = await rows.first().locator("td").allTextContents();
  expect(firstCells.slice(1)).toEqual([
    fmt(data24.series[0].requests),
    fmt(data24.series[0].verified),
    fmt(data24.series[0].failed),
    fmt(data24.series[0].blocked),
    fmt(data24.series[0].rate_limited),
  ]);

  // Challenge type table, risk bands, latency, top actions.
  const typeRows = page.locator("table[aria-label='Challenge types'] tbody tr");
  await expect(typeRows).toHaveCount(data24.challenge_types.length);
  const typeTableText = await page.locator("table[aria-label='Challenge types']").textContent();
  for (const label of ["Issued", "Verified", "Failed", "Avg verify", "p50 completion", "p95 completion"]) expect(typeTableText).toContain(label);
  await expect(page.locator(".band-bars__row")).toHaveCount(data24.risk_bands.length);
  await expect(page.locator(".latency-cell")).toHaveCount(4);
  await expect(page.locator(".rank-row").first()).toContainText("signup");

  // Range switch: 7d → 30d.
  const rangeGroup = page.getByRole("radiogroup", { name: "Time range" });
  const resp7 = page.waitForResponse((r) => r.url().includes("/api/v1/admin/analytics") && r.url().includes("range=7d"));
  await rangeGroup.getByText("7d", { exact: true }).click();
  await resp7;
  const data7 = await apiAnalytics(page, "site_nimbus", "7d");
  await expect(page.locator(".stat-card").first().locator(".stat-card__value")).toHaveText(fmt(data7.totals.requests));
  await expect(page.locator(".chart-card .card-sub")).toContainText("Daily buckets");
  await expect(page.locator(".ts-envelope")).toHaveCount(7);
  await page.locator(".data-disclosure > summary").click();
  await expect(page.locator("table[aria-label='Requests over time data table'] tbody tr")).toHaveCount(7);

  const resp30 = page.waitForResponse((r) => r.url().includes("/api/v1/admin/analytics") && r.url().includes("range=30d"));
  await rangeGroup.getByText("30d", { exact: true }).click();
  await resp30;
  await expect(page.locator(".ts-envelope")).toHaveCount(30);
  await expect(page.locator(".chart-card .card-sub")).toContainText("Daily buckets");

  // Refresh re-fetches the same range.
  const respRefresh = page.waitForResponse((r) => r.url().includes("/api/v1/admin/analytics") && r.url().includes("range=30d"));
  await topAction(page).getByRole("button", { name: "Refresh" }).click();
  await respRefresh;
  await expect(page.locator(".stat-grid")).toBeVisible();
});

test("analytics: switching the global site reloads data and renders null completion times as em dashes", async ({ page }) => {
  await openAnalytics(page);
  const resp = page.waitForResponse((r) => r.url().includes("/api/v1/admin/analytics") && r.url().includes("site_id=site_harbor"));
  await page.locator(".site-picker select").selectOption({ label: "Harbor Docs" });
  await resp;
  const data = await apiAnalytics(page, "site_harbor", "24h");
  await expect(page.locator(".stat-card").first().locator(".stat-card__value")).toHaveText(fmt(data.totals.requests));
  await expect(page.locator(".page-head .lede")).toContainText("Harbor Docs");

  // Mock fixture: Harbor's audio row has no completion times → "—".
  const audioRow = page.locator("table[aria-label='Challenge types'] tbody tr", { hasText: "Audio" });
  await expect(audioRow).toHaveCount(1);
  const cells = await audioRow.locator("td").allTextContents();
  expect(cells).toHaveLength(7);
  expect(cells[5]).toBe("—");
  expect(cells[6]).toBe("—");

  // Keyboard inspection of the chart works too.
  await page.locator(".ts-chart").focus();
  await page.keyboard.press("End");
  await expect(page.locator(".ts-tip")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.locator(".ts-tip")).toBeHidden();
});

test("analytics: shows an empty state for a site with no traffic, with a shortcut to a wider range", async ({ page }) => {
  await loginUI(page);
  const me = await (await page.request.get("/api/v1/admin/me")).json();
  const created = await page.request.post("/api/v1/admin/sites", { headers: { "X-CSRF-Token": me.csrf_token }, data: { name: "Quiet Site" } });
  expect(created.status()).toBe(201);
  const newSite = (await created.json()).site;

  await page.reload();
  await page.goto("/admin/#/analytics");
  await expect(page.locator(".stat-grid")).toBeVisible();

  const resp = page.waitForResponse((r) => r.url().includes(`site_id=${newSite.id}`) && r.url().includes("/analytics"));
  await page.locator(".site-picker select").selectOption({ label: "Quiet Site" });
  await resp;
  await expect(page.locator(".empty__title")).toHaveText("No traffic in the last 24 hours");
  await expect(page.locator(".stat-grid")).toHaveCount(0);
  await expect(page.locator(".empty__body")).toContainText("Quiet Site");

  const resp7 = page.waitForResponse((r) => r.url().includes(`site_id=${newSite.id}`) && r.url().includes("range=7d"));
  await page.getByRole("button", { name: "Try the last 7 days" }).click();
  await resp7;
  await expect(page.locator(".empty__title")).toHaveText("No traffic in the last 7 days");
  await expect(page.getByRole("button", { name: "Try the last 30 days" })).toBeVisible();

  // The same site on Overview shows zero metrics and the empty decisions state.
  await page.locator(".sidebar").getByRole("link", { name: "Overview" }).click();
  await expect(page.locator(".metric").first().locator(".metric__value")).toHaveText("0");
  await expect(page.locator(".decision-list")).toHaveCount(0);
  await expect(page.locator(".empty__title", { hasText: "No risk decisions yet" })).toBeVisible();
});
