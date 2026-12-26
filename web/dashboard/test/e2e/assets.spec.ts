import { test, expect } from "@playwright/test";
import { TINY_PNG, loginUI, resetMock, topAction } from "./helpers";

test.beforeEach(async ({ request }) => {
  await resetMock(request);
});

async function openAssets(page: import("@playwright/test").Page): Promise<void> {
  await loginUI(page);
  await page.goto("/admin/#/assets");
  await expect(page.locator(".asset-card").first()).toBeVisible();
}

test("assets: stats, pagination, scope/category filters, search and empty filter state", async ({ page }) => {
  await openAssets(page);
  const stats = page.locator(".asset-stat");
  await expect(stats.nth(0)).toContainText("Built-in library");
  await expect(stats.nth(0).locator(".asset-stat__value")).toContainText("154");
  await expect(stats.nth(1).locator(".asset-stat__value")).toContainText("0");
  await expect(stats.nth(2)).toContainText("/ 500");
  await expect(stats.nth(2)).toContainText("0.0% of the per-site limit used");

  await expect(page.locator(".asset-card")).toHaveCount(60);
  await expect(page.locator(".asset-count")).toHaveText("60 shown · 60 of 154 loaded");
  const firstCard = page.locator(".asset-card").first();
  await expect(firstCard.locator(".asset-thumb__badge--lock")).toBeVisible();
  await expect(firstCard).toContainText("Fox");
  await expect(firstCard).toContainText("animals");
  await expect(firstCard.locator("img")).toHaveAttribute("src", /\/api\/v1\/assets\/ast_bi_ani_01\/image$/);
  await expect(firstCard.locator(".asset-thumb__delete")).toHaveCount(0);

  // Pagination.
  const secondPage = page.waitForResponse((r) => r.url().includes("/api/v1/admin/assets") && r.url().includes("offset=60"));
  await page.getByRole("button", { name: /Load more \(94 remaining\)/ }).click();
  await secondPage;
  await expect(page.locator(".asset-card")).toHaveCount(120);
  await expect(page.locator(".asset-count")).toHaveText("120 shown · 120 of 154 loaded");

  // Scope: site uploads is empty for a fresh site.
  await page.getByRole("radiogroup", { name: "Asset scope" }).getByText("Site uploads", { exact: true }).click();
  await expect(page.locator(".empty__title")).toHaveText("No uploads for this site yet");
  await page.getByRole("radiogroup", { name: "Asset scope" }).getByText("All", { exact: true }).click();
  await expect(page.locator(".asset-card").first()).toBeVisible();

  // Category filter.
  await page.locator(".filter-chip", { hasText: "Animals" }).click();
  await expect(page.locator(".asset-count")).toContainText("filtered");
  await expect(page.locator(".asset-count")).toContainText("22");
  const tags = await page.locator(".asset-card .asset-tags").allTextContents();
  expect(tags.length).toBeGreaterThan(0);
  for (const t of tags) expect(t).toContain("animals");

  // Debounced search narrows the server results.
  await page.getByLabel("Asset scope").getByText("All", { exact: true }).click();
  const search = page.getByPlaceholder("Search label, pack or category…");
  const searched = page.waitForResponse((r) => r.url().includes("/api/v1/admin/assets") && r.url().includes("q=Fox"));
  await search.fill("Fox");
  await searched;
  await expect(page.locator(".asset-card")).toHaveCount(1);
  await expect(page.locator(".asset-card")).toContainText("Fox");
  await page.getByRole("button", { name: "Clear search" }).click();
  await expect(page.locator(".asset-card").first()).toBeVisible();

  // "Custom" has no matches yet, and the empty state clears the filters.
  await page.locator(".filter-chip", { hasText: "Custom" }).click();
  await expect(page.locator(".empty__title")).toHaveText("No assets match these filters");
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page.locator(".asset-card").first()).toBeVisible();
  await expect(page.locator(".filter-chip", { hasText: "All" })).toHaveAttribute("aria-pressed", "true");
});

test("assets: uploads a PNG via multipart, shows it under site uploads, and deletes it", async ({ page }) => {
  await openAssets(page);
  await topAction(page).getByRole("button", { name: "Upload" }).click();
  const dialog = page.getByRole("dialog", { name: "Upload assets" });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByLabel("Site")).toHaveValue("site_nimbus");
  await dialog.getByLabel("Category").selectOption("objects");
  await dialog.getByLabel("Pack name").fill("qa-pack");
  await dialog.getByLabel("Label").fill("Test upload");
  await dialog.locator('input[type="file"]').setInputFiles({ name: "pixel.png", mimeType: "image/png", buffer: TINY_PNG });
  await expect(dialog.locator(".file-chip")).toContainText("pixel.png");
  await expect(dialog.locator(".file-chip")).toContainText("75 B");

  const post = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/admin/assets"));
  await dialog.getByRole("button", { name: "Upload asset" }).click();
  const res = await post;
  expect(res.status()).toBe(201);
  await expect(dialog.locator(".callout--ok")).toContainText("Imported 1 asset");
  await expect(dialog.locator(".upload-result__stats")).toContainText("1 imported");
  await expect(dialog.locator(".upload-result__stats")).toContainText("0 skipped");
  await expect(page.locator(".toast").last()).toContainText("Imported 1 asset.");
  // The file chip is cleared for the next upload.
  await expect(dialog.locator(".file-chip")).toHaveCount(0);
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();

  // Stats refresh in the background.
  await expect(page.locator(".asset-stat").nth(1).locator(".asset-stat__value")).toContainText("1");
  await expect(page.locator(".asset-stat").nth(2).locator(".asset-stat__value")).toHaveText(/^1\s*\/\s*500$/);

  // The upload appears under "Site uploads" with a working thumbnail.
  await page.getByRole("radiogroup", { name: "Asset scope" }).getByText("Site uploads", { exact: true }).click();
  const card = page.locator(".asset-card");
  await expect(card).toHaveCount(1);
  await expect(card).toContainText("Test upload");
  await expect(card).toContainText("objects");
  await expect(card).toContainText("Upload");
  await expect(card.locator(".asset-meta")).toContainText("8×8 · 75 B · qa-pack");
  const img = card.locator("img");
  await expect(img).toHaveAttribute("src", /\/api\/v1\/assets\/ast_[0-9a-f]{16}\/image$/);
  await expect.poll(async () => img.evaluate((el: HTMLImageElement) => el.complete && el.naturalWidth)).toBe(8);

  // Delete requires confirmation.
  await card.locator(".asset-thumb__delete").click();
  const confirm = page.getByRole("dialog", { name: "Delete uploaded asset" });
  await expect(confirm).toContainText("Test upload");
  await expect(confirm).toContainText("Nimbus Store");
  const del = page.waitForResponse((r) => r.request().method() === "DELETE" && r.url().includes("/api/v1/admin/assets/ast_"));
  await confirm.getByRole("button", { name: "Delete asset" }).click();
  expect((await del).status()).toBe(204);
  await expect(confirm).toBeHidden();
  await expect(page.locator(".toast").last()).toContainText("Asset deleted.");
  await expect(page.locator(".empty__title")).toHaveText("No uploads for this site yet");
  await expect(page.locator(".asset-stat").nth(1).locator(".asset-stat__value")).toContainText("0");

  // API confirms the upload is gone.
  const list = await (await page.request.get("/api/v1/admin/assets?site_id=site_nimbus&scope=site")).json();
  expect(list.total).toBe(0);
});

test("assets: rejected files, oversized files and duplicates produce clear messages", async ({ page }) => {
  await openAssets(page);
  await topAction(page).getByRole("button", { name: "Upload" }).click();
  const dialog = page.getByRole("dialog", { name: "Upload assets" });
  const fileInput = dialog.locator('input[type="file"]');

  // Client-side size guard (no request sent).
  await fileInput.setInputFiles({ name: "huge.png", mimeType: "image/png", buffer: Buffer.alloc(21 * 1024 * 1024) });
  await expect(dialog.locator(".callout--danger")).toContainText("That file is too large");
  await expect(dialog.locator(".callout--danger")).toContainText("20 MB");

  // Server-side content sniffing rejects SVG (415 → friendly copy).
  await fileInput.setInputFiles({ name: "logo.svg", mimeType: "image/svg+xml", buffer: Buffer.from("<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>") });
  await expect(dialog.locator(".callout--danger")).toHaveCount(0);
  const rejected = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/admin/assets"));
  await dialog.getByRole("button", { name: "Upload asset" }).click();
  expect((await rejected).status()).toBe(415);
  await expect(dialog.locator(".callout--danger")).toContainText("Upload failed");
  await expect(dialog.locator(".callout--danger")).toContainText("That file type isn’t supported. Upload a PNG, JPEG or WebP image, or a ZIP archive of images.");
  await expect(dialog).toBeVisible();

  // A ZIP is accepted by the mock but reported as not imported.
  await fileInput.setInputFiles({ name: "pack.zip", mimeType: "application/zip", buffer: Buffer.from([0x50, 0x4b, 0x03, 0x04, 1, 2, 3, 4]) });
  await dialog.getByRole("button", { name: "Upload asset" }).click();
  await expect(dialog.locator(".callout--danger", { hasText: "Nothing was imported" })).toContainText("ZIP archives are not imported by the mock server");

  // Upload a valid PNG, then the same PNG again: it is skipped as a duplicate.
  await fileInput.setInputFiles({ name: "pixel.png", mimeType: "image/png", buffer: TINY_PNG });
  const first = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/admin/assets"));
  await dialog.getByRole("button", { name: /Upload asset|Upload more/ }).click();
  expect((await first).status()).toBe(201);
  await expect(dialog.locator(".callout--ok")).toContainText("Imported 1 asset");

  await fileInput.setInputFiles({ name: "pixel-again.png", mimeType: "image/png", buffer: TINY_PNG });
  const second = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/admin/assets"));
  await dialog.getByRole("button", { name: "Upload more" }).click();
  const secondRes = await second;
  expect(secondRes.status()).toBe(200);
  await expect(dialog.locator(".callout--danger", { hasText: "Nothing was imported" })).toContainText("1 skipped");
});
