import { test, expect } from "@playwright/test";
import { loginUI, resetMock, topAction } from "./helpers";

test.beforeEach(async ({ request }) => {
  await resetMock(request);
});

test("shows the active public key, key history and copyable integration snippets", async ({ page }) => {
  await loginUI(page);
  await page.goto("/admin/#/keys");
  await expect(page.locator("[data-public-key]")).toHaveText("pub_nm7Qk3xR2vL9pA4tYw8s");
  await expect(page.locator(".key-hero")).toContainText("Active");
  await expect(page.locator(".key-hero")).toContainText("Secret key stored as a SHA3-512 hash only");

  const rows = page.locator("table[aria-label='Key history'] tbody tr");
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0)).toContainText("pub_nm7Qk3xR2vL9pA4tYw8s");
  await expect(rows.nth(0)).toContainText("Active");
  await expect(rows.nth(1)).toContainText("pub_nm2Hd5cJ8rT1mW6qZ0vB");
  await expect(rows.nth(1)).toContainText("Revoked");

  // Snippet tabs.
  const tabs = page.getByRole("tablist", { name: "Integration snippets" });
  await expect(tabs.getByRole("tab")).toHaveCount(6);
  await expect(tabs.getByRole("tab", { name: "HTML" })).toHaveAttribute("aria-selected", "true");
  const panel = page.locator(".snippet-panel__body");
  await expect(panel).toContainText('<script src="http://localhost:4173/widget.js" defer></script>');
  await expect(panel).toContainText('sitekey: "pub_nm7Qk3xR2vL9pA4tYw8s"');
  await expect(panel).toContainText('action: "signup"');

  await tabs.getByRole("tab", { name: "React" }).click();
  await expect(tabs.getByRole("tab", { name: "React" })).toHaveAttribute("aria-selected", "true");
  await expect(panel).toContainText('import { VerityCaptcha } from "./VerityCaptcha"');
  await expect(panel).toContainText("onExpired=");
  await expect(panel).toContainText("pub_nm7Qk3xR2vL9pA4tYw8s");

  await tabs.getByRole("tab", { name: "Vue" }).click();
  await expect(panel).toContainText('from "./VerityCaptcha.vue"');
  await expect(panel).toContainText("@expired=");
  await tabs.getByRole("tab", { name: "Svelte" }).click();
  await expect(panel).toContainText('from "./VerityCaptcha.svelte"');

  // Arrow-key navigation between tabs.
  await page.keyboard.press("ArrowRight");
  await expect(tabs.getByRole("tab", { name: "Verify (Go)" })).toHaveAttribute("aria-selected", "true");
  await expect(panel).toContainText("verity.Middleware(cfg");
  await expect(panel).toContainText('ServerURL: "http://localhost:4173"');

  await tabs.getByRole("tab", { name: "Verify (cURL)" }).click();
  await expect(panel).toContainText("http://localhost:4173/api/v1/siteverify");
  await expect(panel).toContainText("vsk_");

  const snippetCopy = panel.locator(".code-card__actions .copy-btn");
  await snippetCopy.click();
  await expect(snippetCopy).toContainText("Copied");
  await expect(snippetCopy).toHaveAttribute("data-copied", "true");
});

test("rotates keys after confirmation and shows the new secret exactly once", async ({ page }) => {
  await loginUI(page);
  await page.goto("/admin/#/keys");
  const oldKey = await page.locator("[data-public-key]").textContent();
  expect(oldKey).toBe("pub_nm7Qk3xR2vL9pA4tYw8s");

  await topAction(page).getByRole("button", { name: "Rotate keys" }).click();
  const confirm = page.getByRole("dialog", { name: "Rotate keys" });
  await expect(confirm).toContainText("revoked immediately");
  await confirm.locator("[data-confirm]").click();

  const issued = page.getByRole("dialog", { name: "New keys issued" });
  await expect(issued).toBeVisible();
  const secret = await issued.locator("[data-secret]").textContent();
  expect(secret).toMatch(/^vsk_[A-Za-z0-9_-]{24,}$/);
  await expect(issued).toContainText("Store this now — it won’t be shown again");
  const newKeyMatch = await issued.locator(".kv__v code").textContent();
  expect(newKeyMatch).toMatch(/^pub_/);
  expect(newKeyMatch).not.toBe(oldKey);

  const copySecret = issued.locator(".secret-block .copy-btn");
  await copySecret.click();
  await expect(copySecret).toContainText("Copied");
  await issued.getByRole("button", { name: "Done" }).click();
  await expect(issued).toBeHidden();

  // Hero + history reflect the rotation.
  await expect(page.locator("[data-public-key]")).toHaveText(newKeyMatch!);
  const rows = page.locator("table[aria-label='Key history'] tbody tr");
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(0)).toContainText(newKeyMatch!);
  await expect(rows.nth(0)).toContainText("Active");
  await expect(rows.nth(1)).toContainText("Revoked");
  await expect(rows.nth(2)).toContainText("pub_nm2Hd5cJ8rT1mW6qZ0vB");
  await expect(rows.nth(2)).toContainText("Revoked");

  // The embed snippet uses the new public key; a reload never reveals the secret.
  await page.reload();
  await expect(page.locator("[data-public-key]")).toHaveText(newKeyMatch!);
  await expect(page.locator(".snippet-panel__body")).toContainText(`sitekey: "${newKeyMatch}"`);
  await expect(page.locator("[data-secret]")).toHaveCount(0);
  expect(await page.content()).not.toContain(secret!);

  // API agrees: only the new key is active.
  const keysRes = await page.request.get("/api/v1/admin/sites/site_nimbus/keys");
  const keys = (await keysRes.json()).keys as { public_key: string; revoked_at: string | null }[];
  expect(keys.filter((k) => k.revoked_at === null).map((k) => k.public_key)).toEqual([newKeyMatch]);
});

test("site-scoped pages show a helpful empty state when no site exists", async ({ page, request }) => {
  await resetMock(request, { empty: true });
  await loginUI(page);
  for (const [hash, label] of [
    ["#/keys", "API keys"],
    ["#/challenges", "Challenges"],
    ["#/appearance", "Appearance"],
    ["#/intelligence", "Browser intelligence"],
  ] as const) {
    await page.goto(`/admin/${hash}`);
    await expect(page.getByRole("heading", { name: label, level: 1 })).toBeVisible();
    await expect(page.locator(".empty__title", { hasText: "Create a site to get started" })).toBeVisible();
    await expect(page.locator(".save-bar")).toHaveCount(0);
  }
  await page.locator(".empty").getByRole("button", { name: "Go to sites" }).click();
  await expect(page).toHaveURL(/#\/sites$/);
  await expect(page.locator(".empty__title", { hasText: "No sites yet" })).toBeVisible();
});
