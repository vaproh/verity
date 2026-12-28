import { test, expect } from "@playwright/test";

const API = "http://127.0.0.1:8097";
const PASSWORD = "e2e-admin-password";

test("devices: enrolls a device against the real admin API and revokes it", async ({ page }) => {
  await page.goto(`${API}/admin/#/login`);
  await page.getByLabel("Username").fill("admin");
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.locator(".sidebar .nav-link").first()).toBeVisible();
  await page.goto(`${API}/admin/#/devices`);
  await expect(page.getByRole("heading", { name: "Devices", exact: true })).toBeVisible();

  await page.locator("#top-action").getByRole("button", { name: "Enroll device" }).click();
  const dialog = page.getByRole("dialog", { name: "Enroll device" });
  await dialog.getByLabel("Device label").fill("E2E TV");
  await dialog.getByLabel("App host").fill("media.example.com");
  const responsePromise = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/admin/devices"));
  await dialog.getByRole("button", { name: "Enroll device" }).click();
  const res = await responsePromise;
  expect(res.status()).toBe(201);
  const created = (await res.json()).device as { id: string; credential: string };
  expect(created.credential).toMatch(/^https:\/\/media\.example\.com\/d\/vd_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\/$/);

  const credDialog = page.getByRole("dialog", { name: "Device enrolled" });
  await expect(credDialog).toBeVisible();
  await expect(credDialog.locator("[data-device-credential='url']")).toHaveText(created.credential);
  await credDialog.getByRole("button", { name: "Done" }).click();

  const row = page.locator("[data-devices] tbody tr", { hasText: "E2E TV" });
  await expect(row).toContainText("media.example.com");
  await expect(row).toContainText("Active");

  const list = (await (await page.request.get(`${API}/api/v1/admin/devices`)).json()) as { devices: { id: string; credential: string }[] };
  expect(list.devices.some((d) => d.id === created.id && d.credential === created.credential)).toBe(true);

  await row.getByRole("button", { name: /Revoke device/ }).click();
  const confirm = page.getByRole("dialog", { name: "Revoke device" });
  const delPromise = page.waitForResponse((r) => r.request().method() === "DELETE" && r.url().endsWith(`/api/v1/admin/devices/${created.id}`));
  await confirm.getByRole("button", { name: "Revoke device" }).click();
  expect((await delPromise).status()).toBe(200);
  await expect(row).toContainText("Revoked");
});
