import { expect, type APIRequestContext, type Page } from "@playwright/test";

export const ADMIN_USER = "admin";
export const ADMIN_PASS = "verity-admin-123";

/** Reset the mock server to its seeded state. */
export async function resetMock(request: APIRequestContext, opts: { empty?: boolean } = {}): Promise<void> {
  const res = await request.post(`/__mock/reset${opts.empty ? "?empty=1" : ""}`);
  expect(res.ok()).toBeTruthy();
}

export async function loginUI(page: Page, username = ADMIN_USER, password = ADMIN_PASS): Promise<void> {
  await page.goto("/admin/#/login");
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.locator(".sidebar .nav-link").first()).toBeVisible();
}

/** Log in through the API in the page context (cookie is set on the browser context). */
export async function loginAPI(page: Page, username = ADMIN_USER, password = ADMIN_PASS): Promise<string> {
  const res = await page.request.post("/api/v1/admin/login", { data: { username, password } });
  expect(res.status()).toBe(200);
  const body = (await res.json()) as { csrf_token: string };
  return body.csrf_token;
}

export async function loginAndOpen(page: Page, hash: string, username = ADMIN_USER, password = ADMIN_PASS): Promise<void> {
  await loginUI(page, username, password);
  await page.goto(`/admin/${hash}`);
  await expect(page.locator(".page-head")).toBeVisible();
}

/** Top-bar contextual action button. */
export function topAction(page: Page): ReturnType<Page["locator"]> {
  return page.locator("#top-action");
}

/** A tiny valid 8×8 solid indigo PNG for upload tests. */
export const TINY_PNG = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAgAAAAICAYAAADED76LAAAAEklEQVR4nGPwd3v6Hx9mGBkKAEjnnkErZ7XOAAAAAElFTkSuQmCC", "base64");

/** Log in via API, enable the sign-in challenge, then sign out. */
export async function enableLoginChallenge(page: Page): Promise<void> {
  const csrf = await loginAPI(page);
  const res = await page.request.post("/api/v1/admin/security/login-challenge", {
    data: { enabled: true },
    headers: { "X-CSRF-Token": csrf },
  });
  expect(res.ok()).toBeTruthy();
  const out = await page.request.post("/api/v1/admin/logout", { headers: { "X-CSRF-Token": csrf } });
  expect(out.ok()).toBeTruthy();
}
