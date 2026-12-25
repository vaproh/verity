import { test, expect } from "@playwright/test";
import { expectA11y, mount, openHarness, state, widget } from "./utils";

test("axe: passive success state", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_passive", { theme: "light" });
  await expect(widget(page).locator(".v-title")).toHaveText("Verified");
  await expectA11y(page, "passive success");
});

test("axe: arithmetic challenge, wrong-answer alert, verifying/success", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_arith", { theme: "light" });
  const w = widget(page);
  await expect(w.locator(".v-prompt")).toHaveText("What is 47 + 28?");
  await expectA11y(page, "arithmetic challenge");

  await page.keyboard.type("70");
  await page.keyboard.press("Enter");
  await expect(w.locator(".v-err")).toBeVisible();
  await expectA11y(page, "arithmetic wrong answer");

  await page.keyboard.press("Control+a");
  await page.keyboard.type("75");
  await page.keyboard.press("Enter");
  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expectA11y(page, "arithmetic success");
});

test("axe: image challenge unselected and selected", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_image", { theme: "light" });
  const w = widget(page);
  await expect(w.locator(".v-prompt")).toHaveText("Select all images with animals");
  await expectA11y(page, "image unselected");
  await w.locator(".v-tile").nth(0).click();
  await w.locator(".v-tile").nth(2).click();
  await expect(w.locator(".v-tile").nth(0)).toHaveAttribute("aria-pressed", "true");
  await expectA11y(page, "image selected");
});

test("axe: text challenge", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_text", { theme: "light" });
  await expect(widget(page).locator(".v-prompt")).toHaveText("Enter the characters shown");
  await expect(widget(page).locator("img.v-textimg")).toBeVisible();
  await expectA11y(page, "text challenge");
});

test("axe: audio challenge", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_audio", { theme: "light" });
  await expect(widget(page).locator(".v-prompt")).toHaveText("Listen and enter the digits");
  await expectA11y(page, "audio challenge");
});

test("axe: pow checking state", async ({ page }) => {
  await openHarness(page);
  await page.evaluate(() => {
    (window as any).Worker = class {
      onmessage: any = null;
      onerror: any = null;
      postMessage() {}
      terminate() {}
    };
  });
  await mount(page, "pub_pow", { theme: "light" });
  await expect(widget(page).locator(".v-title")).toHaveText("Checking your browser");
  await expectA11y(page, "pow checking");
});

test("axe: expired state", async ({ page }) => {
  await openHarness(page);
  await page.emulateMedia({ colorScheme: "light" });
  await mount(page, "pub_expired");
  const w = widget(page);
  await expect(w.locator(".v-title")).toHaveText("Challenge expired", { timeout: 4500 });
  await expectA11y(page, "expired");
  await w.locator("[data-act=new]").click();
  await expect(w.locator(".v-prompt")).toHaveText("What is 47 + 28?", { timeout: 2500 });
});

test("axe: rate limited error with disabled Retry", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_risk", { theme: "light" });
  const w = widget(page);
  await expect(w.locator(".v-msg")).toHaveText("Verification temporarily unavailable");
  await expect(w.locator("[data-act=error-retry]")).toBeDisabled();
  await expectA11y(page, "rate limited error");
});

test("axe: dark theme challenge (auto, prefers-color-scheme dark)", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await openHarness(page);
  await mount(page, "pub_arith", { theme: "auto" });
  const w = widget(page);
  await expect(w.locator(".v-root")).toHaveAttribute("data-theme", "dark");
  await expect(w.locator(".v-prompt")).toHaveText("What is 47 + 28?");
  await expectA11y(page, "dark arithmetic challenge");
  await w.locator("input.v-input").fill("70");
  await w.locator("input.v-input").press("Enter");
  await expect(w.locator(".v-err")).toBeVisible();
  await expectA11y(page, "dark arithmetic wrong answer");
});

test("axe: dark theme image and passive success", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await openHarness(page);
  await mount(page, "pub_image", { theme: "dark" });
  const w = widget(page);
  await expect(w.locator(".v-prompt")).toBeVisible();
  await w.locator(".v-tile").nth(1).click();
  await expectA11y(page, "dark image selected");

  await openHarness(page);
  await mount(page, "pub_passive", { theme: "dark" });
  await expect(widget(page).locator(".v-title")).toHaveText("Verified");
  await expectA11y(page, "dark passive success");
});

test("axe: compact and expanded sizes", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "light" });
  await openHarness(page);
  await mount(page, "pub_arith", { size: "compact", theme: "light" });
  await expect(widget(page).locator(".v-prompt")).toHaveText("What is 47 + 28?");
  await expectA11y(page, "compact arithmetic");

  await openHarness(page);
  await mount(page, "pub_arith", { size: "expanded", theme: "light" });
  await expect(widget(page).locator(".v-hint")).toBeVisible();
  await expectA11y(page, "expanded arithmetic");
});

test("axe: logo/background header and Hindi locale", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_logo", { theme: "light" });
  await expect(widget(page).locator("img.v-logo")).toBeVisible();
  await expect(widget(page).locator(".v-prompt")).toHaveText("What is 47 + 28?");
  await expectA11y(page, "logo header");

  await openHarness(page);
  await mount(page, "pub_hi", { theme: "light" });
  await expect(widget(page).locator(".v-title")).toHaveText("चुनौती हल करें");
  await expectA11y(page, "hindi arithmetic");
});

test("axe: custom page/primary colors still pass contrast with computed on-primary", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_arith", { theme: "light" });
  const w = widget(page);
  await expect(w.locator(".v-prompt")).toBeVisible();
  // default server primary #6366f1 with computed black button text
  await w.locator("input.v-input").fill("1");
  const colors = await w.locator("[data-act=verify]").evaluate((el) => {
    const cs = getComputedStyle(el);
    return { bg: cs.backgroundColor, fg: cs.color };
  });
  expect(colors.bg).toBe("rgb(99, 102, 241)");
  expect(colors.fg).toBe("rgb(0, 0, 0)");
  await expectA11y(page, "server default primary contrast");
});
