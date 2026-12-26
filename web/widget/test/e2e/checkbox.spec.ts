import { test, expect } from "@playwright/test";
import { activeInShadow, expectA11y, mount, openHarness, shot, widget } from "./utils";

test.beforeEach(async ({ page }) => {
  page.on("pageerror", (e) => console.log("[pageerror]", e.message));
});

test("checkbox mode: click I'm not a bot → passive success without popup", async ({ page }) => {
  const challengeCalls: string[] = [];
  page.on("request", (r) => {
    if (r.method() === "POST" && r.url().endsWith("/api/v1/challenges")) challengeCalls.push(r.url());
  });
  await openHarness(page);
  await mount(page, "pub_passive", { verificationMode: "checkbox" });
  const w = widget(page);
  await expect(w.locator(".v-title")).toHaveText("Verify you are human");
  const box = w.locator("[data-act=start]");
  await expect(box).toHaveAttribute("role", "checkbox");
  await expect(box).toHaveAttribute("aria-checked", "false");
  await expect(box).toContainText("I'm not a bot");
  await expect(w.locator(".v-overlay")).toHaveCount(0);
  await page.waitForTimeout(150);
  expect(challengeCalls, "no challenge request before the click").toEqual([]);
  await expectA11y(page, "checkbox idle");
  await shot(page, "10-checkbox-idle");

  await box.click();
  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expect(w.locator(".v-overlay")).toHaveCount(0);
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);
  expect(challengeCalls.length).toBe(1);
});

test("checkbox mode: image challenge opens in a popup, closes back to idle, solves in popup", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_image", { verificationMode: "checkbox", theme: "light" });
  const w = widget(page);
  await w.locator("[data-act=start]").click();
  const dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await expect(dialog).toHaveAttribute("role", "dialog");
  await expect(dialog).toHaveAttribute("aria-modal", "true");
  await expect(dialog.locator(".v-prompt")).toHaveText("Select all images with animals");
  const tiles = dialog.locator(".v-tile");
  await expect(tiles).toHaveCount(9);
  await expect(w.locator(".v-title")).toHaveText("Checking your browser");
  expect(await activeInShadow(page)).toContain("BUTTON.v-tile");
  await expectA11y(page, "image popup light");
  await shot(page, "11-image-popup-light");

  // Close returns to the unchecked checkbox.
  await dialog.locator("[data-act=close-popup]").click();
  await expect(dialog).toHaveCount(0);
  await expect(w.locator("[data-act=start]")).toHaveAttribute("aria-checked", "false");
  expect(await activeInShadow(page)).toContain("BUTTON.v-turnstile");

  // Start again and solve inside the popup.
  await w.locator("[data-act=start]").click();
  await expect(dialog).toBeVisible();
  for (const i of [0, 2, 5]) await dialog.locator(".v-tile").nth(i).click();
  await dialog.locator("[data-act=verify]").click();
  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expect(w.locator(".v-overlay")).toHaveCount(0);
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);
});

test("checkbox mode: arithmetic, text, audio and pow open in popups too", async ({ page }) => {
  await openHarness(page);

  // Arithmetic
  await mount(page, "pub_arith", { verificationMode: "checkbox", theme: "light" });
  let w = widget(page);
  await w.locator("[data-act=start]").click();
  let dialog = w.locator(".v-dialog");
  await expect(dialog.locator(".v-prompt")).toHaveText("What is 47 + 28?");
  await expect(w.locator(".v-body .v-prompt")).toHaveCount(0);
  await page.keyboard.type("75");
  await page.keyboard.press("Enter");
  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);

  // Text
  await openHarness(page);
  await mount(page, "pub_text", { verificationMode: "checkbox", theme: "light" });
  w = widget(page);
  await w.locator("[data-act=start]").click();
  dialog = w.locator(".v-dialog");
  await expect(dialog.locator(".v-prompt")).toHaveText("Enter the characters shown");
  await expect(dialog.locator("img.v-textimg")).toBeVisible();
  await expectA11y(page, "text popup");
  await dialog.locator("[data-act=close-popup]").click();
  await expect(dialog).toHaveCount(0);

  // Audio
  await openHarness(page);
  await mount(page, "pub_audio", { verificationMode: "checkbox", theme: "light" });
  w = widget(page);
  await w.locator("[data-act=start]").click();
  dialog = w.locator(".v-dialog");
  await expect(dialog.locator(".v-prompt")).toHaveText("Listen and enter the digits");
  await expect(dialog.locator("[data-act=audio-play]")).toBeVisible();
  await expectA11y(page, "audio popup");
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  await expect(w.locator("[data-act=start]")).toHaveAttribute("aria-checked", "false");

  // Proof of work (real worker, delayed so the transient checking popup is observable)
  await openHarness(page);
  await page.evaluate(() => {
    const w = window as any;
    const Orig = w.Worker;
    w.Worker = class {
      onmessage: any = null;
      onerror: any = null;
      inner: any;
      constructor(...args: any[]) {
        this.inner = new Orig(...args);
        this.inner.onmessage = (e: any) => this.onmessage && this.onmessage(e);
        this.inner.onerror = (e: any) => this.onerror && this.onerror(e);
      }
      postMessage(msg: any) {
        setTimeout(() => this.inner.postMessage(msg), 800);
      }
      terminate() {
        this.inner.terminate();
      }
    };
  });
  await mount(page, "pub_pow", { verificationMode: "checkbox", theme: "light" });
  w = widget(page);
  await w.locator("[data-act=start]").click();
  dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await expect(dialog.locator(".v-dialog__title")).toHaveText("Checking your browser");
  await expect(dialog.locator(".v-pow")).toBeVisible();
  await expect(w.locator(".v-title")).toHaveText("Checking your browser");
  await expect(w.locator(".v-title")).toHaveText("Verified", { timeout: 15000 });
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);
});
