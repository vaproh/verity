import { test, expect, Page } from "@playwright/test";
import { activeInShadow, expectA11y, mount, openHarness, widget } from "./utils";

type Loc = ReturnType<Page["locator"]>;

function captureVerify(page: Page): any[] {
  const bodies: any[] = [];
  page.on("request", (r) => {
    if (r.method() === "POST" && /\/api\/v1\/challenges\/[^/]+\/verify$/.test(r.url())) {
      try {
        bodies.push(r.postDataJSON());
      } catch {
        /* ignore */
      }
    }
  });
  return bodies;
}

async function settle(loc: Loc): Promise<void> {
  await loc.evaluate(async (el) => {
    const anims = (el as HTMLElement).getAnimations ? (el as HTMLElement).getAnimations() : [];
    await Promise.all(anims.map((a) => a.finished.catch(() => {})));
  });
}

async function waitImg(page: Page, dialog: Loc): Promise<void> {
  await expect
    .poll(() => dialog.locator(".v-cog-img").evaluate((el: HTMLImageElement) => el.complete && el.naturalWidth > 0))
    .toBe(true);
}

test.beforeEach(async ({ page }) => {
  page.on("pageerror", (e) => console.log("[pageerror]", e.message));
});

test("checkbox popup: cognitive hidden_clicks clicks image, collects markers, submits normalized steps", async ({ page }) => {
  const bodies = captureVerify(page);
  await openHarness(page);
  await mount(page, "pub_cognitive", { verificationMode: "checkbox", theme: "light" });
  const w = widget(page);
  await w.locator("[data-act=start]").click();
  const dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await expect(dialog.locator(".v-prompt")).toHaveText("Click the hidden targets");
  await expect(dialog.locator(".v-cog-step")).toHaveCount(0);
  await expect(dialog.locator("[data-act=audio]")).toBeVisible();
  await expect(dialog.locator(".v-cog-stage")).toHaveAttribute("tabindex", "0");
  expect(await activeInShadow(page)).toContain("DIV.v-cog-stage");
  await waitImg(page, dialog);
  const verify = dialog.locator("[data-act=verify]");
  await expect(verify).toBeDisabled();

  const stage = dialog.locator(".v-cog-stage");
  const box = (await stage.boundingBox())!;
  expect(box.width).toBeGreaterThan(80);
  await stage.click({ position: { x: box.width * 0.25, y: box.height * 0.5 } });
  await expect(dialog.locator(".v-cog-pin")).toHaveCount(1);
  await expect(dialog.locator(".v-cog-pin").first()).toHaveText("1");
  await expect(verify).toBeEnabled();
  await stage.click({ position: { x: box.width * 0.7, y: box.height * 0.4 } });
  await expect(dialog.locator(".v-cog-pin")).toHaveCount(2);
  await expect(dialog.locator(".v-cog-pin").nth(1)).toHaveText("2");
  await expect(dialog.locator("[data-act=cog-clear]")).toBeVisible();
  await expect(dialog).toBeVisible();

  await verify.click();
  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);
  expect(bodies).toHaveLength(1);
  const steps = bodies[0].answer.steps;
  expect(steps).toHaveLength(1);
  expect(steps[0].points).toHaveLength(2);
  expect(steps[0].points[0][0]).toBeCloseTo(0.25, 1);
  expect(steps[0].points[0][1]).toBeCloseTo(0.5, 1);
  expect(steps[0].points[1][0]).toBeCloseTo(0.7, 1);
  expect(steps[0].points[1][1]).toBeCloseTo(0.4, 1);
});

test("checkbox popup: cognitive rotate_match slider rotates subject and submits angle", async ({ page }) => {
  const bodies = captureVerify(page);
  await openHarness(page);
  await mount(page, "pub_cognitive_rotate", { verificationMode: "checkbox", theme: "light" });
  const w = widget(page);
  await w.locator("[data-act=start]").click();
  const dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await expect(dialog.locator(".v-prompt")).toHaveText("Rotate the image to match the reference");
  await expect(dialog.locator(".v-cog-ref")).toHaveAttribute("alt", "Reference image");
  const subject = dialog.locator(".v-cog-subject");
  await expect(subject).toHaveAttribute("alt", "Image to rotate");
  const slider = dialog.locator(".v-cog-slider");
  await expect(slider).toHaveAttribute("type", "range");
  await expect(slider).toHaveAttribute("min", "0");
  await expect(slider).toHaveAttribute("max", "359");
  await expect(slider).toHaveAttribute("step", "1");
  await expect(slider).toHaveAttribute("aria-label", "Rotation angle");
  await expect(slider).toHaveValue("0");
  expect(await activeInShadow(page)).toContain("INPUT.v-cog-slider");
  const verify = dialog.locator("[data-act=verify]");
  await expect(verify).toBeEnabled();
  await expect.poll(() => subject.evaluate((el) => (el as HTMLElement).style.transform)).toBe("rotate(0deg)");

  await slider.fill("90");
  await expect.poll(() => subject.evaluate((el) => (el as HTMLElement).style.transform)).toBe("rotate(90deg)");
  await expect(dialog.locator("[data-cog-deg]")).toHaveText("90°");
  const matrix = await subject.evaluate((el) => getComputedStyle(el).transform);
  expect(matrix).toContain("matrix(");
  expect(matrix).not.toContain("matrix(1, 0, 0, 1");

  await verify.click();
  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);
  expect(bodies).toHaveLength(1);
  expect(bodies[0].answer).toEqual({ steps: [{ angle: 90 }] });
});

test("checkbox popup: cognitive two-step chain advances with Next and submits both steps", async ({ page }) => {
  const bodies = captureVerify(page);
  await openHarness(page);
  await mount(page, "pub_cognitive_chain", { verificationMode: "checkbox", theme: "light" });
  const w = widget(page);
  await w.locator("[data-act=start]").click();
  const dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await expect(dialog.locator(".v-cog-step")).toHaveText("Step 1 of 2");
  await expect(dialog.locator(".v-prompt")).toHaveText("Trace the path");
  await expect(dialog.locator("[data-act=verify]")).toHaveCount(0);
  const next = dialog.locator("[data-act=cog-next]");
  await expect(next).toHaveText("Next");
  await expect(next).toBeDisabled();
  await waitImg(page, dialog);
  const stage = dialog.locator(".v-cog-stage");
  const box = (await stage.boundingBox())!;
  await stage.click({ position: { x: box.width * 0.5, y: box.height * 0.5 } });
  await expect(dialog.locator(".v-cog-pin")).toHaveCount(1);
  await expect(next).toBeEnabled();
  await next.click();

  const dialog2 = w.locator(".v-dialog");
  await expect(dialog2.locator(".v-cog-step")).toHaveText("Step 2 of 2");
  await expect(dialog2.locator(".v-prompt")).toHaveText("Rotate to match");
  await expect(dialog2.locator("[data-act=cog-next]")).toHaveCount(0);
  await expect(dialog2.locator(".v-cog-stage")).toHaveCount(0);
  const slider = dialog2.locator(".v-cog-slider");
  await expect(slider).toHaveValue("0");
  const verify = dialog2.locator("[data-act=verify]");
  await expect(verify).toBeEnabled();
  await slider.fill("90");
  await verify.click();

  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);
  expect(bodies).toHaveLength(1);
  const steps = bodies[0].answer.steps;
  expect(steps).toHaveLength(2);
  expect(steps[0].points).toHaveLength(1);
  expect(steps[0].points[0][0]).toBeCloseTo(0.5, 1);
  expect(steps[0].points[0][1]).toBeCloseTo(0.5, 1);
  expect(steps[1]).toEqual({ angle: 90 });
});

test("axe: cognitive click, rotate and dark chain popups have zero violations", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_cognitive", { verificationMode: "checkbox", theme: "light" });
  let w = widget(page);
  await w.locator("[data-act=start]").click();
  let dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await waitImg(page, dialog);
  let stage = dialog.locator(".v-cog-stage");
  let box = (await stage.boundingBox())!;
  await stage.click({ position: { x: box.width * 0.4, y: box.height * 0.5 } });
  await expect(dialog.locator(".v-cog-pin")).toHaveCount(1);
  await expectA11y(page, "cognitive hidden_clicks popup");

  await openHarness(page);
  await mount(page, "pub_cognitive_rotate", { verificationMode: "checkbox", theme: "light" });
  w = widget(page);
  await w.locator("[data-act=start]").click();
  dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await dialog.locator(".v-cog-slider").fill("45");
  await expectA11y(page, "cognitive rotate popup");

  await openHarness(page);
  await mount(page, "pub_cognitive_chain", { verificationMode: "checkbox", theme: "dark" });
  w = widget(page);
  await w.locator("[data-act=start]").click();
  dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await waitImg(page, dialog);
  stage = dialog.locator(".v-cog-stage");
  box = (await stage.boundingBox())!;
  await stage.click({ position: { x: box.width * 0.3, y: box.height * 0.6 } });
  await expect(dialog.locator(".v-cog-pin")).toHaveCount(1);
  await expectA11y(page, "cognitive dark chain popup");
});

test("mobile 280px: cognitive click, rotate and chain popups have no horizontal overflow", async ({ page }) => {
  await page.setViewportSize({ width: 280, height: 720 });
  const overflow = async () =>
    page.evaluate(() => {
      const sr = document.querySelector("#captcha")!.shadowRoot!;
      const root = sr.querySelector(".v-root") as HTMLElement;
      const dialog = sr.querySelector(".v-dialog") as HTMLElement;
      return {
        doc: document.documentElement.scrollWidth,
        win: window.innerWidth,
        dialog: dialog.scrollWidth,
        dialogClient: dialog.clientWidth,
        rootRight: Math.round(root.getBoundingClientRect().right),
      };
    });

  await openHarness(page);
  await mount(page, "pub_cognitive", { verificationMode: "checkbox", theme: "light" });
  let w = widget(page);
  await w.locator("[data-act=start]").click();
  let dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await waitImg(page, dialog);
  let stage = dialog.locator(".v-cog-stage");
  let box = (await stage.boundingBox())!;
  await stage.click({ position: { x: box.width * 0.5, y: box.height * 0.5 } });
  await expect(dialog.locator(".v-cog-pin")).toHaveCount(1);
  let m = await overflow();
  expect(m.doc).toBeLessThanOrEqual(m.win);
  expect(m.dialog).toBeLessThanOrEqual(m.dialogClient);
  expect(m.rootRight).toBeLessThanOrEqual(280);

  await openHarness(page);
  await mount(page, "pub_cognitive_rotate", { verificationMode: "checkbox", theme: "light" });
  w = widget(page);
  await w.locator("[data-act=start]").click();
  dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await dialog.locator(".v-cog-slider").fill("135");
  m = await overflow();
  expect(m.doc).toBeLessThanOrEqual(m.win);
  expect(m.dialog).toBeLessThanOrEqual(m.dialogClient);

  await openHarness(page);
  await mount(page, "pub_cognitive_chain", { verificationMode: "checkbox", theme: "light" });
  w = widget(page);
  await w.locator("[data-act=start]").click();
  dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await waitImg(page, dialog);
  stage = dialog.locator(".v-cog-stage");
  box = (await stage.boundingBox())!;
  await stage.click({ position: { x: box.width * 0.5, y: box.height * 0.5 } });
  await dialog.locator("[data-act=cog-next]").click();
  await expect(dialog.locator(".v-cog-step")).toHaveText("Step 2 of 2");
  await w.locator(".v-dialog .v-cog-slider").fill("180");
  m = await overflow();
  expect(m.doc).toBeLessThanOrEqual(m.win);
  expect(m.dialog).toBeLessThanOrEqual(m.dialogClient);
});

test("checkbox popup: cognitive click_order appends ordered pins, clear resets, submits ordered points", async ({ page }) => {
  const bodies = captureVerify(page);
  await openHarness(page);
  await mount(page, "pub_cognitive_order", { verificationMode: "checkbox", theme: "light" });
  const w = widget(page);
  await w.locator("[data-act=start]").click();
  const dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await expect(dialog.locator(".v-prompt")).toHaveText("Click the targets in order");
  await waitImg(page, dialog);
  const verify = dialog.locator("[data-act=verify]");
  await expect(verify).toBeDisabled();
  const clear = dialog.locator("[data-act=cog-clear]");
  await expect(clear).toBeHidden();
  const stage = dialog.locator(".v-cog-stage");
  const box0 = (await stage.boundingBox())!;
  await stage.click({ position: { x: box0.width * 0.25, y: box0.height * 0.4 } });
  await expect(dialog.locator(".v-cog-pin")).toHaveCount(1);
  await expect(dialog.locator(".v-cog-pin").first()).toHaveText("1");
  await expect(clear).toBeVisible();
  await expect(verify).toBeEnabled();
  const box1 = (await stage.boundingBox())!;
  expect(box1.x).toBeCloseTo(box0.x, 1);
  expect(box1.y).toBeCloseTo(box0.y, 1);
  expect(box1.height).toBeCloseTo(box0.height, 1);
  await stage.click({ position: { x: box1.width * 0.75, y: box1.height * 0.6 } });
  await expect(dialog.locator(".v-cog-pin")).toHaveCount(2);
  await expect(dialog.locator(".v-cog-pin").nth(1)).toHaveText("2");
  await stage.click({ position: { x: box1.width * 0.25, y: box1.height * 0.4 } });
  await expect(dialog.locator(".v-cog-pin")).toHaveCount(3, "clicking again appends rather than toggling");
  await clear.click();
  await expect(dialog.locator(".v-cog-pin")).toHaveCount(0);
  await expect(verify).toBeDisabled();
  await expect(clear).toBeHidden();

  await stage.click({ position: { x: box1.width * 0.25, y: box1.height * 0.4 } });
  await stage.click({ position: { x: box1.width * 0.75, y: box1.height * 0.6 } });
  await expect(dialog.locator(".v-cog-pin")).toHaveCount(2);
  await verify.click();
  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);
  expect(bodies).toHaveLength(1);
  const steps = bodies[0].answer.steps;
  expect(steps).toHaveLength(1);
  expect(steps[0].points).toHaveLength(2);
  expect(steps[0].points[0][0]).toBeCloseTo(0.25, 1);
  expect(steps[0].points[0][1]).toBeCloseTo(0.4, 1);
  expect(steps[0].points[1][0]).toBeCloseTo(0.75, 1);
  expect(steps[0].points[1][1]).toBeCloseTo(0.6, 1);
});

test("checkbox popup: cognitive dot_count validates integer input and submits count", async ({ page }) => {
  const bodies = captureVerify(page);
  await openHarness(page);
  await mount(page, "pub_cognitive_count", { verificationMode: "checkbox", theme: "light" });
  const w = widget(page);
  await w.locator("[data-act=start]").click();
  const dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await expect(dialog.locator(".v-prompt")).toHaveText("Count the dots");
  await waitImg(page, dialog);
  const input = dialog.locator("input.v-cog-count");
  await expect(input).toHaveAttribute("inputmode", "numeric");
  await expect(input).toHaveAttribute("pattern", "[0-9]*");
  await expect(input).toHaveAttribute("maxlength", "4");
  await expect(input).toHaveAttribute("aria-label", "Count answer");
  expect(await activeInShadow(page)).toContain("INPUT.v-input");
  const verify = dialog.locator("[data-act=verify]");
  await expect(verify).toBeDisabled();
  await input.fill("abc");
  await expect(verify).toBeDisabled();
  await input.fill("4.5");
  await expect(verify).toBeDisabled();
  await input.fill("");
  await expect(verify).toBeDisabled();
  await input.fill("4");
  await expect(verify).toBeEnabled();
  await verify.click();
  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);
  expect(bodies).toHaveLength(1);
  expect(bodies[0].answer).toEqual({ steps: [{ count: 4 }] });
});

test("checkbox popup: cognitive block_fit options are single-select via keyboard and click and submit choice", async ({ page }) => {
  const bodies = captureVerify(page);
  await openHarness(page);
  await mount(page, "pub_cognitive_choose", { verificationMode: "checkbox", theme: "light" });
  const w = widget(page);
  await w.locator("[data-act=start]").click();
  const dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await expect(dialog.locator(".v-prompt")).toHaveText("Select the piece that fits");
  await waitImg(page, dialog);
  const opts = dialog.locator(".v-cog-options .v-cog-opt");
  await expect(opts).toHaveCount(4);
  for (let i = 0; i < 4; i++) {
    await expect(opts.nth(i)).toHaveAttribute("aria-label", "Option " + (i + 1));
    await expect(opts.nth(i)).toHaveAttribute("aria-pressed", "false");
  }
  await expect(dialog.locator(".v-cog-opt img").first()).toHaveAttribute("alt", "");
  expect(await activeInShadow(page)).toContain("BUTTON.v-cog-opt");
  const verify = dialog.locator("[data-act=verify]");
  await expect(verify).toBeDisabled();

  await opts.nth(0).focus();
  await page.keyboard.press("Space");
  await expect(opts.nth(0)).toHaveAttribute("aria-pressed", "true");
  await expect(verify).toBeEnabled();
  await opts.nth(2).click();
  await expect(opts.nth(0)).toHaveAttribute("aria-pressed", "false");
  await expect(opts.nth(2)).toHaveAttribute("aria-pressed", "true");
  await expect(dialog).toBeVisible();
  await verify.click();
  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);
  expect(bodies).toHaveLength(1);
  expect(bodies[0].answer).toEqual({ steps: [{ choice: 2 }] });
});

test("checkbox popup: cognitive mixed chain order/count/choose advances with Next and Verify", async ({ page }) => {
  const bodies = captureVerify(page);
  await openHarness(page);
  await mount(page, "pub_cognitive_mixed", { verificationMode: "checkbox", theme: "light" });
  const w = widget(page);
  await w.locator("[data-act=start]").click();
  const dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await expect(dialog.locator(".v-cog-step")).toHaveText("Step 1 of 3");
  await expect(dialog.locator(".v-prompt")).toHaveText("Click the targets in order");
  await waitImg(page, dialog);
  let next = dialog.locator("[data-act=cog-next]");
  await expect(next).toBeDisabled();
  const stage = dialog.locator(".v-cog-stage");
  const box = (await stage.boundingBox())!;
  await stage.click({ position: { x: box.width * 0.2, y: box.height * 0.3 } });
  await stage.click({ position: { x: box.width * 0.8, y: box.height * 0.7 } });
  await expect(dialog.locator(".v-cog-pin")).toHaveCount(2);
  await expect(next).toBeEnabled();
  await next.click();

  await expect(dialog.locator(".v-cog-step")).toHaveText("Step 2 of 3");
  await expect(dialog.locator(".v-prompt")).toHaveText("Count the dots");
  await expect(dialog.locator(".v-cog-stage")).toHaveCount(0);
  next = dialog.locator("[data-act=cog-next]");
  await expect(next).toBeDisabled();
  await dialog.locator("input.v-cog-count").fill("4");
  await expect(next).toBeEnabled();
  await next.click();

  await expect(dialog.locator(".v-cog-step")).toHaveText("Step 3 of 3");
  await expect(dialog.locator(".v-prompt")).toHaveText("Select the piece that fits");
  await expect(dialog.locator("[data-act=cog-next]")).toHaveCount(0);
  await expect(dialog.locator(".v-cog-opt")).toHaveCount(4);
  const verify = dialog.locator("[data-act=verify]");
  await expect(verify).toBeDisabled();
  await dialog.locator(".v-cog-opt").nth(2).click();
  await expect(verify).toBeEnabled();
  await verify.click();
  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);
  expect(bodies).toHaveLength(1);
  const steps = bodies[0].answer.steps;
  expect(steps).toHaveLength(3);
  expect(steps[0].points).toHaveLength(2);
  expect(steps[0].points[0][0]).toBeCloseTo(0.2, 1);
  expect(steps[0].points[0][1]).toBeCloseTo(0.3, 1);
  expect(steps[0].points[1][0]).toBeCloseTo(0.8, 1);
  expect(steps[0].points[1][1]).toBeCloseTo(0.7, 1);
  expect(steps[1]).toEqual({ count: 4 });
  expect(steps[2]).toEqual({ choice: 2 });
});

test("axe: new cognitive click_order, dot_count and block_fit popups have zero violations", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_cognitive_order", { verificationMode: "checkbox", theme: "light" });
  let w = widget(page);
  await w.locator("[data-act=start]").click();
  let dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await waitImg(page, dialog);
  const stage = dialog.locator(".v-cog-stage");
  const box = (await stage.boundingBox())!;
  await stage.click({ position: { x: box.width * 0.3, y: box.height * 0.4 } });
  await stage.click({ position: { x: box.width * 0.7, y: box.height * 0.6 } });
  await expect(dialog.locator(".v-cog-pin")).toHaveCount(2);
  await expectA11y(page, "cognitive click_order popup");

  await openHarness(page);
  await mount(page, "pub_cognitive_count", { verificationMode: "checkbox", theme: "light" });
  w = widget(page);
  await w.locator("[data-act=start]").click();
  dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await waitImg(page, dialog);
  await dialog.locator("input.v-cog-count").fill("4");
  await expectA11y(page, "cognitive dot_count popup");

  await openHarness(page);
  await mount(page, "pub_cognitive_choose", { verificationMode: "checkbox", theme: "dark" });
  w = widget(page);
  await w.locator("[data-act=start]").click();
  dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await waitImg(page, dialog);
  await dialog.locator(".v-cog-opt").nth(2).click();
  await expectA11y(page, "cognitive block_fit popup");
});

test("mobile 280px: new cognitive kinds have no horizontal overflow", async ({ page }) => {
  await page.setViewportSize({ width: 280, height: 720 });
  const overflow = async () =>
    page.evaluate(() => {
      const sr = document.querySelector("#captcha")!.shadowRoot!;
      const root = sr.querySelector(".v-root") as HTMLElement;
      const dialog = sr.querySelector(".v-dialog") as HTMLElement;
      return {
        doc: document.documentElement.scrollWidth,
        win: window.innerWidth,
        dialog: dialog.scrollWidth,
        dialogClient: dialog.clientWidth,
        rootRight: Math.round(root.getBoundingClientRect().right),
      };
    });

  await openHarness(page);
  await mount(page, "pub_cognitive_order", { verificationMode: "checkbox", theme: "light" });
  let w = widget(page);
  await w.locator("[data-act=start]").click();
  let dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await waitImg(page, dialog);
  const stage = dialog.locator(".v-cog-stage");
  const box = (await stage.boundingBox())!;
  await stage.click({ position: { x: box.width * 0.4, y: box.height * 0.5 } });
  await expect(dialog.locator(".v-cog-pin")).toHaveCount(1);
  let m = await overflow();
  expect(m.doc).toBeLessThanOrEqual(m.win);
  expect(m.dialog).toBeLessThanOrEqual(m.dialogClient);
  expect(m.rootRight).toBeLessThanOrEqual(280);

  await openHarness(page);
  await mount(page, "pub_cognitive_count", { verificationMode: "checkbox", theme: "light" });
  w = widget(page);
  await w.locator("[data-act=start]").click();
  dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await waitImg(page, dialog);
  await dialog.locator("input.v-cog-count").fill("4");
  m = await overflow();
  expect(m.doc).toBeLessThanOrEqual(m.win);
  expect(m.dialog).toBeLessThanOrEqual(m.dialogClient);
  expect(m.rootRight).toBeLessThanOrEqual(280);

  await openHarness(page);
  await mount(page, "pub_cognitive_choose", { verificationMode: "checkbox", theme: "light" });
  w = widget(page);
  await w.locator("[data-act=start]").click();
  dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await waitImg(page, dialog);
  await dialog.locator(".v-cog-opt").nth(2).click();
  m = await overflow();
  expect(m.doc).toBeLessThanOrEqual(m.win);
  expect(m.dialog).toBeLessThanOrEqual(m.dialogClient);
  expect(m.rootRight).toBeLessThanOrEqual(280);
});

test("checkbox popup: cognitive slider_fit renders image and piece, moves piece and submits normalized x", async ({ page }) => {
  const bodies = captureVerify(page);
  await openHarness(page);
  await mount(page, "pub_cognitive_slider", { verificationMode: "checkbox", theme: "light" });
  const w = widget(page);
  await w.locator("[data-act=start]").click();
  const dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await expect(dialog.locator(".v-prompt")).toHaveText("Slide the puzzle piece into the matching gap");
  await expect(dialog.locator(".v-cog-step")).toHaveCount(0);
  const stage = dialog.locator(".v-cog-stage");
  await expect(stage).toHaveAttribute("role", "group");
  await expect(stage).toHaveAttribute("aria-label", "Fit the puzzle piece");
  await waitImg(page, dialog);
  const piece = dialog.locator(".v-cog-piece");
  await expect(piece).toBeVisible();
  await expect(piece).toHaveAttribute("alt", "");
  await expect(piece).toHaveAttribute("draggable", "false");
  await expect.poll(() => piece.evaluate((el: HTMLImageElement) => el.complete && el.naturalWidth > 0)).toBe(true);
  expect(await piece.evaluate((el) => el.getAttribute("src"))).toContain("data:image/png;base64,");
  expect(await piece.evaluate((el) => getComputedStyle(el).pointerEvents)).toBe("none");
  const slider = dialog.locator(".v-cog-slider");
  await expect(slider).toHaveAttribute("type", "range");
  await expect(slider).toHaveAttribute("min", "0");
  await expect(slider).toHaveAttribute("max", "1000");
  await expect(slider).toHaveAttribute("step", "1");
  await expect(slider).toHaveValue("0");
  await expect(slider).toHaveAttribute("aria-label", "Piece position");
  expect(await activeInShadow(page)).toContain("INPUT.v-cog-slider");
  await expect(stage.locator(".v-cog-slider")).toHaveCount(0);
  const verify = dialog.locator("[data-act=verify]");
  await expect(verify).toBeEnabled();
  const left0 = parseFloat(await piece.evaluate((el) => (el as HTMLElement).style.left));
  expect(left0).toBeCloseTo((24 / 260) * 100, 2);
  const widthPct = parseFloat(await piece.evaluate((el) => (el as HTMLElement).style.width));
  expect(widthPct).toBeCloseTo((48 / 260) * 100, 2);
  expect(await piece.evaluate((el) => (el as HTMLElement).style.transform)).toContain("translate(-50%, -50%)");
  const box0 = (await piece.boundingBox())!;
  await slider.fill("500");
  const left500 = parseFloat(await piece.evaluate((el) => (el as HTMLElement).style.left));
  expect(left500).toBeCloseTo(50, 2);
  await expect.poll(async () => (await piece.boundingBox())!.x).toBeGreaterThan(box0.x + 10);
  await verify.click();
  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);
  expect(bodies).toHaveLength(1);
  expect(bodies[0].answer.steps).toHaveLength(1);
  expect(bodies[0].answer.steps[0].x).toBeCloseTo(0.5, 5);
});

test("checkbox popup: cognitive slider_fit slider works with keyboard and submits matching x", async ({ page }) => {
  const bodies = captureVerify(page);
  await openHarness(page);
  await mount(page, "pub_cognitive_slider", { verificationMode: "checkbox", theme: "light" });
  const w = widget(page);
  await w.locator("[data-act=start]").click();
  const dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await waitImg(page, dialog);
  const slider = dialog.locator(".v-cog-slider");
  const piece = dialog.locator(".v-cog-piece");
  await slider.focus();
  await page.keyboard.press("End");
  await expect(slider).toHaveValue("1000");
  await expect
    .poll(async () => parseFloat(await piece.evaluate((el) => (el as HTMLElement).style.left)))
    .toBeCloseTo(((24 + 212) / 260) * 100, 2);
  await page.keyboard.press("ArrowLeft");
  await expect(slider).toHaveValue("999");
  await expect
    .poll(async () => parseFloat(await piece.evaluate((el) => (el as HTMLElement).style.left)))
    .toBeCloseTo(((24 + 212 * 0.999) / 260) * 100, 2);
  await page.keyboard.press("Home");
  await expect(slider).toHaveValue("0");
  await page.keyboard.press("End");
  await expect(slider).toHaveValue("1000");
  const verify = dialog.locator("[data-act=verify]");
  await expect(verify).toBeEnabled();
  await verify.click();
  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);
  expect(bodies).toHaveLength(1);
  expect(bodies[0].answer.steps[0].x).toBeCloseTo((24 + 212) / 260, 5);
});

test("axe: cognitive slider_fit popup has zero violations", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_cognitive_slider", { verificationMode: "checkbox", theme: "light" });
  const w = widget(page);
  await w.locator("[data-act=start]").click();
  const dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await waitImg(page, dialog);
  await dialog.locator(".v-cog-slider").fill("500");
  await expectA11y(page, "cognitive slider popup");
});

test("checkbox popup: cognitive slider_fit dark host theme background still works", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await openHarness(page);
  await page.addStyleTag({ content: "#captcha{--v-background:#203040;--v-card-background:#1d2a3a}" });
  await mount(page, "pub_cognitive_slider", { verificationMode: "checkbox", theme: "dark" });
  const w = widget(page);
  await w.locator("[data-act=start]").click();
  const dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await waitImg(page, dialog);
  const colors = await dialog.evaluate((el) => {
    const root = el.closest(".v-root") as HTMLElement;
    return { dialog: getComputedStyle(el).backgroundColor, root: getComputedStyle(root).backgroundColor };
  });
  expect(colors.dialog).toBe("rgb(32, 48, 64)");
  expect(colors.root).toBe("rgb(29, 42, 58)");
  await expect(dialog.locator(".v-cog-piece")).toBeVisible();
  await dialog.locator(".v-cog-slider").fill("250");
  await expectA11y(page, "cognitive slider dark popup");
});

test("mobile 280px: cognitive slider_fit popup has no horizontal overflow", async ({ page }) => {
  await page.setViewportSize({ width: 280, height: 720 });
  const overflow = async () =>
    page.evaluate(() => {
      const sr = document.querySelector("#captcha")!.shadowRoot!;
      const root = sr.querySelector(".v-root") as HTMLElement;
      const dialog = sr.querySelector(".v-dialog") as HTMLElement;
      return {
        doc: document.documentElement.scrollWidth,
        win: window.innerWidth,
        dialog: dialog.scrollWidth,
        dialogClient: dialog.clientWidth,
        rootRight: Math.round(root.getBoundingClientRect().right),
      };
    });
  await openHarness(page);
  await mount(page, "pub_cognitive_slider", { verificationMode: "checkbox", theme: "light" });
  const w = widget(page);
  await w.locator("[data-act=start]").click();
  const dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await settle(dialog);
  await waitImg(page, dialog);
  await dialog.locator(".v-cog-slider").fill("500");
  await expect(dialog.locator(".v-cog-piece")).toBeVisible();
  const m = await overflow();
  expect(m.doc).toBeLessThanOrEqual(m.win);
  expect(m.dialog).toBeLessThanOrEqual(m.dialogClient);
  expect(m.rootRight).toBeLessThanOrEqual(280);
});

test("dark theme: turnstile follows host theme vars and navy #0b1220 is gone", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await openHarness(page);
  await page.addStyleTag({ content: "#captcha{--v-background:#12283c;--v-card-background:#1d3a54}" });
  await mount(page, "pub_cognitive", { verificationMode: "checkbox", theme: "dark" });
  let w = widget(page);
  await expect(w.locator("[data-act=start]")).toBeVisible();
  const info = await w.locator(".v-turnstile").evaluate((el) => {
    const root = el.closest(".v-root") as HTMLElement;
    const sr = el.getRootNode() as ShadowRoot;
    return {
      turnstile: getComputedStyle(el).backgroundColor,
      root: getComputedStyle(root).backgroundColor,
      css: (sr.querySelector("style") as HTMLStyleElement).textContent || "",
    };
  });
  expect(info.turnstile).toBe("rgb(29, 58, 84)");
  expect(info.root).toBe("rgb(29, 58, 84)");
  expect(info.css).not.toContain("#0b1220");

  await openHarness(page);
  await page.addStyleTag({ content: "#captcha{--v-background:#203040}" });
  await mount(page, "pub_cognitive", { verificationMode: "checkbox", theme: "dark" });
  w = widget(page);
  await expect(w.locator("[data-act=start]")).toBeVisible();
  const ts = await w.locator(".v-turnstile").evaluate((el) => getComputedStyle(el).backgroundColor);
  expect(ts).toBe("rgb(32, 48, 64)");
});
