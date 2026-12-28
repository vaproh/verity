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
