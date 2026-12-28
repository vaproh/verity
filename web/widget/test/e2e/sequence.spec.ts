import { test, expect, Page } from "@playwright/test";
import { activeInShadow, expectA11y, mount, openHarness, widget } from "./utils";

type Loc = ReturnType<Page["locator"]>;

const CORRECT = [4, 0, 8];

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

async function waitSeqImage(dialog: Loc): Promise<void> {
  await expect
    .poll(() => dialog.locator(".v-cog-seq-stage .v-cog-img").evaluate((el: HTMLImageElement) => el.complete && el.naturalWidth > 0))
    .toBe(true);
}

async function waitUnlocked(dialog: Loc): Promise<void> {
  await expect(dialog.locator(".v-cog-seq-status")).toHaveText("Now click the tiles in the same order.");
  await expect(dialog.locator(".v-cog-seq-cell").first()).toBeEnabled();
}

async function pick(dialog: Loc, indices: number[]): Promise<void> {
  const cells = dialog.locator(".v-cog-seq-cell");
  for (const i of indices) await cells.nth(i).click();
}

async function openSequence(page: Page, sitekey = "pub_cognitive_sequence", opts: Record<string, unknown> = {}, fresh = true): Promise<Loc> {
  if (fresh) await openHarness(page);
  await mount(page, sitekey, { verificationMode: "checkbox", theme: "light", ...opts });
  const w = widget(page);
  await w.locator("[data-act=start]").click();
  const dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  return dialog;
}

test.beforeEach(async ({ page }) => {
  page.on("pageerror", (e) => console.log("[pageerror]", e.message));
});

test("checkbox popup: sequence_recall renders animated GIF stage and grid locked until duration_ms", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_cognitive_sequence", { verificationMode: "checkbox", theme: "light" });
  const w = widget(page);
  const lockStart = Date.now();
  await w.locator("[data-act=start]").click();
  const dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await expect(dialog.locator(".v-prompt")).toHaveText("Watch 3 tiles light up in order, then click them in the same order.");
  await expect(dialog.locator(".v-cog-step")).toHaveCount(0);
  const grid = dialog.locator(".v-cog-seq-grid");
  const cells = dialog.locator(".v-cog-seq-cell");
  const status = dialog.locator(".v-cog-seq-status");
  await expect(status).toHaveText("Watch the tiles…");
  await expect(cells).toHaveCount(9);
  await expect(cells.first()).toBeDisabled();
  await expect(dialog.locator("[data-act=verify]")).toBeDisabled();
  await expect(dialog.locator("[data-act=cog-clear]")).toBeHidden();
  const replay = dialog.locator("[data-act=cog-seq-replay]");
  await expect(replay).toBeVisible();
  await expect(replay).toBeEnabled();
  await expect(replay).toHaveAttribute("aria-label", "Replay the tile sequence");
  expect(
    await page.locator("#captcha").evaluate((el) => (el.shadowRoot!.activeElement as HTMLElement | null)?.getAttribute("data-act"))
  ).toBe("cog-seq-replay");
  // Locked overlay ignores programmatic clicks and exposes no answer attributes.
  await cells.nth(4).evaluate((el: HTMLButtonElement) => el.click());
  await expect(dialog.locator(".v-cog-seq-pin:visible")).toHaveCount(0);
  const leaks = await dialog.evaluate((el) => {
    const html = (el as HTMLElement).innerHTML;
    return {
      badAttrs: /data-(answer|sequence|order|target)/i.test(html),
      text: html.includes("4,0,8") || /\bsequence\s*=\s*\[/.test(html),
      cells: [...el.querySelectorAll(".v-cog-seq-cell")].map((c) => [...c.attributes].map((a) => a.name).sort().join(",")),
    };
  });
  expect(leaks.badAttrs).toBe(false);
  expect(leaks.text).toBe(false);
  for (const attrs of leaks.cells) expect(attrs).toBe("aria-label,aria-pressed,class,data-seq-cell,disabled,type");

  await waitUnlocked(dialog);
  const elapsed = Date.now() - lockStart;
  expect(elapsed).toBeGreaterThanOrEqual(600);
  await expect(status).toHaveText("Now click the tiles in the same order.");
  await expect(dialog.locator(".v-cog-seq-cell:disabled")).toHaveCount(0);
  await expect(dialog.locator(".v-cog-seq-stage .v-cog-img")).toHaveAttribute("src", /^data:image\/gif;base64,/);
  await waitSeqImage(dialog);
  const img = dialog.locator(".v-cog-seq-stage .v-cog-img");
  const dims = await img.evaluate((el: HTMLImageElement) => ({ w: el.naturalWidth, h: el.naturalHeight, alt: el.getAttribute("alt") }));
  expect(dims).toEqual({ w: 420, h: 300, alt: "Puzzle image" });
  await expect(grid).toHaveAttribute("role", "group");
  await expect(grid).toHaveAttribute("aria-label", "Tile grid");
  await expect(grid).toHaveAttribute("style", /--v-seq-cols:\s*3/);
  await expect(grid).toHaveAttribute("style", /--v-seq-rows:\s*3/);
  for (let i = 0; i < 9; i++) {
    await expect(cells.nth(i)).toHaveAttribute("aria-label", "Tile " + (i + 1));
    await expect(cells.nth(i)).toHaveAttribute("aria-pressed", "false");
  }
  // Grid cells align over the image stage.
  const stageBox = (await dialog.locator(".v-cog-seq-stage").boundingBox())!;
  const gridBox = (await grid.boundingBox())!;
  expect(gridBox.x).toBeCloseTo(stageBox.x, 0);
  expect(gridBox.y).toBeCloseTo(stageBox.y, 0);
  expect(gridBox.width).toBeCloseTo(stageBox.width, 0);
  expect(gridBox.height).toBeCloseTo(stageBox.height, 0);
});

test("checkbox popup: sequence_recall ordered clicks, pins, Clear and correct verify submits {sequence}", async ({ page }) => {
  const bodies = captureVerify(page);
  const dialog = await openSequence(page);
  await waitUnlocked(dialog);
  const cells = dialog.locator(".v-cog-seq-cell");
  const verify = dialog.locator("[data-act=verify]");
  const clear = dialog.locator("[data-act=cog-clear]");
  const pin = (i: number) => cells.nth(i).locator(".v-cog-seq-pin");
  await expect(verify).toBeDisabled();
  await expect(clear).toBeHidden();

  await cells.nth(4).click();
  await expect(pin(4)).toHaveText("1");
  await expect(pin(4)).toBeVisible();
  await expect(cells.nth(4)).toHaveAttribute("aria-pressed", "true");
  await expect(cells.nth(4)).toHaveAttribute("aria-label", "Tile 5, pick 1");
  await expect(clear).toBeVisible();
  await expect(verify).toBeDisabled();

  // Repeated cell and surplus clicks are ignored.
  await cells.nth(4).click();
  await cells.nth(0).click();
  await cells.nth(0).click();
  await expect(pin(4)).toHaveText("1");
  await expect(pin(0)).toHaveText("2");
  await expect(cells.nth(0)).toHaveAttribute("aria-label", "Tile 1, pick 2");
  await expect(verify).toBeDisabled();
  await cells.nth(8).click();
  await cells.nth(2).click();
  await cells.nth(5).click();
  await expect(pin(8)).toHaveText("3");
  await expect(cells.nth(2).locator(".v-cog-seq-pin")).toBeHidden();
  await expect(verify).toBeEnabled();

  await clear.click();
  await expect(dialog.locator(".v-cog-seq-pin:visible")).toHaveCount(0);
  await expect(clear).toBeHidden();
  await expect(verify).toBeDisabled();
  await expect(cells.nth(4)).toHaveAttribute("aria-label", "Tile 5");

  await pick(dialog, CORRECT);
  await expect(pin(4)).toHaveText("1");
  await expect(pin(0)).toHaveText("2");
  await expect(pin(8)).toHaveText("3");
  await verify.click();
  await expect(widget(page).locator(".v-title")).toHaveText("Verified");
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);
  expect(bodies).toHaveLength(1);
  expect(bodies[0].answer).toEqual({ steps: [{ sequence: CORRECT }] });
});

test("checkbox popup: sequence_recall failed verify preserves pins and allows Clear then retry", async ({ page }) => {
  const bodies = captureVerify(page);
  const dialog = await openSequence(page);
  await waitUnlocked(dialog);
  const cells = dialog.locator(".v-cog-seq-cell");
  const pin = (i: number) => cells.nth(i).locator(".v-cog-seq-pin");
  await pick(dialog, [0, 1, 2]);
  await expect(pin(0)).toHaveText("1");
  await expect(pin(1)).toHaveText("2");
  await expect(pin(2)).toHaveText("3");
  await dialog.locator("[data-act=verify]").click();
  await expect(dialog.locator(".v-err")).toHaveText("Incorrect, try again");
  await expect(pin(0)).toHaveText("1");
  await expect(pin(1)).toHaveText("2");
  await expect(pin(2)).toHaveText("3");
  await expect(cells.nth(0)).toHaveAttribute("aria-pressed", "true");
  await expect(widget(page).locator(".v-attempts")).toContainText("2 attempts left");
  const verifyAgain = dialog.locator("[data-act=verify]");
  await expect(verifyAgain).toBeEnabled();
  await expect(verifyAgain).toBeVisible();
  await dialog.locator("[data-act=cog-clear]").click();
  await expect(dialog.locator(".v-cog-seq-pin:visible")).toHaveCount(0);
  await pick(dialog, CORRECT);
  await verifyAgain.click();
  await expect(widget(page).locator(".v-title")).toHaveText("Verified");
  expect(bodies).toHaveLength(2);
  expect(bodies[0].answer).toEqual({ steps: [{ sequence: [0, 1, 2] }] });
  expect(bodies[1].answer).toEqual({ steps: [{ sequence: CORRECT }] });
});

test("checkbox popup: sequence_recall Replay restarts playback, clears pins, re-locks and makes no server call", async ({ page }) => {
  let challengeCreates = 0;
  page.on("request", (r) => {
    if (r.method() === "POST" && /\/api\/v1\/challenges$/.test(r.url())) challengeCreates++;
  });
  const dialog = await openSequence(page);
  await waitUnlocked(dialog);
  await pick(dialog, [4, 0]);
  await expect(dialog.locator(".v-cog-seq-pin:visible")).toHaveCount(2);
  const before = await dialog.locator(".v-cog-seq-stage .v-cog-img").evaluate((el) => {
    (window as any).__seqImgBefore = el;
    return el.getAttribute("src");
  });
  const createsBefore = challengeCreates;
  await dialog.locator("[data-act=cog-seq-replay]").click();
  expect(challengeCreates).toBe(createsBefore);
  await expect(dialog.locator(".v-cog-seq-status")).toHaveText("Watch the tiles…");
  await expect(dialog.locator(".v-cog-seq-cell").first()).toBeDisabled();
  await expect(dialog.locator(".v-cog-seq-pin:visible")).toHaveCount(0);
  await expect(dialog.locator("[data-act=verify]")).toBeDisabled();
  const after = await dialog.locator(".v-cog-seq-stage .v-cog-img").evaluate((el) => ({
    src: el.getAttribute("src"),
    replaced: el !== (window as any).__seqImgBefore,
    complete: (el as HTMLImageElement).complete && (el as HTMLImageElement).naturalWidth > 0,
  }));
  expect(after.src).toBe(before);
  expect(after.replaced).toBe(true);
  expect(after.complete).toBe(true);
  await expect(dialog.locator("[data-act=cog-seq-replay]")).toBeEnabled();
  await waitUnlocked(dialog);
  await pick(dialog, CORRECT);
  await expect(dialog.locator("[data-act=verify]")).toBeEnabled();
});

test("checkbox popup: sequence_recall mixed chain with dot_count advances via Next and submits both steps", async ({ page }) => {
  const bodies = captureVerify(page);
  const dialog = await openSequence(page, "pub_cognitive_sequence_mixed");
  await expect(dialog.locator(".v-cog-step")).toHaveText("Step 1 of 2");
  await expect(dialog.locator("[data-act=verify]")).toHaveCount(0);
  const next = dialog.locator("[data-act=cog-next]");
  await expect(next).toBeDisabled();
  await waitUnlocked(dialog);
  await pick(dialog, CORRECT);
  await expect(next).toBeEnabled();
  await next.click();
  await expect(dialog.locator(".v-cog-step")).toHaveText("Step 2 of 2");
  await expect(dialog.locator(".v-prompt")).toHaveText("Count the dots");
  await expect(dialog.locator(".v-cog-seq-stage")).toHaveCount(0);
  await expect(dialog.locator("[data-act=cog-next]")).toHaveCount(0);
  const verify = dialog.locator("[data-act=verify]");
  await expect(verify).toBeDisabled();
  await dialog.locator("input.v-cog-count").fill("4");
  await expect(verify).toBeEnabled();
  await verify.click();
  await expect(widget(page).locator(".v-title")).toHaveText("Verified");
  expect(bodies).toHaveLength(1);
  expect(bodies[0].answer).toEqual({ steps: [{ sequence: CORRECT }, { count: 4 }] });
});

test("checkbox popup: sequence_recall is keyboard operable from watch through verify", async ({ page }) => {
  const bodies = captureVerify(page);
  const dialog = await openSequence(page);
  expect(
    await page.locator("#captcha").evaluate((el) => (el.shadowRoot!.activeElement as HTMLElement | null)?.getAttribute("data-act"))
  ).toBe("cog-seq-replay");
  await waitUnlocked(dialog);
  const cells = dialog.locator(".v-cog-seq-cell");
  await page.keyboard.press("Tab");
  expect(await activeInShadow(page)).toContain("BUTTON.v-cog-seq-cell");
  await page.keyboard.press("Enter");
  await expect(cells.nth(0).locator(".v-cog-seq-pin")).toHaveText("1");
  for (let i = 0; i < 4; i++) await page.keyboard.press("Tab");
  await page.keyboard.press("Space");
  await expect(cells.nth(4).locator(".v-cog-seq-pin")).toHaveText("2");
  for (let i = 0; i < 4; i++) await page.keyboard.press("Tab");
  await page.keyboard.press("Space");
  await expect(cells.nth(8).locator(".v-cog-seq-pin")).toHaveText("3");
  const verify = dialog.locator("[data-act=verify]");
  await expect(verify).toBeEnabled();
  // Submit order picked by keyboard: [0, 4, 8] (mock accepts only [4, 0, 8], so Clear and re-pick correctly).
  await verify.click();
  await expect(dialog.locator(".v-err")).toHaveText("Incorrect, try again");
  // Clear via keyboard.
  const clear = dialog.locator("[data-act=cog-clear]");
  await clear.focus();
  await page.keyboard.press("Enter");
  await expect(dialog.locator(".v-cog-seq-pin:visible")).toHaveCount(0);
  expect(await activeInShadow(page)).toContain("BUTTON.v-cog-seq-cell");
  // Pick [4, 0, 8] using focus + keyboard activation.
  await cells.nth(4).focus();
  await page.keyboard.press("Enter");
  await cells.nth(0).focus();
  await page.keyboard.press("Space");
  await cells.nth(8).focus();
  await page.keyboard.press("Enter");
  await expect(cells.nth(4).locator(".v-cog-seq-pin")).toHaveText("1");
  await expect(cells.nth(0).locator(".v-cog-seq-pin")).toHaveText("2");
  await expect(cells.nth(8).locator(".v-cog-seq-pin")).toHaveText("3");
  await expect(verify).toBeEnabled();
  await verify.focus();
  await page.keyboard.press("Enter");
  await expect(widget(page).locator(".v-title")).toHaveText("Verified");
  expect(bodies[bodies.length - 1].answer).toEqual({ steps: [{ sequence: CORRECT }] });
});

test("axe: sequence_recall locked, picked and dark host theme popups have zero violations", async ({ page }) => {
  let dialog = await openSequence(page);
  await settle(dialog);
  await waitSeqImage(dialog);
  await expect(dialog.locator(".v-cog-seq-status")).toHaveText("Watch the tiles…");
  await expectA11y(page, "sequence locked popup");
  await waitUnlocked(dialog);
  await pick(dialog, [4, 0]);
  await expect(dialog.locator(".v-cog-seq-pin:visible")).toHaveCount(2);
  await expectA11y(page, "sequence picked popup");

  await page.emulateMedia({ colorScheme: "dark" });
  await openHarness(page);
  await page.addStyleTag({ content: "#captcha{--v-background:#203040;--v-card-background:#1d2a3a}" });
  dialog = await openSequence(page, "pub_cognitive_sequence", { theme: "dark" }, false);
  await settle(dialog);
  await waitSeqImage(dialog);
  const colors = await dialog.evaluate((el) => {
    const root = el.closest(".v-root") as HTMLElement;
    return { dialog: getComputedStyle(el).backgroundColor, root: getComputedStyle(root).backgroundColor };
  });
  expect(colors.dialog).toBe("rgb(32, 48, 64)");
  expect(colors.root).toBe("rgb(29, 42, 58)");
  await expect(dialog.locator(".v-cog-seq-stage .v-cog-img")).toBeVisible();
  await waitUnlocked(dialog);
  await pick(dialog, [4, 0, 8]);
  await expect(dialog.locator(".v-cog-seq-cell").nth(8).locator(".v-cog-seq-pin")).toHaveText("3");
  await expectA11y(page, "sequence dark host popup");
});

test("responsive 280px and 320px: sequence_recall popup has no horizontal overflow", async ({ page }) => {
  for (const width of [280, 320]) {
    await page.setViewportSize({ width, height: 720 });
    const dialog = await openSequence(page);
    await settle(dialog);
    await waitSeqImage(dialog);
    await waitUnlocked(dialog);
    await pick(dialog, [4, 0, 8]);
    await expect(dialog.locator(".v-cog-seq-pin:visible")).toHaveCount(3);
    const m = await page.evaluate(() => {
      const sr = document.querySelector("#captcha")!.shadowRoot!;
      const root = sr.querySelector(".v-root") as HTMLElement;
      const dialog = sr.querySelector(".v-dialog") as HTMLElement;
      const stage = sr.querySelector(".v-cog-seq-stage") as HTMLElement;
      const grid = sr.querySelector(".v-cog-seq-grid") as HTMLElement;
      const sb = stage.getBoundingClientRect();
      const gb = grid.getBoundingClientRect();
      return {
        doc: document.documentElement.scrollWidth,
        win: window.innerWidth,
        dialog: dialog.scrollWidth,
        dialogClient: dialog.clientWidth,
        rootRight: Math.round(root.getBoundingClientRect().right),
        gridRight: Math.round(gb.right),
        stageRight: Math.round(sb.right),
      };
    });
    expect(m.doc).toBeLessThanOrEqual(m.win);
    expect(m.dialog).toBeLessThanOrEqual(m.dialogClient);
    expect(m.rootRight).toBeLessThanOrEqual(width);
    expect(m.gridRight).toBeLessThanOrEqual(m.stageRight);
  }
});
