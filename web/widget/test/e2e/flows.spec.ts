import { test, expect } from "@playwright/test";
import { SHOTS, activeInShadow, expectA11y, fullShot, mount, openHarness, shot, state, widget } from "./utils";

test.beforeEach(async ({ page }) => {
  page.on("pageerror", (e) => console.log("[pageerror]", e.message));
});

test("passive flow: auto-verifies, success UI, callback once, no interaction", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_passive");
  const w = widget(page);
  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expect(w.locator(".v-body")).toContainText("Verification complete");
  const branding = w.locator(".v-branding");
  await expect(branding).toHaveText("Protected by Verity");
  await expect(branding).toHaveAttribute("href", "https://github.com/vaproh/verity");
  await expect(branding).toHaveAttribute("target", "_blank");
  await expect(branding).toHaveAttribute("rel", "noopener noreferrer");
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);
  const token = await page.evaluate(() => (window as any).__tokens[0]);
  expect(token).toMatch(/^vfy_passive_/);
  const resp = await page.evaluate(() => (window as any).__widget.getResponse());
  expect(resp).toBe(token);
  await expect.poll(() => page.evaluate(() => (window as any).__widget.execute().then(() => (window as any).__tokens.length))).toBe(1);
  await shot(page, "01-passive");
});

test("arithmetic flow: keyboard-only solve, wrong answer feedback, attempts, success", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_arith", { action: "signup" });
  const w = widget(page);
  await expect(w.locator(".v-title")).toHaveText("Solve the challenge");
  await expect(w.locator(".v-prompt")).toHaveText("What is 47 + 28?");
  await expect(w.locator(".v-timer")).toHaveText(/^\d:\d\d$/);
  const verify = w.locator("[data-act=verify]");
  await expect(verify).toBeDisabled();
  expect(await activeInShadow(page)).toContain("INPUT");
  await shot(page, "02-arithmetic");

  // keyboard-only: type wrong answer, press Enter
  await page.keyboard.type("70");
  await expect(verify).toBeEnabled();
  await page.keyboard.press("Enter");
  await expect(w.locator(".v-err")).toHaveText("Incorrect, try again");
  await expect(w.locator(".v-err")).toHaveAttribute("role", "alert");
  await expect(w.locator(".v-attempts")).toHaveText("2 attempts left");
  expect(await activeInShadow(page)).toContain("INPUT");
  await shot(page, "02b-arithmetic-wrong");

  // select existing text and type the right answer
  await page.keyboard.press("Control+a");
  await page.keyboard.type("75");
  await page.keyboard.press("Enter");
  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expect(w.locator(".v-body")).toContainText("Verification complete");
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);
  expect(await page.evaluate(() => (window as any).__errors.length)).toBe(0);
  // focus is kept on the widget root after interactive success
  expect(await activeInShadow(page)).toBe("DIV.v-root");
  await shot(page, "03-arithmetic-success");
});

test("image select_category flow: aria-pressed, wrong then right selection, images load", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_image");
  const w = widget(page);
  await expect(w.locator(".v-prompt")).toHaveText("Select all images with animals");
  const tiles = w.locator(".v-tile");
  await expect(tiles).toHaveCount(9);
  await expect(tiles.nth(0)).toHaveAttribute("aria-label", "Option 1");
  await expect(tiles.nth(0).locator("img")).toHaveAttribute("alt", "");
  const src = await tiles.nth(0).locator("img").getAttribute("src");
  expect(src).toContain("/api/v1/assets/tile_0/image");
  await expect.poll(() => tiles.nth(0).locator("img").evaluate((img: HTMLImageElement) => img.complete && img.naturalWidth > 0)).toBe(true);
  await expect(w.locator("[data-act=verify]")).toBeDisabled();

  // wrong selection
  await tiles.nth(1).click();
  await expect(tiles.nth(1)).toHaveAttribute("aria-pressed", "true");
  await expect(w.locator("[data-act=verify]")).toBeEnabled();
  await w.locator("[data-act=verify]").click();
  await expect(w.locator(".v-err")).toHaveText("Incorrect, try again");
  await expect(w.locator(".v-attempts")).toHaveText("2 attempts left");
  await expect(tiles.nth(1)).toHaveAttribute("aria-pressed", "true");
  // deselect wrong, select correct
  await tiles.nth(1).click();
  await expect(tiles.nth(1)).toHaveAttribute("aria-pressed", "false");
  await tiles.nth(0).click();
  await tiles.nth(2).click();
  await tiles.nth(5).click();
  for (const i of [0, 2, 5]) await expect(tiles.nth(i)).toHaveAttribute("aria-pressed", "true");
  await shot(page, "04-image-selected");
  await w.locator("[data-act=verify]").click();
  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);
});

test("image odd_one_out is single-select; pairs caps selection at two", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_odd");
  let w = widget(page);
  await expect(w.locator(".v-prompt")).toHaveText("Select the image that does not belong");
  await w.locator(".v-tile").nth(0).click();
  await expect(w.locator(".v-tile").nth(0)).toHaveAttribute("aria-pressed", "true");
  await w.locator(".v-tile").nth(4).click();
  await expect(w.locator(".v-tile").nth(0)).toHaveAttribute("aria-pressed", "false");
  await expect(w.locator(".v-tile").nth(4)).toHaveAttribute("aria-pressed", "true");
  await w.locator("[data-act=verify]").click();
  await expect(w.locator(".v-title")).toHaveText("Verified");

  await openHarness(page);
  await mount(page, "pub_pairs");
  w = widget(page);
  await expect(w.locator(".v-prompt")).toHaveText("Select the two images that are the same");
  const tiles = w.locator(".v-tile");
  await tiles.nth(1).click();
  await expect(w.locator("[data-act=verify]")).toBeDisabled();
  await tiles.nth(6).click();
  await expect(w.locator("[data-act=verify]")).toBeEnabled();
  await tiles.nth(3).click();
  await expect(tiles.nth(3)).toHaveAttribute("aria-pressed", "false");
  await w.locator("[data-act=verify]").click();
  await expect(w.locator(".v-title")).toHaveText("Verified");
});

test("text flow: image renders, wrong then correct answer by keyboard", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_text");
  const w = widget(page);
  await expect(w.locator(".v-prompt")).toHaveText("Enter the characters shown");
  const img = w.locator("img.v-textimg");
  await expect(img).toBeVisible();
  await expect(img).toHaveAttribute("alt", "Text challenge image");
  await expect.poll(() => img.evaluate((el: HTMLImageElement) => el.complete && el.naturalWidth === 260)).toBe(true);
  await shot(page, "05-text");
  expect(await activeInShadow(page)).toContain("INPUT");
  await page.keyboard.type("ABCD");
  await page.keyboard.press("Enter");
  await expect(w.locator(".v-err")).toHaveText("Incorrect, try again");
  await page.keyboard.press("Control+a");
  await page.keyboard.type("k7m2");
  await page.keyboard.press("Enter");
  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);
});

test("audio flow: play button, playing state, replay, digits verify", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_audio");
  const w = widget(page);
  await expect(w.locator(".v-prompt")).toHaveText("Listen and enter the digits");
  const play = w.locator("[data-act=audio-play]");
  await expect(play).toContainText("Play audio");
  await shot(page, "06-audio");
  await play.click();
  await expect(w.locator("[data-audio-label]")).toHaveText(/Playing…|Replay/);
  await expect(w.locator("[data-audio-label]")).toHaveText("Replay", { timeout: 5000 });
  await expect(play).toBeEnabled();
  const input = w.locator("input.v-input");
  await input.click();
  await page.keyboard.type("4821");
  await page.keyboard.press("Enter");
  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);
});

test("audio flow: play rejection shows hint and secondary Play audio button, then recovers", async ({ page }) => {
  await openHarness(page);
  await page.evaluate(() => {
    const proto = HTMLMediaElement.prototype as any;
    proto.__origPlay = proto.play;
    proto.play = function () {
      return Promise.reject(new DOMException("NotAllowed", "NotAllowedError"));
    };
  });
  await mount(page, "pub_audio");
  const w = widget(page);
  const play = w.locator("[data-act=audio-play]");
  const fallback = w.locator("[data-act=audio-play2]");
  await expect(fallback).toBeHidden();
  await play.click();
  await expect(w.locator(".v-err")).toContainText("Could not play audio");
  await expect(fallback).toBeVisible();
  await expect(fallback).toContainText("Play audio");
  await shot(page, "06b-audio-fallback");
  // restore native play; the secondary Play audio button retries successfully
  await page.evaluate(() => {
    const proto = HTMLMediaElement.prototype as any;
    proto.play = proto.__origPlay;
  });
  await fallback.click();
  await expect(w.locator("[data-audio-label]")).toHaveText(/Playing…|Replay/);
  await expect(w.locator(".v-err")).toHaveCount(0);
  await expect(fallback).toBeHidden();
});

test("pow flow: real Web Worker solves low difficulty, server verifies, main thread stays responsive", async ({ page }) => {
  await openHarness(page);
  await page.evaluate(() => {
    const w = window as any;
    const Orig = w.Worker;
    w.__workers = 0;
    w.Worker = class extends Orig {
      constructor(...args: any[]) {
        super(...args);
        w.__workers++;
      }
    };
    w.__ticks = 0;
    w.__ticker = setInterval(() => w.__ticks++, 5);
  });
  await mount(page, "pub_pow");
  const w = widget(page);
  await expect(w.locator(".v-title")).toHaveText("Verified", { timeout: 15000 });
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);
  const info = await page.evaluate(() => ({ workers: (window as any).__workers, ticks: (window as any).__ticks }));
  expect(info.workers).toBe(1);
  expect(info.ticks).toBeGreaterThan(0);
  expect(await page.evaluate(() => (window as any).__errors.length)).toBe(0);
});

test("pow checking state UI (stubbed worker) screenshot", async ({ page }) => {
  await openHarness(page);
  await page.evaluate(() => {
    (window as any).Worker = class {
      onmessage: any = null;
      onerror: any = null;
      postMessage() {}
      terminate() {}
    };
  });
  await mount(page, "pub_pow");
  const w = widget(page);
  await expect(w.locator(".v-title")).toHaveText("Checking your browser");
  await expect(w.locator(".v-body")).toContainText("Verifying your browser…");
  await expect(w.locator(".v-spin")).toBeVisible();
  await shot(page, "09-pow-checking");
});

test("expired flow: countdown expiry fires expired() once, Try again creates a challenge", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_expired");
  const w = widget(page);
  await expect(w.locator(".v-prompt")).toHaveText("What is 47 + 28?", { timeout: 3000 });
  await expect(w.locator(".v-title")).toHaveText("Challenge expired", { timeout: 4000 });
  await expect(w.locator(".v-msg")).toContainText("timed out");
  expect(await page.evaluate(() => (window as any).__expired)).toBe(1);
  await shot(page, "07-expired");
  await page.waitForTimeout(600);
  expect(await page.evaluate(() => (window as any).__expired)).toBe(1);
  await w.locator("[data-act=new]").click();
  await expect(w.locator(".v-prompt")).toHaveText("What is 47 + 28?", { timeout: 2000 });
});

test("rate limited flow: error callback, Retry-After countdown disables Retry, then retry succeeds", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_ratelimit_once");
  const w = widget(page);
  await expect(w.locator(".v-msg")).toContainText("Too many attempts. Please wait a moment and try again.");
  expect(await page.evaluate(() => (window as any).__errors[0].code)).toBe("rate_limited");
  const retry = w.locator("[data-act=error-retry]");
  await expect(retry).toBeDisabled();
  await expect(retry).toContainText("Retry in");
  await shot(page, "08-ratelimited");
  await expect(retry).toBeEnabled({ timeout: 6000 });
  await expect(retry).toHaveText("Retry");
  await retry.click();
  await expect(w.locator(".v-prompt")).toHaveText("What is 47 + 28?");
});

test("risk blocked flow: localized message and capped countdown", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_risk");
  const w = widget(page);
  await expect(w.locator(".v-msg")).toHaveText("Verification temporarily unavailable");
  expect(await page.evaluate(() => (window as any).__errors[0].code)).toBe("risk_blocked");
  const retry = w.locator("[data-act=error-retry]");
  await expect(retry).toBeDisabled();
  await expect(retry).toContainText(/Retry in (60|59|58)s/);
});

test("reset, destroy, getResponse, global helpers, re-render on same element", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_arith");
  const w = widget(page);
  await expect(w.locator(".v-prompt")).toHaveText("What is 47 + 28?");
  await w.locator("input.v-input").fill("75");
  await w.locator("[data-act=verify]").click();
  await expect(w.locator(".v-title")).toHaveText("Verified");
  const token1 = await page.evaluate(() => (window as any).__widget.getResponse());
  expect(token1).toMatch(/^vfy_/);

  // reset clears the token synchronously, then loads a new challenge
  const cleared = await page.evaluate(() => {
    const w = (window as any).__widget;
    const p = w.reset();
    const immediate = w.getResponse();
    return p.then(() => immediate);
  });
  expect(cleared).toBeNull();
  await expect(w.locator(".v-prompt")).toHaveText("What is 47 + 28?");
  expect(await page.evaluate(() => window.Verity.getResponse("#captcha"))).toBeNull();
  expect(await page.evaluate(() => (window as any).__tokens.length)).toBe(1);
  await w.locator("input.v-input").fill("75");
  await w.locator("[data-act=verify]").click();
  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(2);

  // re-render on the same element destroys the old instance and works
  const reRendered = await page.evaluate(() => {
    const w = window as any;
    const old = w.__widget;
    const next = w.Verity.render("#captcha", { sitekey: "pub_arith", callback: (t: string) => w.__tokens.push("new:" + t) });
    w.__widget = next;
    return { oldToken: old.getResponse(), same: old === next };
  });
  expect(reRendered.oldToken).toBeNull();
  expect(reRendered.same).toBe(false);
  await expect(w.locator(".v-prompt")).toHaveText("What is 47 + 28?");

  // destroy removes shadow content and host classes
  await page.evaluate(() => window.Verity.destroy("#captcha"));
  const destroyed = await page.evaluate(() => {
    const el = document.querySelector("#captcha") as HTMLElement;
    return { html: el.shadowRoot!.innerHTML, cls: el.className, resp: window.Verity.getResponse("#captcha") };
  });
  expect(destroyed.html).toBe("");
  expect(destroyed.cls).toBe("");
  expect(destroyed.resp).toBeNull();
});

test("theme auto: dark mode via prefers-color-scheme has dark surfaces and switches live", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await openHarness(page);
  await mount(page, "pub_arith", { theme: "auto" });
  const w = widget(page);
  await expect(w.locator(".v-prompt")).toBeVisible();
  const root = w.locator(".v-root");
  await expect(root).toHaveAttribute("data-theme", "dark");
  const darkBg = await root.evaluate((el) => getComputedStyle(el).backgroundColor);
  expect(darkBg).toBe("rgb(15, 23, 42)");
  const darkColor = await root.evaluate((el) => getComputedStyle(el).color);
  expect(darkColor).toBe("rgb(241, 245, 249)");
  await shot(page, "10-dark-arithmetic");
  await fullShot(page, "10b-dark-page");
  await page.emulateMedia({ colorScheme: "light" });
  await expect(root).toHaveAttribute("data-theme", "light");
  const lightBg = await root.evaluate((el) => getComputedStyle(el).backgroundColor);
  expect(lightBg).toBe("rgb(255, 255, 255)");
  // challenge DOM survived the live theme switch
  await expect(w.locator(".v-prompt")).toHaveText("What is 47 + 28?");
});

test("CSS custom property precedence: page CSS on host overrides server config; explicit options override page CSS", async ({ page }) => {
  await openHarness(page);
  await page.addStyleTag({ content: "#captcha { --v-primary: #dc2626; }" });
  await mount(page, "pub_arith");
  const w = widget(page);
  await expect(w.locator(".v-prompt")).toBeVisible();
  const verify = w.locator("[data-act=verify]");
  await w.locator("input.v-input").fill("1");
  await expect(verify).toBeEnabled();
  const pageCssBg = await verify.evaluate((el) => getComputedStyle(el).backgroundColor);
  expect(pageCssBg).toBe("rgb(220, 38, 38)");
  // explicit render option applies inline and wins over page CSS
  await page.evaluate(() => {
    window.Verity.render("#captcha", { sitekey: "pub_arith", colors: { primary: "#16a34a" } });
  });
  await expect(w.locator(".v-prompt")).toBeVisible();
  await w.locator("input.v-input").fill("1");
  const inlineBg = await w.locator("[data-act=verify]").evaluate((el) => getComputedStyle(el).backgroundColor);
  expect(inlineBg).toBe("rgb(22, 163, 74)");
  expect(await page.locator("#captcha").evaluate((el) => (el as HTMLElement).style.getPropertyValue("--v-primary"))).toBe("#16a34a");
});

test("compact, normal, expanded sizes and logo/branding/background options", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "light" });
  await openHarness(page);
  // compact passive is a slim bar
  await mount(page, "pub_passive", { size: "compact" });
  await expect(widget(page).locator(".v-title")).toHaveText("Verified");
  const compactBox = await widget(page).boundingBox();
  expect(compactBox!.height).toBeLessThan(85);
  await shot(page, "11-compact-passive");

  await openHarness(page);
  await mount(page, "pub_arith", { size: "compact" });
  await expect(widget(page).locator(".v-prompt")).toHaveText("What is 47 + 28?");
  await expect(widget(page).locator(".v-body")).toBeVisible();
  await shot(page, "11b-compact-challenge");

  await openHarness(page);
  await mount(page, "pub_arith", { size: "expanded" });
  const w = widget(page);
  await expect(w.locator(".v-hint")).toHaveText("Complete the challenge to continue");
  await shot(page, "12-expanded");
  const expandedWidth = (await w.boundingBox())!.width;
  expect(expandedWidth).toBeLessThanOrEqual(420);
  expect(expandedWidth).toBeGreaterThan(360);

  await openHarness(page);
  await mount(page, "pub_logo");
  await expect(widget(page).locator("img.v-logo")).toBeVisible();
  await expect(widget(page).locator(".v-wordmark")).toHaveCount(0);
  await expect(widget(page).locator(".v-branding")).toHaveText("Protected by Verity");
  await expect(widget(page).locator(".v-branding")).toHaveAttribute("href", "https://github.com/vaproh/verity");
  await shot(page, "13-logo-background");

  await openHarness(page);
  await mount(page, "pub_brandless", { branding: false });
  await expect(widget(page).locator(".v-prompt")).toHaveText("What is 47 + 28?");
  await expect(widget(page).locator(".v-branding")).toHaveCount(0);
  await expect(widget(page).locator(".v-wordmark")).toHaveText("Verity");
});

test("multiple widgets on one page work independently", async ({ page }) => {
  await openHarness(page);
  const result = await page.evaluate(() => {
    const w = window as any;
    w.__aTokens = [];
    w.__bTokens = [];
    const a = w.Verity.render("#captcha", { sitekey: "pub_arith", callback: (t: string) => w.__aTokens.push(t) });
    const b = w.Verity.render("#captcha2", { sitekey: "pub_image", callback: (t: string) => w.__bTokens.push(t) });
    return { separate: a !== b, aEl: a.el.id, bEl: b.el.id };
  });
  expect(result).toEqual({ separate: true, aEl: "captcha", bEl: "captcha2" });
  const a = widget(page, "#captcha");
  const b = widget(page, "#captcha2");
  await expect(a.locator(".v-prompt")).toHaveText("What is 47 + 28?");
  await expect(b.locator(".v-prompt")).toHaveText("Select all images with animals");
  // solve B only
  for (const i of [0, 2, 5]) await b.locator(".v-tile").nth(i).click();
  await b.locator("[data-act=verify]").click();
  await expect(b.locator(".v-title")).toHaveText("Verified");
  await expect(a.locator(".v-prompt")).toHaveText("What is 47 + 28?");
  expect(await page.evaluate(() => ({ a: (window as any).__aTokens.length, b: (window as any).__bTokens.length }))).toEqual({ a: 0, b: 1 });
  // destroy A; B keeps its token and UI
  await page.evaluate(() => window.Verity.destroy("#captcha"));
  expect(await page.evaluate(() => window.Verity.getResponse("#captcha2"))).toMatch(/^vfy_/);
  await expect(b.locator(".v-title")).toHaveText("Verified");
  await expect(a.locator(".v-title")).toHaveCount(0);
});

test("responsive: 320px image challenge and 280px expanded arithmetic have no horizontal overflow", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await openHarness(page);
  await mount(page, "pub_image");
  const w = widget(page);
  await expect(w.locator(".v-prompt")).toBeVisible();
  await expect(w.locator(".v-tile")).toHaveCount(9);
  const m320 = await page.evaluate(() => {
    const el = document.querySelector("#captcha") as HTMLElement;
    const root = el.shadowRoot!.querySelector(".v-root") as HTMLElement;
    const tiles = [...el.shadowRoot!.querySelectorAll(".v-tile")];
    const boxes = tiles.map((t) => t.getBoundingClientRect());
    return {
      docScroll: document.documentElement.scrollWidth,
      innerWidth: window.innerWidth,
      hostRight: el.getBoundingClientRect().right,
      rootRight: root.getBoundingClientRect().right,
      tileW: boxes[0].width,
      tileH: boxes[0].height,
      columns: new Set(boxes.map((b) => Math.round(b.top))).size,
    };
  });
  expect(m320.docScroll).toBeLessThanOrEqual(320);
  expect(m320.hostRight).toBeLessThanOrEqual(320);
  expect(m320.rootRight).toBeLessThanOrEqual(320);
  expect(m320.tileW).toBeGreaterThanOrEqual(40);
  expect(m320.tileH).toBeGreaterThanOrEqual(40);
  expect(m320.columns).toBe(3);
  await fullShot(page, "20-mobile-320-image");

  // 280px viewport with expanded arithmetic + error state
  await page.setViewportSize({ width: 280, height: 640 });
  await openHarness(page);
  await mount(page, "pub_arith", { size: "expanded" });
  const w2 = widget(page);
  await expect(w2.locator(".v-prompt")).toHaveText("What is 47 + 28?");
  await page.keyboard.type("70");
  await page.keyboard.press("Enter");
  await expect(w2.locator(".v-err")).toBeVisible();
  const m280 = await page.evaluate(() => {
    const el = document.querySelector("#captcha") as HTMLElement;
    const root = el.shadowRoot!.querySelector(".v-root") as HTMLElement;
    const r = root.getBoundingClientRect();
    const overflows = [...el.shadowRoot!.querySelectorAll(".v-root *")].filter((n) => {
      const b = n.getBoundingClientRect();
      return b.width > 0 && (b.right > r.right + 0.5 || b.left < r.left - 0.5);
    }).length;
    return { docScroll: document.documentElement.scrollWidth, innerWidth: window.innerWidth, rootRight: r.right, overflows };
  });
  expect(m280.docScroll).toBeLessThanOrEqual(280);
  expect(m280.rootRight).toBeLessThanOrEqual(280);
  expect(m280.overflows).toBe(0);
  await fullShot(page, "21-mobile-280-expanded");
});

test("locale from config (hi) localizes UI in the browser", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_hi");
  const w = widget(page);
  await expect(w.locator(".v-title")).toHaveText("चुनौती हल करें");
  await expect(w.locator(".v-prompt")).toHaveText("47 + 28 कितना है?");
  await expect(w.locator("[data-act=verify]")).toHaveText("सत्यापित करें");
  expect(await w.locator(".v-root").getAttribute("lang")).toBe("hi");
});

test("v3 ticket flow: real Argon2id wasm solves ticket in worker, then arithmetic verifies", async ({ page }) => {
  await openHarness(page);
  await page.evaluate(() => {
    const w = window as any;
    const Orig = w.Worker;
    w.__workers = 0;
    w.Worker = class extends Orig {
      constructor(...args: any[]) {
        super(...args);
        w.__workers++;
      }
    };
  });
  await mount(page, "pub_ticket");
  const w = widget(page);
  await expect(w.locator(".v-prompt")).toHaveText("What is 47 + 28?", { timeout: 15000 });
  await page.keyboard.type("75");
  await page.keyboard.press("Enter");
  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);
  expect(await page.evaluate(() => (window as any).__errors.length)).toBe(0);
  expect(await page.evaluate(() => (window as any).__workers)).toBeGreaterThanOrEqual(1);
});

test("customization: floating trigger, shape, density, position and accent", async ({ page }) => {
  await openHarness(page);
  await mount(page, "pub_arith", {
    verificationMode: "checkbox",
    trigger: "floating",
    shape: "pill",
    density: "compact",
    position: "top-left",
    accent: "#0ea5e9",
  });
  const w = widget(page);
  const root = w.locator(".v-root");
  await expect(root).toHaveAttribute("data-state", "idle");
  await expect(root).toHaveAttribute("data-shape", "pill");
  await expect(root).toHaveAttribute("data-density", "compact");
  await expect(root).toHaveAttribute("data-position", "top-left");
  await expect(root).toHaveAttribute("data-trigger", "floating");
  await expect(root).toHaveAttribute("data-float", "closed");
  await expect(w.locator(".v-fab")).toBeVisible();
  await expect(w.locator(".v-float-panel")).toHaveCount(0);
  const fabBg = await w.locator(".v-fab").evaluate((el) => getComputedStyle(el).backgroundColor);
  expect(fabBg).toBe("rgb(14, 165, 233)");
  await expectA11y(page, "floating trigger corner button");

  await w.locator(".v-fab").click();
  await expect(root).toHaveAttribute("data-float", "open");
  const panel = w.locator(".v-float-panel");
  await expect(panel).toBeVisible();
  const radius = await panel.evaluate((el) => parseFloat(getComputedStyle(el).borderRadius));
  expect(radius).toBeGreaterThan(100);
  await expectA11y(page, "floating panel checkbox");

  await panel.locator("[data-act=start]").click();
  const dialog = w.locator(".v-dialog");
  await expect(dialog).toBeVisible();
  await expect(dialog.locator(".v-prompt")).toHaveText("What is 47 + 28?");
  await page.keyboard.type("75");
  await page.keyboard.press("Enter");
  await expect(w.locator(".v-title")).toHaveText("Verified");
  await expect.poll(() => page.evaluate(() => (window as any).__tokens.length)).toBe(1);

  // reset returns to the idle checkbox inside the open panel; the close control collapses to the FAB.
  await page.evaluate(() => (window as any).__widget.reset());
  await expect(root).toHaveAttribute("data-state", "idle");
  await panel.locator("[data-act=float-close]").click();
  await expect(root).toHaveAttribute("data-float", "closed");
  await expect(w.locator(".v-fab")).toBeVisible();
  await expect(w.locator(".v-float-panel")).toHaveCount(0);
});
