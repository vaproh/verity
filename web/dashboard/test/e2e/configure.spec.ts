import { test, expect, type Page } from "@playwright/test";
import { loginAPI, loginUI, resetMock, topAction } from "./helpers";

test.beforeEach(async ({ request }) => {
  await resetMock(request);
});

async function openChallenges(page: Page): Promise<void> {
  await loginUI(page);
  await page.goto("/admin/#/challenges");
  await expect(page.locator(".toggle-row", { hasText: "Passive approval" })).toBeVisible();
}

function groupField(page: Page, label: string) {
  return page.locator(".field").filter({ has: page.locator(".field__label", { hasText: label }) });
}

function provider(page: Page, title: string) {
  return page.locator(".provider-block").filter({ has: page.locator(".provider-block__title", { hasText: new RegExp(`^${title}$`) }) });
}

// ---------------------------------------------------------------------------
// Challenges
// ---------------------------------------------------------------------------

test("challenges: edits policy, providers and origins, then persists via PATCH config", async ({ page }) => {
  await openChallenges(page);
  const status = page.locator(".save-bar__status");

  const passive = page.locator(".toggle-row", { hasText: "Passive approval" }).getByRole("switch");
  const audioAlt = page.locator(".toggle-row", { hasText: "Audio alternative" }).getByRole("switch");
  await expect(passive).toHaveAttribute("aria-checked", "true");
  await passive.click();
  await audioAlt.click();
  await expect(passive).toHaveAttribute("aria-checked", "false");
  await expect(status).toContainText("Unsaved changes");
  await expect(status).toHaveClass(/save-bar__status--dirty/);
  await expect(page.locator(".save-bar").getByRole("button", { name: "Save changes" })).toBeEnabled();
  await expect(topAction(page).getByRole("button", { name: "Save changes" })).toBeEnabled();

  // Manual per-site override: always require an image challenge.
  await groupField(page, "Always require a challenge").locator("select").selectOption("image");

  await groupField(page, "Interactive challenge order").locator(".chip", { hasText: "Audio" }).click();
  await expect(groupField(page, "Interactive challenge order").locator("input").nth(3)).toBeChecked();
  await groupField(page, "Interactive challenge order").locator(".chip", { hasText: "Audio" }).click();
  await expect(groupField(page, "Interactive challenge order").locator("input").nth(3)).not.toBeChecked();

  // Origins and hostnames.
  await page.getByLabel("Allowed origins").fill("https://shop.example.com\nhttps://checkout.example.com/");
  await expect(page.locator(".card", { hasText: "Where this key may be used" })).toContainText("2 origins allowed");
  await page.getByLabel("Extra hostnames").fill("shop.example.com");

  // Providers.
  const pow = provider(page, "Proof of work");
  await pow.getByLabel("Argon2id memory difficulty value").fill("10");
  await expect(pow.locator("input[type=range]")).toHaveValue("10");

  const arith = provider(page, "Arithmetic");
  await arith.locator(".chip", { hasText: "Subtraction" }).click();
  await arith.getByRole("radiogroup", { name: "Arithmetic difficulty" }).getByText("Medium", { exact: true }).click();

  const image = provider(page, "Image");
  await image.getByLabel("Mode").selectOption("odd_one_out");
  await image.getByRole("radiogroup", { name: "Image grid size" }).getByText("6 tiles").click();
  await image.getByLabel("Max attempts (1–10)").fill("5");
  await image.locator(".chip", { hasText: "Food" }).click();
  // Restrict image challenges to a specific asset pack.
  await image.locator(".field", { hasText: "Asset packs" }).locator(".chip", { hasText: "builtin/fauna" }).click();

  const text = provider(page, "Text recognition");
  await text.getByLabel("Text length value").fill("7");
  await text.getByLabel("Font").selectOption("mono");
  await text.getByRole("radiogroup", { name: "Text background" }).getByText("Dark", { exact: true }).click();
  await text.getByLabel("Max attempts (1–10)").fill("4");

  const audio = provider(page, "Audio");
  await audio.getByLabel("Language").selectOption("es");
  await audio.getByLabel("Audio length value").fill("6");
  await audio.getByLabel("Max attempts (1–10)").fill("2");

  const patchPromise = page.waitForRequest((r) => r.method() === "PATCH" && r.url().includes("/api/v1/admin/sites/site_nimbus"));
  const responsePromise = page.waitForResponse((r) => r.request().method() === "PATCH" && r.url().includes("/api/v1/admin/sites/site_nimbus"));
  await page.locator(".save-bar").getByRole("button", { name: "Save changes" }).click();
  const patch = await patchPromise;
  const body = patch.postDataJSON();
  expect(Object.keys(body.config).sort()).toEqual(["challenge", "hostnames", "origins"]);
  expect(body.config.origins).toEqual(["https://shop.example.com", "https://checkout.example.com"]);
  expect(body.config.hostnames).toEqual(["shop.example.com"]);
  const ch = body.config.challenge;
  expect(ch.passive_approval).toBe(false);
  expect(ch.force_challenge).toBe("image");
  expect(ch.audio_alternative).toBe(false);
  expect(ch.interactive_order).toEqual(["arithmetic", "image", "text"]);
  expect(ch.strong_order).toEqual(["cognitive", "image", "text"]);
  expect(ch.pow.difficulty).toBe(10);
  expect(ch.arithmetic).toEqual({ operations: ["add", "mul"], difficulty: "medium" });
  expect(ch.image.mode).toBe("odd_one_out");
  expect(ch.image.grid_size).toBe(6);
  expect(ch.image.max_attempts).toBe(5);
  expect(ch.image.categories).toEqual(["animals", "vehicles", "nature", "objects", "architecture", "household"]);
  expect(ch.image.packs).toEqual(["builtin/fauna"]);
  expect(ch.text).toEqual({ length: 7, font: "mono", background: "dark", max_attempts: 4 });
  expect(ch.audio).toEqual({ language: "es", length: 6, max_attempts: 2 });
  expect((await responsePromise).status()).toBe(200);
  await expect(page.locator(".toast").last()).toContainText("Challenge settings saved.");
  await expect(status).toContainText("All changes saved");
  await expect(status).toHaveClass(/save-bar__status--saved/);

  // Reload: everything came from the server.
  await page.reload();
  await expect(page.locator(".toggle-row", { hasText: "Passive approval" }).getByRole("switch")).toHaveAttribute("aria-checked", "false");
  await expect(page.locator(".toggle-row", { hasText: "Audio alternative" }).getByRole("switch")).toHaveAttribute("aria-checked", "false");
  await expect(groupField(page, "Always require a challenge").locator("select")).toHaveValue("image");
  await expect(page.getByLabel("Allowed origins")).toHaveValue("https://shop.example.com\nhttps://checkout.example.com");
  await expect(page.getByLabel("Extra hostnames")).toHaveValue("shop.example.com");
  await expect(provider(page, "Proof of work").getByLabel("Argon2id memory difficulty value")).toHaveValue("10");
  await expect(provider(page, "Arithmetic").locator(".chip", { hasText: "Subtraction" }).locator("input")).not.toBeChecked();
  await expect(provider(page, "Arithmetic").getByRole("radio", { name: "Medium" })).toBeChecked();
  await expect(provider(page, "Image").getByLabel("Mode")).toHaveValue("odd_one_out");
  await expect(provider(page, "Image").getByRole("radio", { name: "6 tiles" })).toBeChecked();
  await expect(provider(page, "Image").getByLabel("Max attempts (1–10)")).toHaveValue("5");
  await expect(provider(page, "Image").locator(".chip", { hasText: "Food" }).locator("input")).not.toBeChecked();
  await expect(provider(page, "Image").locator(".field", { hasText: "Asset packs" }).locator(".chip", { hasText: "builtin/fauna" }).locator("input")).toBeChecked();
  await expect(provider(page, "Text recognition").getByLabel("Font")).toHaveValue("mono");
  await expect(provider(page, "Text recognition").getByRole("radio", { name: "Dark" })).toBeChecked();
  await expect(provider(page, "Audio").getByLabel("Language")).toHaveValue("es");
  await expect(provider(page, "Audio").getByLabel("Audio length value")).toHaveValue("6");
  await expect(page.locator(".save-bar__status")).toContainText("All changes saved");
});

test("challenges: blocks invalid selections and bad origins, and Discard reverts edits", async ({ page }) => {
  await openChallenges(page);
  let patchCount = 0;
  page.on("request", (r) => {
    if (r.method() === "PATCH") patchCount += 1;
  });

  const interactive = groupField(page, "Interactive challenge order");
  for (const label of ["Arithmetic", "Image", "Text"]) await interactive.locator(".chip", { hasText: label }).click();
  await page.locator(".save-bar").getByRole("button", { name: "Save changes" }).click();

  await expect(interactive.locator(".field__error")).toHaveText("Choose at least one interactive challenge.");
  await expect(page.locator(".callout--warn")).toContainText("Some settings need attention");
  await expect(page.locator(".save-bar__status")).toContainText("Choose at least one interactive challenge.");

  await page.getByLabel("Allowed origins").fill("ftp://bad.example\nhttps://ok.example.com/path");
  await expect(page.locator(".inline-error").first()).toContainText("is not an origin like https://app.example.com");
  await expect(page.locator(".inline-error")).toHaveCount(2);
  await page.locator(".save-bar").getByRole("button", { name: "Save changes" }).click();
  await expect(page.locator(".save-bar__status")).toHaveText("Fix 3 highlighted settings");
  expect(patchCount).toBe(0);

  // Discard restores the saved state.
  await page.locator(".save-bar").getByRole("button", { name: "Discard" }).click();
  await expect(page.locator(".save-bar__status")).toContainText("All changes saved");
  await expect(groupField(page, "Interactive challenge order").locator("input").nth(0)).toBeChecked();
  await expect(groupField(page, "Interactive challenge order").locator("input").nth(1)).toBeChecked();
  await expect(groupField(page, "Interactive challenge order").locator("input").nth(2)).toBeChecked();
  await expect(page.getByLabel("Allowed origins")).toHaveValue("");
  await expect(page.locator(".inline-error")).toHaveCount(0);
});

test("challenges: surfaces a server-side validation error without losing edits", async ({ page }) => {
  await openChallenges(page);
  // Bypass client checks by intercepting PATCH with a 422 for one attempt.
  let intercepted = 0;
  await page.route("**/api/v1/admin/sites/site_nimbus", async (route) => {
    if (route.request().method() === "PATCH" && intercepted === 0) {
      intercepted += 1;
      await route.fulfill({ status: 422, contentType: "application/json", body: JSON.stringify({ error: { code: "invalid_request", message: "risk.thresholds must be strictly ascending" } }) });
      return;
    }
    await route.continue();
  });
  await provider(page, "Proof of work").getByLabel("Argon2id memory difficulty value").fill("6");
  await page.locator(".save-bar").getByRole("button", { name: "Save changes" }).click();
  await expect(page.locator(".callout--danger")).toContainText("Couldn’t save changes");
  await expect(page.locator(".callout--danger")).toContainText("risk.thresholds must be strictly ascending");
  await expect(page.locator(".save-bar__status")).toContainText("Couldn’t save");
  // The edit is still there and can be saved again.
  await expect(provider(page, "Proof of work").getByLabel("Argon2id memory difficulty value")).toHaveValue("6");
  await page.locator(".save-bar").getByRole("button", { name: "Save changes" }).click();
  await expect(page.locator(".save-bar__status")).toContainText("All changes saved");
  await expect(page.locator(".callout--danger")).toHaveCount(0);
});

test("challenges: configures cognitive puzzles and validates max attempts", async ({ page }) => {
  await openChallenges(page);
  const status = page.locator(".save-bar__status");
  const force = groupField(page, "Always require a challenge").locator("select");
  await expect(force.locator("option[value='cognitive']")).toHaveText("Cognitive puzzle");

  const interactive = groupField(page, "Interactive challenge order");
  await expect(interactive.locator(".chip", { hasText: "Cognitive puzzle" }).locator("input")).not.toBeChecked();
  const strong = groupField(page, "Strong verification order");
  await expect(strong.locator(".chip", { hasText: "Cognitive puzzle" }).locator("input")).toBeChecked();

  const cog = provider(page, "Cognitive puzzles");
  await expect(cog).toBeVisible();
  const families = cog.getByRole("group", { name: "Cognitive puzzle families" });
  const familyLabels: [string, string, string][] = [
    ["Hidden object count", "hidden_clicks", "Count how many hidden objects appear in the scene."],
    ["Trace the line", "path_trace", "Follow a tangled line to find where it ends."],
    ["Match rotation", "rotate_match", "Pick the shape that matches after it is rotated."],
    ["Order by size", "click_order", "Click the shapes in order from smallest to largest."],
    ["Count the shapes", "dot_count", "Count the shapes shown and choose the right number."],
    ["Complete the pattern", "block_fit", "Choose the block that completes the pattern."],
    ["Slide to fit", "slider_fit", "Slide the puzzle piece into the matching gap."],
    ["Sequence recall", "sequence_recall", "Tiles light in order; click them in the same order."],
  ];
  await expect(families.locator(".chip")).toHaveCount(8);
  for (const [label, value, desc] of familyLabels) {
    const chip = families.locator(".chip", { hasText: label });
    await expect(chip.locator("input")).toHaveValue(value);
    await expect(chip).toContainText(desc);
  }
  await expect(cog.locator(".field__hint", { hasText: "leave empty to use all eight" })).toBeVisible();
  await expect(cog.getByRole("radio", { name: "Single puzzle" })).toBeChecked();
  await expect(cog.getByLabel("Max attempts (1–5)")).toHaveValue("3");

  let patchCount = 0;
  page.on("request", (r) => {
    if (r.method() === "PATCH") patchCount += 1;
  });
  await force.selectOption("cognitive");
  for (const [label] of familyLabels) await families.locator(".chip", { hasText: label }).click();
  for (const [label] of familyLabels) await expect(families.locator(".chip", { hasText: label }).locator("input")).toBeChecked();
  await cog.getByRole("radiogroup", { name: "Cognitive puzzle chain" }).getByText("Two-puzzle chain", { exact: true }).click();
  await cog.getByLabel("Max attempts (1–5)").fill("6");
  await page.locator(".save-bar").getByRole("button", { name: "Save changes" }).click();
  await expect(groupField(page, "Max attempts (1–5)").locator(".field__error")).toHaveText("Cognitive max attempts must be between 1 and 5.");
  await expect(status).toContainText("Cognitive max attempts must be between 1 and 5.");
  expect(patchCount).toBe(0);

  await cog.getByLabel("Max attempts (1–5)").fill("4");
  await expect(groupField(page, "Max attempts (1–5)").locator(".field__error")).toBeHidden();
  const patchPromise = page.waitForRequest((r) => r.method() === "PATCH" && r.url().includes("/api/v1/admin/sites/site_nimbus"));
  const responsePromise = page.waitForResponse((r) => r.request().method() === "PATCH" && r.url().includes("/api/v1/admin/sites/site_nimbus"));
  await page.locator(".save-bar").getByRole("button", { name: "Save changes" }).click();
  const body = (await patchPromise).postDataJSON();
  expect(Object.keys(body.config).sort()).toEqual(["challenge", "hostnames", "origins"]);
  expect(body.config.challenge.force_challenge).toBe("cognitive");
  expect(body.config.challenge.strong_order).toEqual(["cognitive", "image", "text"]);
  expect(body.config.challenge.cognitive).toEqual({
    families: familyLabels.map(([, value]) => value),
    chain: 2,
    max_attempts: 4,
  });
  expect((await responsePromise).status()).toBe(200);
  await expect(page.locator(".toast").last()).toContainText("Challenge settings saved.");
  await expect(status).toContainText("All changes saved");

  // Reload: the cognitive puzzle controls come back from the server.
  await page.reload();
  await expect(page.locator(".toggle-row", { hasText: "Passive approval" })).toBeVisible();
  await expect(groupField(page, "Always require a challenge").locator("select")).toHaveValue("cognitive");
  const reloaded = provider(page, "Cognitive puzzles");
  for (const [label] of familyLabels) await expect(reloaded.locator(".chip", { hasText: label }).locator("input")).toBeChecked();
  await expect(reloaded.getByRole("radio", { name: "Two-puzzle chain" })).toBeChecked();
  await expect(reloaded.getByLabel("Max attempts (1–5)")).toHaveValue("4");
  await expect(groupField(page, "Strong verification order").locator(".chip", { hasText: "Cognitive puzzle" }).locator("input")).toBeChecked();

  // No horizontal overflow at a narrow viewport.
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(reloaded).toBeVisible();
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);

  // All eight families stay readable at a 280px viewport.
  await page.setViewportSize({ width: 280, height: 844 });
  await expect(reloaded.getByRole("group", { name: "Cognitive puzzle families" }).locator(".chip")).toHaveCount(8);
  for (const [label] of familyLabels) await expect(reloaded.locator(".chip", { hasText: label })).toBeVisible();
  const narrowOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(narrowOverflow).toBeLessThanOrEqual(0);
});

test("challenges: mock validates cognitive family lists", async ({ page }) => {
  const csrf = await loginAPI(page);
  const patchFamilies = (families: string[]) =>
    page.request.patch("/api/v1/admin/sites/site_nimbus", {
      headers: { "X-CSRF-Token": csrf },
      data: { config: { challenge: { cognitive: { families, chain: 1, max_attempts: 3 } } } },
    });
  const allFamilies = ["hidden_clicks", "path_trace", "rotate_match", "click_order", "dot_count", "block_fit", "slider_fit", "sequence_recall"];
  const tooMany = await patchFamilies([...allFamilies, "hidden_clicks"]);
  expect(tooMany.status()).toBe(422);
  expect((await tooMany.json()).error.message).toContain("at most 8 entries");
  const dup = await patchFamilies(["hidden_clicks", "hidden_clicks"]);
  expect(dup.status()).toBe(422);
  expect((await dup.json()).error.message).toContain("must not contain duplicates");
  const unknown = await patchFamilies(["bogus"]);
  expect(unknown.status()).toBe(422);
  expect((await unknown.json()).error.message).toContain('unsupported family "bogus"');
  const ok = await patchFamilies(allFamilies);
  expect(ok.status()).toBe(200);
  const detail = await page.request.get("/api/v1/admin/sites/site_nimbus");
  expect((await detail.json()).config.challenge.cognitive).toEqual({
    families: allFamilies,
    chain: 1,
    max_attempts: 3,
  });
});

// ---------------------------------------------------------------------------
// Appearance
// ---------------------------------------------------------------------------

async function openAppearance(page: Page): Promise<void> {
  await loginUI(page);
  await page.goto("/admin/#/appearance");
  await expect(page.locator("[data-preview-mount]")).toHaveAttribute("data-rendered", "1");
}

test("appearance: live preview follows unsaved edits and saves the widget config", async ({ page }) => {
  await openAppearance(page);
  const mount = page.locator("[data-preview-mount]");
  const note = page.locator("[data-preview-note]");
  const status = page.locator(".save-bar__status");
  await expect(mount).toHaveAttribute("data-render-theme", "light");
  await expect(mount).toHaveAttribute("data-render-primary", "#6366f1");
  await expect(note).toHaveText("Auto → light on paper canvas");

  // Theme + canvas interplay.
  await page.getByRole("radiogroup", { name: "Widget theme" }).getByText("Dark", { exact: true }).click();
  await expect(mount).toHaveAttribute("data-render-theme", "dark");
  await expect(note).toHaveText("Dark widget on paper canvas");
  await page.getByRole("radiogroup", { name: "Preview canvas background" }).getByText("Ink", { exact: true }).click();
  await expect(page.locator(".preview-canvas")).toHaveClass(/preview-canvas--ink/);
  await page.getByRole("radiogroup", { name: "Widget theme" }).getByText("Auto", { exact: true }).click();
  await expect(mount).toHaveAttribute("data-render-theme", "dark");
  await expect(note).toHaveText("Auto → dark on ink canvas");
  await page.getByRole("radiogroup", { name: "Preview canvas background" }).getByText("Checker", { exact: true }).click();
  await expect(page.locator(".preview-canvas")).toHaveClass(/preview-canvas--checker/);
  await expect(mount).toHaveAttribute("data-render-theme", "light");
  await page.getByRole("radiogroup", { name: "Preview canvas background" }).getByText("Paper", { exact: true }).click();

  // Presets update the color inputs and the preview.
  await page.locator('.preset-btn[data-preset="emerald"]').click();
  await expect(page.locator('[data-color-text="primary"]')).toHaveValue("#059669");
  await expect(mount).toHaveAttribute("data-render-primary", "#059669");
  await expect(status).toContainText("Unsaved changes");

  // Invalid hex is flagged and blocks saving; a valid one updates the preview.
  const primary = page.locator('[data-color-text="primary"]');
  await primary.fill("#12345");
  const invalidRow = page.locator(".color-row--invalid");
  await expect(invalidRow).toHaveCount(1);
  await expect(invalidRow.locator(".color-row__error")).toContainText("Use a hex color like #4f46e5");
  await page.locator(".save-bar").getByRole("button", { name: "Save changes" }).click();
  await expect(page.locator(".toast").last()).toContainText("Fix the highlighted fields before saving.");
  await expect(status).toContainText("Fix the highlighted fields");
  await primary.fill("");
  await primary.pressSequentially("#112233", { delay: 5 });
  await expect(page.locator(".color-row--invalid")).toHaveCount(0);
  await expect(mount).toHaveAttribute("data-render-primary", "#112233");

  // Remaining controls.
  await page.getByRole("radiogroup", { name: "Widget size" }).getByText("Expanded", { exact: true }).click();
  await page.getByRole("radiogroup", { name: "Verification flow" }).getByText("Inline", { exact: true }).click();
  await expect(mount).toHaveAttribute("data-render-size", "expanded");
  await page.getByLabel("Corner radius in pixels").fill("20");
  await expect(mount).toHaveAttribute("data-render-radius", "20");
  await page.getByRole("radiogroup", { name: "Widget trigger" }).getByText("Floating button", { exact: true }).click();
  await page.getByRole("radiogroup", { name: "Widget density" }).getByText("Spacious", { exact: true }).click();
  await page.getByRole("radiogroup", { name: "Widget shape" }).getByText("Pill", { exact: true }).click();
  await page.getByLabel("Accent hex value").fill("#334155");
  await page.locator(".toggle-row", { hasText: "Success animation" }).getByRole("switch").click();
  await expect(mount).toHaveAttribute("data-render-trigger", "floating");
  await expect(mount).toHaveAttribute("data-render-density", "spacious");
  await expect(mount).toHaveAttribute("data-render-shape", "pill");
  await expect(mount).toHaveAttribute("data-render-accent", "#334155");
  await expect(mount).toHaveAttribute("data-render-success", "false");
  await expect(page.locator(".preview-floating")).toBeVisible();
  await page.getByLabel("Language").selectOption("fr");
  await page.getByLabel("Font family").fill('"IBM Plex Sans", sans-serif');
  await page.getByLabel("Logo URL").fill("/brand-mark.png");
  await page.getByLabel("Background CSS").fill("#fafafa");
  await page.locator(".toggle-row", { hasText: "Show Verity branding" }).getByRole("switch").click();

  const reqPromise = page.waitForRequest((r) => r.method() === "PATCH" && r.url().includes("/api/v1/admin/sites/site_nimbus"));
  await page.locator(".save-bar").getByRole("button", { name: "Save changes" }).click();
  const payload = (await reqPromise).postDataJSON();
  expect(Object.keys(payload.config)).toEqual(["widget"]);
  expect(payload.config.widget).toEqual({
    theme: "auto",
    size: "expanded",
    verification_mode: "inline",
    trigger: "floating",
    density: "spacious",
    shape: "pill",
    position: "bottom-right",
    accent: "#334155",
    success_animation: false,
    branding: false,
    locale: "fr",
    colors: { primary: "#112233", background: "#ffffff", text: "#14201b", border: "#dce7e1", muted: "#5d7168", success: "#15803d", error: "#dc2626" },
    font: '"IBM Plex Sans", sans-serif',
    radius: 20,
    logo: "/brand-mark.png",
    background: "#fafafa",
  });
  await expect(page.locator(".toast").last()).toContainText("Appearance saved.");
  await expect(status).toContainText("All changes saved");

  // Persisted after reload; the preview renders with the saved values.
  await page.reload();
  await expect(page.locator("[data-preview-mount]")).toHaveAttribute("data-rendered", "1");
  await expect(page.locator("[data-preview-mount]")).toHaveAttribute("data-render-primary", "#112233");
  await expect(page.locator("[data-preview-mount]")).toHaveAttribute("data-render-size", "expanded");
  await expect(page.locator("[data-preview-mount]")).toHaveAttribute("data-render-radius", "20");
  await expect(page.locator("[data-preview-mount]")).toHaveAttribute("data-render-trigger", "floating");
  await expect(page.locator("[data-preview-mount]")).toHaveAttribute("data-render-density", "spacious");
  await expect(page.locator("[data-preview-mount]")).toHaveAttribute("data-render-shape", "pill");
  await expect(page.locator("[data-preview-mount]")).toHaveAttribute("data-render-accent", "#334155");
  await expect(page.locator("[data-preview-mount]")).toHaveAttribute("data-render-success", "false");
  await expect(page.locator(".preview-floating")).toBeVisible();
  await expect(page.locator('[data-color-text="primary"]')).toHaveValue("#112233");
  await expect(page.getByRole("radio", { name: "Expanded" })).toBeChecked();
  await expect(page.getByRole("radio", { name: "Inline", exact: true })).toBeChecked();
  await expect(page.getByRole("radio", { name: "Floating button", exact: true })).toBeChecked();
  await expect(page.getByRole("radio", { name: "Spacious", exact: true })).toBeChecked();
  await expect(page.getByRole("radio", { name: "Pill", exact: true })).toBeChecked();
  await expect(page.getByLabel("Accent hex value")).toHaveValue("#334155");
  await expect(page.locator(".toggle-row", { hasText: "Success animation" }).getByRole("switch")).toHaveAttribute("aria-checked", "false");
  await expect(page.getByLabel("Corner radius in pixels")).toHaveValue("20");
  await expect(page.getByLabel("Language")).toHaveValue("fr");
  await expect(page.getByLabel("Font family")).toHaveValue('"IBM Plex Sans", sans-serif');
  await expect(page.getByLabel("Logo URL")).toHaveValue("/brand-mark.png");
  await expect(page.getByLabel("Background CSS")).toHaveValue("#fafafa");
  await expect(page.locator(".toggle-row", { hasText: "Show Verity branding" }).getByRole("switch")).toHaveAttribute("aria-checked", "false");
  await expect(page.locator(".save-bar__status")).toContainText("All changes saved");
});

test("appearance: Reset to saved and Restore defaults only affect the editor until saved", async ({ page }) => {
  await openAppearance(page);
  const mount = page.locator("[data-preview-mount]");
  const status = page.locator(".save-bar__status");

  await page.locator('.preset-btn[data-preset="rose"]').click();
  await expect(page.locator('[data-color-text="primary"]')).toHaveValue("#e11d48");
  await expect(mount).toHaveAttribute("data-render-primary", "#e11d48");
  await expect(status).toContainText("Unsaved changes");

  await page.locator(".save-bar").getByRole("button", { name: "Reset to saved" }).click();
  await expect(page.locator('[data-color-text="primary"]')).toHaveValue("#6366f1");
  await expect(mount).toHaveAttribute("data-render-primary", "#6366f1");
  await expect(status).toContainText("All changes saved");

  // Change several things, then restore defaults: the saved config equals defaults, so the editor is clean.
  await page.locator('.preset-btn[data-preset="mono"]').click();
  await page.getByRole("radiogroup", { name: "Widget theme" }).getByText("Dark", { exact: true }).click();
  await page.getByLabel("Corner radius in pixels").fill("4");
  await expect(status).toContainText("Unsaved changes");
  await page.locator(".save-bar").getByRole("button", { name: "Restore defaults" }).click();
  await expect(page.locator('[data-color-text="primary"]')).toHaveValue("#6366f1");
  await expect(page.getByRole("radio", { name: "Auto" })).toBeChecked();
  await expect(page.getByLabel("Corner radius in pixels")).toHaveValue("12");
  await expect(mount).toHaveAttribute("data-render-theme", "light");
  await expect(status).toContainText("All changes saved");
  await expect(page.locator(".save-bar").getByRole("button", { name: "Save changes" })).toBeDisabled();
});

// ---------------------------------------------------------------------------
// Browser intelligence
// ---------------------------------------------------------------------------

async function openIntelligence(page: Page): Promise<void> {
  await loginUI(page);
  await page.goto("/admin/#/intelligence");
  await expect(page.locator(".band-meter")).toBeVisible();
  await expect(page.locator(".decision-row").first()).toBeVisible();
}

test("intelligence: validates thresholds and weights, saves risk config, and persists after reload", async ({ page }) => {
  await openIntelligence(page);
  const status = page.locator(".save-bar__status");
  const threshold = (key: string) => page.locator(`[data-threshold="${key}"]`);

  // Band ranges start at the documented defaults.
  await expect(page.locator(".band-legend__range")).toHaveText(["0–19", "20–39", "40–69", "70–89", "90–100"]);

  // Invalid ordering is rejected client-side with a field error.
  let patchCount = 0;
  page.on("request", (r) => {
    if (r.method() === "PATCH") patchCount += 1;
  });
  await threshold("passive_approve").fill("60");
  await page.locator(".save-bar").getByRole("button", { name: "Save changes" }).click();
  const monitorErr = page.locator(".threshold-field", { has: threshold("monitor") }).locator(".field__error");
  await expect(monitorErr).toHaveText("Must be above Passive approval (60)");
  await expect(page.locator(".callout--warn")).toContainText("Some risk settings need attention");
  expect(patchCount).toBe(0);

  // Fix the thresholds.
  await threshold("passive_approve").fill("15");
  await threshold("monitor").fill("35");
  await threshold("challenge").fill("65");
  await threshold("strong").fill("85");
  await expect(page.locator(".band-legend__range")).toHaveText(["0–14", "15–34", "35–64", "65–84", "85–100"]);
  await expect(monitorErr).toBeHidden();

  // Collectors.
  const network = page.getByRole("switch", { name: "Toggle Network reputation collector" });
  const behavior = page.getByRole("switch", { name: "Toggle Behavior collector" });
  await expect(network).toHaveAttribute("aria-checked", "false");
  await network.click();
  await behavior.click();
  await expect(network).toHaveAttribute("aria-checked", "true");
  await expect(behavior).toHaveAttribute("aria-checked", "false");

  // Weight overrides (inside the disclosure).
  await page.locator(".disclosure > summary", { hasText: "Advanced: signal weights" }).click();
  const addWeight = page.getByRole("button", { name: "Add override" });
  await addWeight.click();
  const rows = page.locator(".weight-row");
  await expect(rows).toHaveCount(1);
  await rows.nth(0).locator("input").nth(0).fill("ua.crawler");
  await rows.nth(0).locator("input").nth(1).fill("2.5");
  await addWeight.click();
  await expect(rows).toHaveCount(2);
  await rows.nth(1).locator("input").nth(0).fill("behavior.token_reuse");
  await rows.nth(1).locator("input").nth(1).fill("12");
  await page.locator(".save-bar").getByRole("button", { name: "Save changes" }).click();
  await expect(rows.nth(1).locator(".weight-row__field").nth(1).locator(".weight-row__error")).toHaveText("Enter a number from 0 to 10.");
  expect(patchCount).toBe(0);

  // A duplicate name is also rejected.
  await rows.nth(1).locator("input").nth(1).fill("0");
  await addWeight.click();
  await rows.nth(2).locator("input").nth(0).fill("ua.crawler");
  await rows.nth(2).locator("input").nth(1).fill("1");
  await page.locator(".save-bar").getByRole("button", { name: "Save changes" }).click();
  await expect(rows.nth(2).locator(".weight-row__field").nth(0).locator(".weight-row__error")).toContainText("already has an override");
  expect(patchCount).toBe(0);
  await rows.nth(2).getByRole("button", { name: /Remove override/ }).click();
  await expect(rows).toHaveCount(2);

  const reqPromise = page.waitForRequest((r) => r.method() === "PATCH" && r.url().includes("/api/v1/admin/sites/site_nimbus"));
  await page.locator(".save-bar").getByRole("button", { name: "Save changes" }).click();
  const payload = (await reqPromise).postDataJSON();
  expect(Object.keys(payload.config)).toEqual(["risk"]);
  expect(payload.config.risk).toEqual({
    thresholds: { passive_approve: 15, monitor: 35, challenge: 65, strong: 85 },
    collectors: { useragent: true, headers: true, browser: true, session: true, behavior: false, network: true },
    weight_overrides: { "ua.crawler": 2.5, "behavior.token_reuse": 0 },
  });
  await expect(page.locator(".toast").last()).toContainText("Risk settings saved.");
  await expect(status).toContainText("All changes saved");

  // Reload: values come back from the server.
  await page.reload();
  await expect(page.locator(".band-meter")).toBeVisible();
  await expect(threshold("passive_approve")).toHaveValue("15");
  await expect(threshold("monitor")).toHaveValue("35");
  await expect(threshold("challenge")).toHaveValue("65");
  await expect(threshold("strong")).toHaveValue("85");
  await expect(page.locator(".band-legend__range")).toHaveText(["0–14", "15–34", "35–64", "65–84", "85–100"]);
  await expect(page.getByRole("switch", { name: "Toggle Network reputation collector" })).toHaveAttribute("aria-checked", "true");
  await expect(page.getByRole("switch", { name: "Toggle Behavior collector" })).toHaveAttribute("aria-checked", "false");
  await page.locator(".disclosure > summary", { hasText: "Advanced: signal weights" }).click();
  const reloadedRows = page.locator(".weight-row");
  await expect(reloadedRows).toHaveCount(2);
  await expect(reloadedRows.nth(0).locator("input").nth(0)).toHaveValue("ua.crawler");
  await expect(reloadedRows.nth(0).locator("input").nth(1)).toHaveValue("2.5");
  await expect(reloadedRows.nth(1).locator("input").nth(0)).toHaveValue("behavior.token_reuse");
  await expect(reloadedRows.nth(1).locator("input").nth(1)).toHaveValue("0");
});

test("intelligence: expands a decision to every signal, including unavailable ones", async ({ page }) => {
  await openIntelligence(page);
  const api = await page.request.get("/api/v1/admin/risk/decisions?site_id=site_nimbus&limit=25");
  const { decisions } = await api.json();
  const rows = page.locator(".decision-row");
  await expect(rows).toHaveCount(decisions.length);

  // First row mirrors the API.
  await expect(rows.first().locator(".score-pill")).toHaveText(String(decisions[0].score));
  const firstExpander = rows.first().locator(".row-expander");
  await expect(firstExpander).toHaveAttribute("aria-expanded", "false");
  await firstExpander.click();
  await expect(firstExpander).toHaveAttribute("aria-expanded", "true");
  const firstDetail = page.locator(".decision-detail").first();
  await expect(firstDetail).toBeVisible();
  const signalRows = firstDetail.locator(".signal-table tbody tr");
  await expect(signalRows).toHaveCount(decisions[0].signals.length);
  await expect(firstDetail).toContainText("ua.present");
  await expect(firstDetail).toContainText("network.reputation");
  await expect(firstDetail).toContainText("Unknown");
  await expect(firstDetail).toContainText("no reputation feed configured");
  await expect(firstDetail.locator(".sig-unavail").first()).toHaveText("unavailable — contributes 0");
  const unavailableRow = firstDetail.locator("tr.is-unavailable").first();
  await expect(unavailableRow).toHaveClass(/is-unavailable/);
  await expect(firstDetail).toContainText("Normal");

  // Collapse again via the row click.
  await rows.first().locator("td").nth(2).click();
  await expect(firstExpander).toHaveAttribute("aria-expanded", "false");
  await expect(page.locator(".decision-detail").first()).toBeHidden();

  // Expand the block decision: confirmed-abuse signals and signed points.
  const blockIndex = decisions.findIndex((d: { band: string }) => d.band === "block");
  expect(blockIndex).toBeGreaterThanOrEqual(0);
  await rows.nth(blockIndex).locator(".row-expander").click();
  const blockDetail = page.locator(".decision-detail").nth(1);
  await expect(blockDetail).toContainText("ua.automation");
  await expect(blockDetail).toContainText("Confirmed abuse");
  await expect(blockDetail.locator(".sig-pts-pos").first()).toContainText("+");
  await expect(blockDetail).toContainText("token reuse");

  // Refresh keeps the table populated.
  const refreshed = page.waitForResponse((r) => r.url().includes("/api/v1/admin/risk/decisions") && r.request().method() === "GET");
  await page.locator(".card", { hasText: "What the engine decided" }).getByRole("button", { name: "Refresh" }).click();
  await refreshed;
  await expect(page.locator(".decision-row")).toHaveCount(decisions.length);
  await expect(page.locator(".decision-detail-row").first()).toBeHidden();
});
