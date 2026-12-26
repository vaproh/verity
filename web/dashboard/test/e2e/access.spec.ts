import { test, expect, type Page } from "@playwright/test";
import { loginAPI, loginUI, resetMock, topAction } from "./helpers";

test.beforeEach(async ({ request }) => {
  await resetMock(request);
});

function cardByTitle(page: Page, title: string) {
  return page.locator("section.card").filter({ has: page.getByRole("heading", { name: title, exact: true }) });
}

async function openAccess(page: Page): Promise<void> {
  await loginUI(page);
  await page.locator(".sidebar").getByRole("link", { name: "Access", exact: true }).click();
  await expect(page).toHaveURL(/#\/access$/);
  await expect(page.getByRole("heading", { name: "Access", exact: true })).toBeVisible();
  await expect(page.locator(".traffic-current")).toBeVisible();
  await expect(page.locator(".integrity-actions").first()).toBeVisible();
  await expect(cardByTitle(page, "Service agent traffic (24h)").locator(".stat-grid")).toBeVisible();
  await expect(cardByTitle(page, "Service check simulator").getByRole("button", { name: "Simulate", exact: true })).toBeVisible();
}

test("access: edits action and agent policy, saves via PATCH and persists after reload", async ({ page }) => {
  await openAccess(page);
  const status = page.locator(".save-bar__status");
  const actionCard = cardByTitle(page, "Action policies");
  const agentCard = cardByTitle(page, "Agent policy");

  // Default action policy.
  const def = actionCard.locator(".policy-block").filter({ hasText: "Default policy" });
  const minAssurance = def.getByRole("radiogroup", { name: "Minimum assurance" });
  await expect(minAssurance.getByRole("radio", { name: "Proof of work" })).toBeChecked();
  await minAssurance.getByText("Strong", { exact: true }).click();
  await expect(minAssurance.getByRole("radio", { name: "Strong" })).toBeChecked();
  await def.getByLabel("Token TTL (seconds)").fill("45");
  const binding = def.getByRole("radiogroup", { name: "Client IP binding" });
  await binding.getByText("Subnet", { exact: true }).click();
  await def.getByLabel("Max tokens per minute").fill("25");
  await expect(status).toContainText("Unsaved changes");
  await expect(status).toHaveClass(/save-bar__status--dirty/);
  await expect(page.locator(".save-bar").getByRole("button", { name: "Save changes" })).toBeEnabled();
  await expect(topAction(page).getByRole("button", { name: "Save changes" })).toBeEnabled();

  // Per-action override.
  await actionCard.getByRole("button", { name: "Add action override" }).click();
  const override = actionCard.locator(".policy-override").nth(0);
  await override.getByLabel("Action name").fill("checkout");
  await override.getByLabel("Minimum assurance").selectOption("strong");
  await override.getByLabel("Token TTL (seconds)").fill("300");
  await override.getByLabel("Client IP binding").selectOption("exact");
  await override.getByLabel("Max tokens per minute").fill("10");
  await override.getByLabel("Max tokens per hour").fill("500");
  await override.getByLabel("Max tokens per day").fill("0");

  // Agent policy defaults.
  const enabled = agentCard.getByRole("switch", { name: "Enable agent policy" });
  await expect(enabled).toHaveAttribute("aria-checked", "true");
  await enabled.click();
  await expect(enabled).toHaveAttribute("aria-checked", "false");
  await enabled.click();
  await expect(enabled).toHaveAttribute("aria-checked", "true");
  const defaultAction = agentCard.getByRole("radiogroup", { name: "Default action" });
  await defaultAction.getByText("Block", { exact: true }).click();
  await agentCard.getByRole("radiogroup", { name: "Default challenge provider" }).getByText("Auto", { exact: true }).click();

  // A limited rule with explicit limits.
  await agentCard.getByRole("button", { name: "Add rule" }).click();
  const limitedRule = agentCard.locator(".policy-override").nth(5);
  await limitedRule.getByLabel("Category").selectOption("browser_automation");
  await limitedRule.getByLabel("Crawler pattern").fill("headless-chrome");
  await limitedRule.getByLabel("Verified").selectOption("false");
  await limitedRule.getByLabel("Action").selectOption("limited");
  await limitedRule.getByLabel("Per minute").fill("12");
  await limitedRule.getByLabel("Per day").fill("240");
  await expect(limitedRule.getByLabel("Challenge provider")).toBeDisabled();

  // A challenge rule with an explicit provider.
  await agentCard.getByRole("button", { name: "Add rule" }).click();
  const challengeRule = agentCard.locator(".policy-override").nth(6);
  await challengeRule.getByLabel("Category").selectOption("scanner");
  await challengeRule.getByLabel("Action").selectOption("challenge");
  await expect(challengeRule.getByLabel("Challenge provider")).toBeEnabled();
  await challengeRule.getByLabel("Challenge provider").selectOption("auto");

  const patchPromise = page.waitForRequest((r) => r.method() === "PATCH" && r.url().includes("/api/v1/admin/sites/site_nimbus"));
  const responsePromise = page.waitForResponse((r) => r.request().method() === "PATCH" && r.url().includes("/api/v1/admin/sites/site_nimbus"));
  await page.locator(".save-bar").getByRole("button", { name: "Save changes" }).click();
  const patch = await patchPromise;
  const body = patch.postDataJSON();
  expect(Object.keys(body.config).sort()).toEqual(["action_policy", "agent_policy"]);
  expect(body.config.action_policy).toEqual({
    default: { min_assurance: "strong", token_ttl_seconds: 45, bind_remoteip: "subnet", max_per_minute: 25, max_per_hour: 1000, max_per_day: 10000 },
    actions: {
      checkout: { min_assurance: "strong", token_ttl_seconds: 300, bind_remoteip: "exact", max_per_minute: 10, max_per_hour: 500, max_per_day: 0 },
    },
  });
  const agent = body.config.agent_policy;
  expect(agent.enabled).toBe(true);
  expect(agent.default_action).toBe("block");
  expect(agent.default_challenge_provider).toBe("auto");
  expect(agent.rules).toHaveLength(7);
  expect(agent.rules[5]).toEqual({
    match: { category: "browser_automation", crawler: "headless-chrome", verified: false },
    action: "limited",
    limits: { per_minute: 12, per_day: 240 },
  });
  expect(agent.rules[6]).toEqual({ match: { category: "scanner" }, action: "challenge", challenge_provider: "auto" });
  expect(body.config.agent_policy.rules[5].challenge_provider).toBeUndefined();
  expect((await responsePromise).status()).toBe(200);
  await expect(page.locator(".toast").last()).toContainText("Access settings saved.");
  await expect(status).toContainText("All changes saved");
  await expect(status).toHaveClass(/save-bar__status--saved/);

  // Reload: every value comes back from the server.
  await page.reload();
  await expect(page.locator(".traffic-current")).toBeVisible();
  const defReloaded = cardByTitle(page, "Action policies").locator(".policy-block").filter({ hasText: "Default policy" });
  await expect(defReloaded.getByRole("radio", { name: "Strong" })).toBeChecked();
  await expect(defReloaded.getByLabel("Token TTL (seconds)")).toHaveValue("45");
  await expect(defReloaded.getByRole("radio", { name: "Subnet" })).toBeChecked();
  await expect(defReloaded.getByLabel("Max tokens per minute")).toHaveValue("25");
  const overrides = cardByTitle(page, "Action policies").locator(".policy-override");
  await expect(overrides).toHaveCount(1);
  await expect(overrides.nth(0).getByLabel("Action name")).toHaveValue("checkout");
  await expect(overrides.nth(0).getByLabel("Minimum assurance")).toHaveValue("strong");
  await expect(overrides.nth(0).getByLabel("Token TTL (seconds)")).toHaveValue("300");
  await expect(overrides.nth(0).getByLabel("Client IP binding")).toHaveValue("exact");
  await expect(overrides.nth(0).getByLabel("Max tokens per minute")).toHaveValue("10");
  await expect(overrides.nth(0).getByLabel("Max tokens per hour")).toHaveValue("500");
  await expect(overrides.nth(0).getByLabel("Max tokens per day")).toHaveValue("0");

  const agentReloaded = cardByTitle(page, "Agent policy");
  await expect(agentReloaded.getByRole("switch", { name: "Enable agent policy" })).toHaveAttribute("aria-checked", "true");
  await expect(agentReloaded.getByRole("radio", { name: "Block" })).toBeChecked();
  await expect(agentReloaded.getByRole("radio", { name: "Auto" })).toBeChecked();
  const rules = agentReloaded.locator(".policy-override");
  await expect(rules).toHaveCount(7);
  const limited = rules.nth(5);
  await expect(limited.getByLabel("Category")).toHaveValue("browser_automation");
  await expect(limited.getByLabel("Crawler pattern")).toHaveValue("headless-chrome");
  await expect(limited.getByLabel("Verified")).toHaveValue("false");
  await expect(limited.getByLabel("Action")).toHaveValue("limited");
  await expect(limited.getByLabel("Per minute")).toHaveValue("12");
  await expect(limited.getByLabel("Per day")).toHaveValue("240");
  const challenge = rules.nth(6);
  await expect(challenge.getByLabel("Category")).toHaveValue("scanner");
  await expect(challenge.getByLabel("Action")).toHaveValue("challenge");
  await expect(challenge.getByLabel("Challenge provider")).toHaveValue("auto");
  await expect(challenge.getByLabel("Challenge provider")).toBeEnabled();
  await expect(page.locator(".save-bar__status")).toContainText("All changes saved");

  // Removing an override sends a replacement actions map with the key omitted.
  await cardByTitle(page, "Action policies").getByRole("button", { name: "Remove action override 1" }).click();
  await expect(page.locator(".save-bar__status")).toContainText("Unsaved changes");
  const removePatch = page.waitForRequest((r) => r.method() === "PATCH" && r.url().includes("/api/v1/admin/sites/site_nimbus"));
  await page.locator(".save-bar").getByRole("button", { name: "Save changes" }).click();
  const removeBody = (await removePatch).postDataJSON();
  expect(Object.keys(removeBody.config)).toEqual(["action_policy"]);
  expect(removeBody.config.action_policy.actions).toEqual({});
  await expect(page.locator(".toast").last()).toContainText("Access settings saved.");
  await page.reload();
  await expect(cardByTitle(page, "Action policies").locator(".policy-override")).toHaveCount(0);
  await expect(cardByTitle(page, "Action policies").getByRole("radio", { name: "Strong" })).toBeChecked();
});

test("access: validates policy fields inline, applies the balanced preset and discards edits", async ({ page }) => {
  await openAccess(page);
  const status = page.locator(".save-bar__status");
  const actionCard = cardByTitle(page, "Action policies");
  const agentCard = cardByTitle(page, "Agent policy");
  let patchCount = 0;
  page.on("request", (r) => {
    if (r.method() === "PATCH") patchCount += 1;
  });

  // Invalid TTL, duplicate action override, an empty-match rule with an invalid
  // limit, and a rule with an over-long crawler pattern.
  const def = actionCard.locator(".policy-block").filter({ hasText: "Default policy" });
  await def.getByLabel("Token TTL (seconds)").fill("2");
  await actionCard.getByRole("button", { name: "Add action override" }).click();
  await actionCard.locator(".policy-override").nth(0).getByLabel("Action name").fill("checkout");
  await actionCard.getByRole("button", { name: "Add action override" }).click();
  const dupRow = actionCard.locator(".policy-override").nth(1);
  await dupRow.getByLabel("Action name").fill("checkout");
  await agentCard.getByRole("button", { name: "Add rule" }).click();
  const emptyMatchRule = agentCard.locator(".policy-override").nth(5);
  await emptyMatchRule.getByLabel("Action").selectOption("limited");
  await emptyMatchRule.getByLabel("Per minute").fill("-1");
  await expect(emptyMatchRule.getByLabel("Per day")).toHaveValue("10000");
  await agentCard.getByRole("button", { name: "Add rule" }).click();
  const crawlerRule = agentCard.locator(".policy-override").nth(6);
  await crawlerRule.getByLabel("Crawler pattern").fill("x".repeat(65));

  await page.locator(".save-bar").getByRole("button", { name: "Save changes" }).click();
  expect(patchCount).toBe(0);
  await expect(page.locator(".callout--warn")).toContainText("Some settings need attention");
  await expect(def.locator(".field").filter({ hasText: "Token TTL (seconds)" }).locator(".field__error")).toHaveText("Enter a whole number from 5 to 900 seconds.");
  await expect(actionCard.locator(".policy-override").nth(1).locator(".field").filter({ hasText: "Action name" }).locator(".field__error")).toHaveText("This action already has an override.");
  await expect(actionCard.locator(".policy-override").nth(0).locator(".field").filter({ hasText: "Action name" }).locator(".field__error")).toBeHidden();
  const emptyAfter = agentCard.locator(".policy-override").nth(5);
  await expect(emptyAfter.locator(".field").filter({ hasText: "Category" }).locator(".field__error")).toHaveText("Choose a category, crawler pattern or verified state.");
  await expect(emptyAfter.locator(".field").filter({ hasText: "Per minute" }).locator(".field__error")).toHaveText("Enter a whole number from 0 to 1000000.");
  await expect(emptyAfter.locator(".field").filter({ hasText: "Per day" }).locator(".field__error")).toBeHidden();
  const crawlerAfter = agentCard.locator(".policy-override").nth(6);
  await expect(crawlerAfter.locator(".field").filter({ hasText: "Crawler pattern" }).locator(".field__error")).toHaveText("Use at most 64 characters.");
  await expect(status).toHaveClass(/save-bar__status--error/);
  await expect(status).toContainText("Fix 5 highlighted settings");

  // Crawler patterns also reject characters the backend does not allow.
  await crawlerAfter.getByLabel("Crawler pattern").fill("bad name");
  await page.locator(".save-bar").getByRole("button", { name: "Save changes" }).click();
  expect(patchCount).toBe(0);
  await expect(crawlerAfter.locator(".field").filter({ hasText: "Crawler pattern" }).locator(".field__error")).toHaveText("Use letters, digits or _ . - only.");

  // Fix them: errors clear as fields are edited.
  await def.getByLabel("Token TTL (seconds)").fill("45");
  await actionCard.locator(".policy-override").nth(1).getByLabel("Action name").fill("refund");
  await emptyAfter.getByLabel("Category").selectOption("scanner");
  await emptyAfter.getByLabel("Per minute").fill("5");
  await crawlerAfter.getByLabel("Crawler pattern").fill("probe");
  await expect(status).toContainText("Unsaved changes");
  await expect(page.locator(".callout--warn")).toHaveCount(0);

  // Balanced preset resets only the agent policy until saved.
  await agentCard.getByRole("button", { name: "Balanced preset" }).click();
  await expect(agentCard.locator(".policy-override")).toHaveCount(5);
  await expect(agentCard.getByRole("radio", { name: "Challenge" })).toBeChecked();
  await expect(agentCard.getByRole("radio", { name: "Proof of work" })).toBeChecked();
  const presetRule = agentCard.locator(".policy-override").nth(1);
  await expect(presetRule.getByLabel("Category")).toHaveValue("ai_search");
  await expect(presetRule.getByLabel("Verified")).toHaveValue("false");
  await expect(presetRule.getByLabel("Action")).toHaveValue("challenge");
  const presetLimited = agentCard.locator(".policy-override").nth(3);
  await expect(presetLimited.getByLabel("Category")).toHaveValue("ai_search");
  await expect(presetLimited.getByLabel("Verified")).toHaveValue("true");
  await expect(presetLimited.getByLabel("Action")).toHaveValue("limited");
  await expect(presetLimited.getByLabel("Per minute")).toHaveValue("60");
  await expect(presetLimited.getByLabel("Per day")).toHaveValue("10000");
  await expect(actionCard.locator(".policy-override")).toHaveCount(2);
  await expect(status).toContainText("Unsaved changes");
  expect(patchCount).toBe(0);

  // Discard restores the saved state.
  await page.locator(".save-bar").getByRole("button", { name: "Discard" }).click();
  await expect(status).toContainText("All changes saved");
  await expect(def.getByLabel("Token TTL (seconds)")).toHaveValue("120");
  await expect(actionCard.locator(".policy-override")).toHaveCount(0);
  await expect(agentCard.locator(".policy-override")).toHaveCount(5);
  await expect(status).not.toHaveClass(/save-bar__status--error/);
  await expect(page.locator(".field__error:not([hidden])")).toHaveCount(0);
});

test("access: switches traffic mode manually with PUT and returns to Auto", async ({ page }) => {
  await openAccess(page);
  const trafficCard = cardByTitle(page, "Traffic mode");
  await expect(trafficCard.locator(".traffic-current__mode")).toHaveText("Normal");
  await expect(trafficCard.locator(".traffic-current .pill")).toHaveText("Automatic");
  await expect(trafficCard.getByRole("button", { name: "Auto", exact: true })).toBeDisabled();

  const putPromise = page.waitForRequest((r) => r.method() === "PUT" && r.url().includes("/api/v1/admin/sites/site_nimbus/traffic"));
  const resPromise = page.waitForResponse((r) => r.request().method() === "PUT" && r.url().includes("/api/v1/admin/sites/site_nimbus/traffic"));
  await trafficCard.getByRole("button", { name: "Guarded", exact: true }).click();
  const put = await putPromise;
  expect(put.postDataJSON()).toEqual({ mode: "guarded" });
  expect(put.headers()["x-csrf-token"]).toBeTruthy();
  expect((await resPromise).status()).toBe(200);
  await expect(trafficCard.locator(".traffic-current__mode")).toHaveText("Guarded");
  await expect(trafficCard.locator(".traffic-current .pill")).toHaveText("Manual");
  await expect(trafficCard.getByRole("button", { name: "Guarded", exact: true })).toBeDisabled();
  await expect(trafficCard.getByRole("button", { name: "Auto", exact: true })).toBeEnabled();
  await expect(page.locator(".toast").last()).toContainText("Traffic mode set to Guarded (manual).");

  // Manual mode survives a reload.
  await page.reload();
  await expect(page.locator(".traffic-current__mode")).toHaveText("Guarded");
  await expect(page.locator(".traffic-current .pill")).toHaveText("Manual");

  // Auto reset sends an empty mode.
  const autoPut = page.waitForRequest((r) => r.method() === "PUT" && r.url().includes("/api/v1/admin/sites/site_nimbus/traffic"));
  const autoRes = page.waitForResponse((r) => r.request().method() === "PUT" && r.url().includes("/api/v1/admin/sites/site_nimbus/traffic"));
  await page.getByRole("button", { name: "Auto", exact: true }).click();
  expect((await autoPut).postDataJSON()).toEqual({ mode: "" });
  expect((await autoRes).status()).toBe(200);
  await expect(page.locator(".traffic-current__mode")).toHaveText("Normal");
  await expect(page.locator(".traffic-current .pill")).toHaveText("Automatic");
  await expect(page.locator(".toast").last()).toContainText("Traffic mode returned to automatic.");

  await page.reload();
  await expect(page.locator(".traffic-current__mode")).toHaveText("Normal");
  await expect(page.locator(".traffic-current .pill")).toHaveText("Automatic");
});

test("access: creates, copies and deletes integrity checks", async ({ page }) => {
  await openAccess(page);
  const origin = new URL(page.url()).origin;
  const integrityCard = cardByTitle(page, "Integrity checks");
  await expect(integrityCard).toContainText("Canary markers for automated probing. Any access to a marker records a hit and can trigger traffic mode escalation.");
  await expect(integrityCard.locator("tbody tr")).toHaveCount(2);
  await expect(integrityCard.locator("tbody tr").nth(0)).toContainText("Support footer field");
  await expect(integrityCard.locator("tbody tr").nth(0)).toContainText("3");

  // Empty label is rejected inline without a request.
  let postCount = 0;
  page.on("request", (r) => {
    if (r.method() === "POST" && r.url().endsWith("/integrity")) postCount += 1;
  });
  const form = integrityCard.locator("form");
  const labelField = form.locator(".field").nth(0);
  await form.getByRole("button", { name: "Create" }).click();
  await expect(labelField.locator(".field__error")).toHaveText("Enter a label for this check.");
  expect(postCount).toBe(0);
  await form.getByLabel("Label").fill("x".repeat(61));
  await form.getByRole("button", { name: "Create" }).click();
  await expect(labelField.locator(".field__error")).toHaveText("Use at most 60 characters.");
  expect(postCount).toBe(0);

  // Create a marker.
  await form.getByLabel("Label").fill("Checkout hidden field");
  await form.getByLabel("Kind").selectOption("marker");
  const postPromise = page.waitForRequest((r) => r.method() === "POST" && r.url().endsWith("/api/v1/admin/sites/site_nimbus/integrity"));
  const resPromise = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/admin/sites/site_nimbus/integrity"));
  await form.getByRole("button", { name: "Create" }).click();
  const post = await postPromise;
  expect(post.postDataJSON()).toEqual({ label: "Checkout hidden field", kind: "marker" });
  expect(post.headers()["x-csrf-token"]).toBeTruthy();
  const res = await resPromise;
  expect(res.status()).toBe(201);
  const createdBody = (await res.json()) as { item: { id: string; token: string; url: string; kind: string; label: string } };
  const item = createdBody.item;
  expect(item.token).toMatch(/^vc_[0-9a-f]+$/);
  expect(item.url).toBe(`${origin}/c/${item.token}`);
  await expect(page.locator(".toast").last()).toContainText("Integrity check created.");

  // New item panel shows the URL + token with working copy buttons.
  const created = integrityCard.locator(".integrity-created");
  await expect(created).toBeVisible();
  await expect(created).toContainText(item.url);
  await expect(created).toContainText(item.token);
  await created.getByRole("button", { name: "Copy new marker URL" }).click();
  await expect(created.getByRole("button", { name: "Copied" })).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(item.url);
  await created.getByRole("button", { name: "Copy new marker token" }).click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(item.token);

  // The new row is in the list with a truncated token.
  await expect(integrityCard.locator("tbody tr")).toHaveCount(3);
  const newRow = integrityCard.locator(`tr[data-integrity-row="${item.id}"]`);
  await expect(newRow).toContainText("Checkout hidden field");
  await expect(newRow).toContainText("Marker");
  await expect(newRow.locator("code")).toHaveText(`${item.token.slice(0, 8)}…${item.token.slice(-4)}`);
  await expect(integrityCard.getByLabel("Label")).toHaveValue("");
  await expect(integrityCard.getByLabel("Kind")).toHaveValue("field");

  // Reload: the created check persists.
  await page.reload();
  await expect(page.locator(".integrity-actions").first()).toBeVisible();
  const reloadedCard = cardByTitle(page, "Integrity checks");
  await expect(reloadedCard.locator("tbody tr")).toHaveCount(3);
  const row = reloadedCard.locator(`tr[data-integrity-row="${item.id}"]`);
  await expect(row).toContainText("Checkout hidden field");

  // Copy URL from an existing row.
  const seedRow = reloadedCard.locator("tbody tr").nth(0);
  await seedRow.getByRole("button", { name: "Copy URL for Support footer field" }).click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(`${origin}/c/vc_9f2a6c41d8b3e507`);

  // Delete the created check.
  const delPromise = page.waitForRequest((r) => r.method() === "DELETE" && r.url().endsWith(`/api/v1/admin/sites/site_nimbus/integrity/${item.id}`));
  const delRes = page.waitForResponse((r) => r.request().method() === "DELETE" && r.url().endsWith(`/api/v1/admin/sites/site_nimbus/integrity/${item.id}`));
  await row.getByRole("button", { name: "Delete Checkout hidden field" }).click();
  expect((await delPromise).headers()["x-csrf-token"]).toBeTruthy();
  expect((await delRes).status()).toBe(204);
  await expect(page.locator(".toast").last()).toContainText("Integrity check deleted.");
  await expect(reloadedCard.locator("tbody tr")).toHaveCount(2);
  await expect(reloadedCard.locator(`tr[data-integrity-row="${item.id}"]`)).toHaveCount(0);

  await page.reload();
  await expect(page.locator(".integrity-actions").first()).toBeVisible();
  await expect(cardByTitle(page, "Integrity checks").locator("tbody tr")).toHaveCount(2);
});

test("access: simulator classifies agents, updates traffic summary and validates input", async ({ page }) => {
  await openAccess(page);
  const summaryCard = cardByTitle(page, "Service agent traffic (24h)");
  const simCard = cardByTitle(page, "Service check simulator");
  const stat = (key: string) => summaryCard.locator(`[data-agent-stat="${key}"] .stat-card__value`);
  await expect(summaryCard.locator(".stat-card")).toHaveCount(4);
  await expect(stat("blocked")).toHaveText("4");
  await expect(stat("limited")).toHaveText("9");
  await expect(stat("challenged")).toHaveText("6");
  await expect(stat("allowed")).toHaveText("27");

  let simRequests = 0;
  page.on("request", (r) => {
    if (r.method() === "POST" && r.url().endsWith("/api/v1/admin/agents/simulate")) simRequests += 1;
  });

  const uaInput = simCard.getByLabel("User-Agent");
  const ipInput = simCard.getByLabel("IP address");
  const result = simCard.locator(".sim-result");
  const simulateBtn = simCard.getByRole("button", { name: "Simulate", exact: true });
  await expect(ipInput).toHaveValue("203.0.113.10");
  await expect(uaInput).toHaveValue(/Chrome\/131/);

  // GPTBot → ai_training, blocked by rule #0.
  const gptUa = "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)";
  await uaInput.fill(gptUa);
  const gptReq = page.waitForRequest((r) => r.method() === "POST" && r.url().endsWith("/api/v1/admin/agents/simulate"));
  const gptRes = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/admin/agents/simulate"));
  await simulateBtn.click();
  const req = await gptReq;
  expect(req.postDataJSON()).toEqual({ site_id: "site_nimbus", user_agent: gptUa, ip: "203.0.113.10" });
  expect(req.headers()["x-csrf-token"]).toBeTruthy();
  const gptResolved = await gptRes;
  expect(gptResolved.status()).toBe(200);
  const gptBody = (await gptResolved.json()) as { decision: { action: string; matched_rule_index: number } };
  expect(gptBody.decision.action).toBe("block");
  expect(gptBody.decision.matched_rule_index).toBe(0);
  await expect(result.locator('[data-sim="class"] dd')).toHaveText("ai_training");
  await expect(result.locator('[data-sim="crawler"] dd')).toHaveText("gptbot");
  await expect(result.locator('[data-sim="verified"] dd')).toHaveText("No");
  await expect(result.locator('[data-sim="hosting"] dd')).toHaveText("No");
  await expect(result.locator('[data-sim="proxy"] dd')).toHaveText("No");
  await expect(result.locator('[data-sim="action"] dd')).toContainText("Block");
  await expect(result.locator('[data-sim="action"] dd [data-action]')).toHaveAttribute("data-action", "block");
  await expect(result.locator('[data-sim="rule"] dd')).toHaveText("#0");
  await expect(result.locator('[data-sim="provider"] dd')).toHaveText("—");
  await expect(result.locator('[data-sim="limits"]')).toHaveCount(0);
  await expect(result.locator('[data-sim="traffic"] dd')).toContainText("Normal");
  await expect(result.locator('[data-sim="traffic"] dd')).toContainText("Automatic");
  await expect(stat("blocked")).toHaveText("5");
  await expect(stat("limited")).toHaveText("9");

  // OAI-SearchBot → ai_search, verified, limited with explicit limits (IPv6 accepted).
  const oaiUa = "Mozilla/5.0 (compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)";
  await uaInput.fill(oaiUa);
  await ipInput.fill("2001:db8::1");
  const oaiRes = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/admin/agents/simulate"));
  await simulateBtn.click();
  const oaiResolved = await oaiRes;
  expect(oaiResolved.status()).toBe(200);
  const oaiBody = (await oaiResolved.json()) as {
    classification: { class: string; crawler: string; verified: boolean; hosting: boolean; proxy: boolean };
    decision: { action: string; challenge_provider: string; matched_rule_index: number; limits?: { per_minute: number; per_day: number } };
  };
  expect(oaiBody.classification).toEqual({ class: "ai_search", crawler: "oai-searchbot", verified: true, hosting: false, proxy: false });
  expect(oaiBody.decision).toEqual({ action: "limited", challenge_provider: "", matched_rule_index: 3, limits: { per_minute: 60, per_day: 10000 } });
  await expect(result.locator('[data-sim="class"] dd')).toHaveText("ai_search");
  await expect(result.locator('[data-sim="crawler"] dd')).toHaveText("oai-searchbot");
  await expect(result.locator('[data-sim="verified"] dd')).toHaveText("Yes");
  await expect(result.locator('[data-sim="action"] dd')).toContainText("Limited");
  await expect(result.locator('[data-sim="rule"] dd')).toHaveText("#3");
  await expect(result.locator('[data-sim="provider"] dd')).toHaveText("—");
  await expect(result.locator('[data-sim="limits"] dd')).toHaveText("60/min · 10,000/day");
  await expect(stat("limited")).toHaveText("10");
  await expect(stat("blocked")).toHaveText("5");

  // Human browser → empty class shown as Human browser, default challenge decision.
  const chromeUa = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
  await uaInput.fill(chromeUa);
  const humanRes = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/admin/agents/simulate"));
  await simulateBtn.click();
  const humanBody = (await (await humanRes).json()) as {
    classification: { class: string; crawler: string };
    decision: { action: string; challenge_provider: string; matched_rule_index: number };
  };
  expect(humanBody.classification.class).toBe("");
  expect(humanBody.classification.crawler).toBe("");
  expect(humanBody.decision).toEqual({ action: "challenge", challenge_provider: "pow", matched_rule_index: -1 });
  await expect(result.locator('[data-sim="class"] dd')).toHaveText("Human browser");
  await expect(result.locator('[data-sim="crawler"] dd')).toHaveText("—");
  await expect(result.locator('[data-sim="verified"] dd')).toHaveText("No");
  await expect(result.locator('[data-sim="action"] dd')).toContainText("Challenge");
  await expect(result.locator('[data-sim="rule"] dd')).toHaveText("default");
  await expect(result.locator('[data-sim="provider"] dd')).toHaveText("pow");
  await expect(stat("challenged")).toHaveText("7");
  expect(simRequests).toBe(3);

  // Invalid IP is rejected inline without a network request.
  await ipInput.fill("not-an-ip");
  await simulateBtn.click();
  await expect(simCard.locator("form .field").nth(1).locator(".field__error")).toHaveText("Enter a valid IPv4 or IPv6 address.");
  await expect(simCard.getByLabel("IP address")).toHaveAttribute("aria-invalid", "true");
  expect(simRequests).toBe(3);
  await expect(stat("challenged")).toHaveText("7");

  // Empty User-Agent is rejected inline too.
  await ipInput.fill("203.0.113.10");
  await uaInput.fill("   ");
  await simulateBtn.click();
  await expect(simCard.locator("form .field").nth(0).locator(".field__error")).toHaveText("Enter a User-Agent.");
  expect(simRequests).toBe(3);

  // A valid IPv6 retry works and increments again.
  await uaInput.fill(chromeUa);
  await ipInput.fill("::1");
  const ipv6Res = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/admin/agents/simulate"));
  await simulateBtn.click();
  expect((await ipv6Res).status()).toBe(200);
  await expect(stat("challenged")).toHaveText("8");
  expect(simRequests).toBe(4);

  // Summary counters persist across reload and the simulator defaults return.
  await page.reload();
  await expect(page.locator(".traffic-current")).toBeVisible();
  await expect(stat("blocked")).toHaveText("5");
  await expect(stat("limited")).toHaveText("10");
  await expect(stat("challenged")).toHaveText("8");
  await expect(stat("allowed")).toHaveText("27");
  await expect(cardByTitle(page, "Service check simulator").getByLabel("IP address")).toHaveValue("203.0.113.10");
});

test("access: simulate API validates input, enforces CSRF and tracks allowed actions", async ({ page }) => {
  const csrf = await loginAPI(page);
  const post = (data: Record<string, unknown>, token: string | null = csrf) => {
    const headers: Record<string, string> = {};
    if (token) headers["X-CSRF-Token"] = token;
    return page.request.post("/api/v1/admin/agents/simulate", { data, headers });
  };
  const summary = async (siteId: string) => (await (await page.request.get(`/api/v1/admin/sites/${siteId}/agents/summary`)).json()) as Record<string, number>;
  const valid = { site_id: "site_nimbus", user_agent: "curl/8.5.0", ip: "203.0.113.10" };
  expect(await summary("site_nimbus")).toEqual({ blocked: 4, limited: 9, challenged: 6, allowed: 27 });

  // CSRF token is required for the mutation.
  expect((await post(valid, null)).status()).toBe(403);
  expect((await post(valid, "wrong")).status()).toBe(403);

  // Validation failures return 422 validation_failed.
  const badBodies: Record<string, unknown>[] = [
    { ...valid, site_id: "site_missing" },
    { ...valid, site_id: 7 },
    { ...valid, user_agent: "" },
    { ...valid, user_agent: "   " },
    { ...valid, user_agent: "x".repeat(513) },
    { ...valid, user_agent: 42 },
    { ...valid, ip: "not-an-ip" },
    { ...valid, ip: "999.1.1.1" },
    { ...valid, ip: "" },
  ];
  for (const body of badBodies) {
    const res = await post(body);
    expect(res.status(), JSON.stringify(body)).toBe(422);
    const payload = (await res.json()) as { error: { code: string } };
    expect(payload.error.code).toBe("validation_failed");
  }

  // HTTP library defaults to the policy default action.
  const curlRes = await post(valid);
  expect(curlRes.status()).toBe(200);
  const curlBody = (await curlRes.json()) as {
    classification: { class: string; crawler: string; verified: boolean; hosting: boolean; proxy: boolean };
    decision: { action: string; challenge_provider: string; matched_rule_index: number };
    traffic: { mode: string; auto: boolean };
  };
  expect(curlBody.classification).toEqual({ class: "http_library", crawler: "curl", verified: false, hosting: false, proxy: false });
  expect(curlBody.decision).toEqual({ action: "challenge", challenge_provider: "pow", matched_rule_index: -1 });
  expect(curlBody.traffic).toEqual({ mode: "normal", auto: true });

  // Verified Googlebot on IPv6 matches the search_engine rule.
  const v6 = await post({ ...valid, user_agent: "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", ip: "2001:db8::1" });
  expect(v6.status()).toBe(200);
  const v6Body = (await v6.json()) as {
    classification: { class: string; crawler: string; verified: boolean };
    decision: { action: string; matched_rule_index: number; limits?: { per_minute?: number; per_day?: number } };
  };
  expect(v6Body.classification).toMatchObject({ class: "search_engine", crawler: "googlebot", verified: true });
  expect(v6Body.decision).toMatchObject({ action: "limited", matched_rule_index: 4, limits: { per_minute: 60, per_day: 10000 } });

  expect(await summary("site_nimbus")).toEqual({ blocked: 4, limited: 10, challenged: 7, allowed: 27 });

  // Agent rule validation mirrors the backend: a match is required and crawler
  // patterns are limited to 64 letters, digits or _ . -.
  for (const rule of [
    { match: {}, action: "block" },
    { match: { crawler: "x".repeat(65) }, action: "block" },
    { match: { crawler: "bad name" }, action: "block" },
  ]) {
    const res = await page.request.patch("/api/v1/admin/sites/site_harbor", {
      data: { config: { agent_policy: { rules: [rule] } } },
      headers: { "X-CSRF-Token": csrf },
    });
    expect(res.status(), JSON.stringify(rule)).toBe(422);
  }

  // A site without seeded traffic starts at zero; an allow default increments allowed.
  expect(await summary("site_harbor")).toEqual({ blocked: 0, limited: 0, challenged: 0, allowed: 0 });
  const patch = await page.request.patch("/api/v1/admin/sites/site_harbor", {
    data: { config: { agent_policy: { default_action: "allow" } } },
    headers: { "X-CSRF-Token": csrf },
  });
  expect(patch.ok()).toBeTruthy();
  const chrome = await post({
    site_id: "site_harbor",
    user_agent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    ip: "198.51.100.7",
  });
  expect(chrome.status()).toBe(200);
  const chromeBody = (await chrome.json()) as {
    classification: { class: string; crawler: string; verified: boolean; hosting: boolean; proxy: boolean };
    decision: { action: string; challenge_provider: string; matched_rule_index: number };
  };
  expect(chromeBody.classification).toEqual({ class: "", crawler: "", verified: false, hosting: false, proxy: false });
  expect(chromeBody.decision).toEqual({ action: "allow", challenge_provider: "", matched_rule_index: -1 });
  expect(await summary("site_harbor")).toEqual({ blocked: 0, limited: 0, challenged: 0, allowed: 1 });

  // Zero or omitted agent limits use the backend defaults (60/min, 10,000/day).
  const limitedPatch = await page.request.patch("/api/v1/admin/sites/site_harbor", {
    data: {
      config: {
        agent_policy: {
          default_action: "challenge",
          rules: [{ match: { category: "ai_search", verified: true }, action: "limited", limits: { per_minute: 0 } }],
        },
      },
    },
    headers: { "X-CSRF-Token": csrf },
  });
  expect(limitedPatch.ok()).toBeTruthy();
  const oaiHarbor = await post({
    site_id: "site_harbor",
    user_agent: "Mozilla/5.0 (compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)",
    ip: "198.51.100.7",
  });
  expect(oaiHarbor.status()).toBe(200);
  const oaiHarborBody = (await oaiHarbor.json()) as {
    decision: { action: string; matched_rule_index: number; limits?: { per_minute?: number; per_day?: number } };
  };
  expect(oaiHarborBody.decision).toEqual({ action: "limited", challenge_provider: "", matched_rule_index: 0, limits: { per_minute: 60, per_day: 10000 } });
});
