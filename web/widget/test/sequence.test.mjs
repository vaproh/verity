import test from "node:test";
import assert from "node:assert/strict";
import { SEQUENCE_GIF_DATA_URL, jsonResponse, nowSec, setup, siteConfig, waitFor } from "./helpers.mjs";

const API = "https://api.test";
const IMG = "data:image/png;base64,iVBORw0KGgo=";
const RECT = { left: 10, top: 20, width: 420, height: 300 };
const GIF = SEQUENCE_GIF_DATA_URL;

function router({ config, onChallenge, onVerify }) {
  return async (call) => {
    if (call.method === "GET" && call.url === `${API}/api/v1/sites/pub_test/config`) {
      return jsonResponse(200, config === undefined ? siteConfig() : config);
    }
    if (call.method === "POST" && call.url === `${API}/api/v1/challenges`) return onChallenge(call);
    if (call.method === "POST" && /\/api\/v1\/challenges\/[^/]+\/verify$/.test(call.url)) return onVerify(call);
    return jsonResponse(404, { error: { code: "not_found", message: "no route " + call.url } });
  };
}

function challengeResponse(ch, session = "ses_seq") {
  return jsonResponse(200, {
    status: "challenge",
    session,
    challenge: {
      id: "chl_seq",
      expires_at: nowSec() + 120,
      expires_in: 120,
      max_attempts: 3,
      ...ch,
    },
  });
}

function sequenceStep(extra = {}) {
  return {
    family: "sequence_recall",
    kind: "sequence",
    prompt: "Watch 3 tiles light up in order, then click them in the same order.",
    image: GIF,
    width: 420,
    height: 300,
    grid_rows: 3,
    grid_cols: 3,
    sequence_length: 3,
    duration_ms: 40,
    ...extra,
  };
}

function countStep(extra = {}) {
  return { family: "dot_count", kind: "count", prompt: "How many?", image: IMG, width: 420, height: 300, ...extra };
}

function orderStep(extra = {}) {
  return { family: "click_order", kind: "order", prompt: "Click in order", image: IMG, width: 420, height: 300, ...extra };
}

function cognitive(steps, extra = {}) {
  return { id: "chl_seq", type: "cognitive", payload: { steps }, ...extra };
}

function stubRect(img, rect = RECT) {
  img.getBoundingClientRect = () => ({ ...rect, right: rect.left + rect.width, bottom: rect.top + rect.height, x: rect.left, y: rect.top, toJSON() {} });
  return rect;
}

function clickStage(win, stage, rect, nx, ny) {
  stage.dispatchEvent(
    new win.MouseEvent("click", {
      bubbles: true,
      composed: true,
      cancelable: true,
      clientX: rect.left + nx * rect.width,
      clientY: rect.top + ny * rect.height,
    })
  );
}

function makeEnv({ challenge, onVerify, config, opts = {} }) {
  const env = setup({
    handler: router({
      config,
      onChallenge: () => challengeResponse(challenge),
      onVerify: onVerify || (() => jsonResponse(200, { status: "verified", token: "vfy_seq", expires_at: nowSec() + 120 })),
    }),
  });
  env.tokens = [];
  env.renderOpts = opts;
  return env;
}

async function renderChallenge(env, opts = {}) {
  env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, callback: (t) => env.tokens.push(t), ...env.renderOpts, ...opts });
  const root = env.root();
  await waitFor(() => root.dataset.state === "challenge", { message: "sequence challenge" });
  return root;
}

function cells(root) {
  return [...root.querySelectorAll(".v-cog-seq-cell")];
}

async function waitUnlocked(root) {
  await waitFor(() => cells(root).every((c) => !c.disabled), { timeout: 2500, message: "sequence grid unlocked" });
}

function pick(root, indices) {
  for (const i of indices) cells(root)[i].click();
}

function badges(root) {
  return cells(root).map((c) => ({ cell: Number(c.getAttribute("data-seq-cell")), pin: c.querySelector(".v-cog-seq-pin").hidden ? "" : c.querySelector(".v-cog-seq-pin").textContent }));
}

test("sequence_recall: malformed payloads become invalid_challenge", async () => {
  const invalid = [
    { steps: [sequenceStep({ kind: "points" })] },
    { steps: [sequenceStep({ family: "click_order" })] },
    { steps: [sequenceStep({ image: "data:image/svg+xml;base64,PHN2Zz4=" })] },
    { steps: [sequenceStep({ image: "javascript:alert(1)" })] },
    { steps: [sequenceStep({ width: 0 })] },
    { steps: [sequenceStep({ grid_rows: undefined })] },
    { steps: [sequenceStep({ grid_cols: undefined })] },
    { steps: [sequenceStep({ grid_rows: 0 })] },
    { steps: [sequenceStep({ grid_cols: 0 })] },
    { steps: [sequenceStep({ grid_rows: 9 })] },
    { steps: [sequenceStep({ grid_cols: 9 })] },
    { steps: [sequenceStep({ grid_rows: 2.5 })] },
    { steps: [sequenceStep({ grid_cols: "3" })] },
    { steps: [sequenceStep({ sequence_length: undefined })] },
    { steps: [sequenceStep({ sequence_length: 0 })] },
    { steps: [sequenceStep({ sequence_length: 10 })] },
    { steps: [sequenceStep({ sequence_length: 2.5 })] },
    { steps: [sequenceStep({ sequence_length: "3" })] },
    { steps: [sequenceStep({ duration_ms: undefined })] },
    { steps: [sequenceStep({ duration_ms: -1 })] },
    { steps: [sequenceStep({ duration_ms: 60001 })] },
    { steps: [sequenceStep({ duration_ms: 120.5 })] },
    { steps: [sequenceStep({ duration_ms: "2600" })] },
    { steps: [sequenceStep({ grid_rows: 2, grid_cols: 2, sequence_length: 5 })] },
  ];
  for (const payload of invalid) {
    const env = setup({
      handler: router({
        onChallenge: () => challengeResponse({ id: "chl_bad", type: "cognitive", payload }),
        onVerify: () => jsonResponse(500, {}),
      }),
    });
    try {
      const errors = [];
      env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, error: (e) => errors.push(e) });
      const root = env.root();
      await waitFor(() => root.dataset.state === "error", { message: "invalid sequence challenge" });
      assert.equal(errors.length, 1);
      assert.equal(errors[0].code, "invalid_challenge");
    } finally {
      env.cleanup();
    }
  }
});

test("sequence_recall: renders GIF stage, generic grid, locked watch status, then unlocks after duration_ms", async () => {
  const env = makeEnv({
    challenge: cognitive([sequenceStep({ grid_rows: 2, grid_cols: 4, sequence_length: 2, duration_ms: 120 })]),
  });
  try {
    const root = await renderChallenge(env);
    const prompt = root.querySelector(".v-prompt");
    assert.equal(prompt.textContent, "Watch 3 tiles light up in order, then click them in the same order.");
    const stage = root.querySelector(".v-cog-seq-stage");
    const img = stage.querySelector(".v-cog-img");
    assert.equal(img.getAttribute("src"), GIF, "GIF data URI rendered");
    assert.match(img.getAttribute("src"), /^data:image\/gif;base64,/);
    assert.equal(img.getAttribute("width"), "420");
    assert.equal(img.getAttribute("height"), "300");
    assert.equal(img.getAttribute("alt"), "Puzzle image");
    const grid = root.querySelector(".v-cog-seq-grid");
    assert.match(grid.style.getPropertyValue("--v-seq-cols"), /4/);
    assert.match(grid.style.getPropertyValue("--v-seq-rows"), /2/);
    assert.equal(grid.getAttribute("role"), "group");
    assert.equal(grid.getAttribute("aria-label"), "Tile grid");
    const cs = cells(root);
    assert.equal(cs.length, 8, "generic 2x4 grid renders 8 cells");
    cs.forEach((b, i) => {
      assert.equal(b.tagName, "BUTTON");
      assert.equal(b.getAttribute("data-seq-cell"), String(i));
      assert.equal(b.getAttribute("aria-label"), "Tile " + (i + 1));
      assert.equal(b.getAttribute("aria-pressed"), "false");
      assert.ok(b.disabled, "cells locked during playback");
      assert.equal(b.querySelector(".v-cog-seq-pin").hidden, true);
    });
    const status = root.querySelector("[data-seq-status]");
    assert.equal(status.textContent, "Watch the tiles…");
    assert.ok(root.querySelector("[data-act=verify]").disabled);
    assert.equal(root.querySelector("[data-act=cog-clear]").hidden, true);
    assert.equal(root.querySelector("[data-act=cog-seq-replay]").disabled, false, "replay enabled during watch");
    const html = root.innerHTML;
    assert.equal(/data-(answer|sequence|order|target)/i.test(html), false, "no answer attributes in DOM");
    assert.equal(html.includes("4,0,8"), false, "no answer text in DOM");

    clickStage(env.window, stage, RECT, 0.2, 0.2);
    cs[0].click();
    assert.equal(root.querySelectorAll(".v-cog-seq-pin:not([hidden])").length, 0, "early clicks are ignored");
    assert.ok(root.querySelector("[data-act=verify]").disabled);

    await waitUnlocked(root);
    assert.equal(root.querySelector("[data-seq-status]").textContent, "Now click the tiles in the same order.");
    assert.equal(root.querySelectorAll(".v-cog-seq-cell:disabled").length, 0);
  } finally {
    env.cleanup();
  }
});

test("sequence_recall: ordered clicks/pins, ignores repeats and extras, Clear resets, verify sends sequence exactly", async () => {
  let verifyBody;
  let verifyCalls = 0;
  const env = makeEnv({
    challenge: cognitive([sequenceStep({ prompt: "" })]),
    onVerify: (call) => {
      verifyBody = call.body;
      verifyCalls++;
      return jsonResponse(200, { status: "verified", token: "vfy_seq", expires_at: nowSec() + 120 });
    },
  });
  try {
    const root = await renderChallenge(env);
    assert.equal(root.querySelector(".v-prompt").textContent, "Watch the tiles light up in order, then click them in the same order.");
    const verify = () => root.querySelector("[data-act=verify]");
    const clear = () => root.querySelector("[data-act=cog-clear]");
    assert.ok(verify().disabled);
    assert.equal(clear().hidden, true);
    await waitUnlocked(root);

    const cs = cells(root);
    cs[4].click();
    let pins = [...root.querySelectorAll(".v-cog-seq-pin:not([hidden])")];
    assert.equal(pins.length, 1);
    assert.equal(pins[0].textContent, "1");
    assert.equal(cs[4].getAttribute("aria-pressed"), "true");
    assert.equal(cs[4].getAttribute("aria-label"), "Tile 5, pick 1");
    assert.equal(clear().hidden, false);
    assert.ok(verify().disabled, "verify disabled until sequence_length picks");

    cs[4].click();
    cs[4].click();
    cs[0].click();
    cs[0].click();
    let visible = badges(root).filter((b) => b.pin);
    assert.equal(visible.length, 2, "repeat clicks on picked cells are ignored");
    assert.deepEqual(visible, [
      { cell: 0, pin: "2" },
      { cell: 4, pin: "1" },
    ]);
    assert.equal(cs[0].getAttribute("aria-label"), "Tile 1, pick 2");
    assert.ok(verify().disabled);

    cs[8].click();
    cs[2].click();
    cs[5].click();
    visible = badges(root).filter((b) => b.pin);
    assert.equal(visible.length, 3, "extra clicks beyond sequence_length are ignored");
    assert.deepEqual(visible, [
      { cell: 0, pin: "2" },
      { cell: 4, pin: "1" },
      { cell: 8, pin: "3" },
    ]);
    assert.equal(cs[8].getAttribute("aria-label"), "Tile 9, pick 3");
    assert.equal(cs[2].getAttribute("aria-pressed"), "false");
    assert.equal(verify().disabled, false);

    clear().click();
    assert.equal(root.querySelectorAll(".v-cog-seq-pin:not([hidden])").length, 0);
    assert.equal(clear().hidden, true);
    assert.ok(verify().disabled, "verify disabled after Clear");
    assert.equal(cs[4].getAttribute("aria-pressed"), "false");
    assert.equal(cs[4].getAttribute("aria-label"), "Tile 5");
    assert.equal(env.calls.filter((c) => c.url.endsWith("/verify")).length, 0, "Clear is local");

    pick(root, [4, 0, 8]);
    assert.equal(root.querySelectorAll(".v-cog-seq-pin:not([hidden])").length, 3);
    verify().click();
    await waitFor(() => root.dataset.state === "success", { message: "sequence verified" });
    assert.equal(verifyCalls, 1);
    assert.deepEqual(verifyBody.answer, { steps: [{ sequence: [4, 0, 8] }] });
    assert.deepEqual(env.tokens, ["vfy_seq"]);
  } finally {
    env.cleanup();
  }
});

test("sequence_recall: Replay restarts GIF and clears pins without a server call, re-locks until duration", async () => {
  const env = makeEnv({ challenge: cognitive([sequenceStep({ duration_ms: 120 })]) });
  try {
    const root = await renderChallenge(env);
    await waitUnlocked(root);
    pick(root, [4, 0]);
    assert.equal(root.querySelectorAll(".v-cog-seq-pin:not([hidden])").length, 2);
    const beforeImg = root.querySelector(".v-cog-img");
    const callsBefore = env.calls.length;

    const replay = root.querySelector("[data-act=cog-seq-replay]");
    assert.equal(replay.getAttribute("aria-label"), "Replay the tile sequence");
    replay.click();
    assert.equal(env.calls.length, callsBefore, "Replay makes no server calls");
    const afterImg = root.querySelector(".v-cog-img");
    assert.notEqual(afterImg, beforeImg, "re-render recreates the GIF element to restart playback");
    assert.equal(afterImg.getAttribute("src"), GIF);
    assert.equal(root.querySelectorAll(".v-cog-seq-pin:not([hidden])").length, 0);
    assert.equal(root.querySelector("[data-seq-status]").textContent, "Watch the tiles…");
    assert.ok(cells(root).every((c) => c.disabled), "grid re-locked during replay");
    assert.ok(root.querySelector("[data-act=verify]").disabled);

    await waitUnlocked(root);
    cells(root)[0].click();
    cells(root)[4].click();
    cells(root)[8].click();
    assert.deepEqual(
      badges(root).filter((b) => b.pin),
      [
        { cell: 0, pin: "1" },
        { cell: 4, pin: "2" },
        { cell: 8, pin: "3" },
      ]
    );
  } finally {
    env.cleanup();
  }
});

test("sequence_recall: failed verify preserves pins, Clear permits new order, retry submits preserved sequence", async () => {
  let attempts = 0;
  const bodies = [];
  const env = makeEnv({
    challenge: cognitive([sequenceStep({ duration_ms: 40 })]),
    onVerify: (call) => {
      bodies.push(call.body);
      attempts++;
      if (attempts === 1) return jsonResponse(200, { status: "failed", attempts_left: 2 });
      return jsonResponse(200, { status: "verified", token: "vfy_seq2", expires_at: nowSec() + 120 });
    },
  });
  try {
    const root = await renderChallenge(env);
    await waitUnlocked(root);
    pick(root, [0, 4, 8]);
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => root.querySelector(".v-err"), { message: "failed sequence verify" });
    assert.equal(root.querySelector(".v-err").textContent, "Incorrect, try again");
    assert.deepEqual(
      badges(root).filter((b) => b.pin),
      [
        { cell: 0, pin: "1" },
        { cell: 4, pin: "2" },
        { cell: 8, pin: "3" },
      ],
      "pins preserved after failure"
    );
    assert.deepEqual(
      cells(root)
        .filter((c) => c.getAttribute("aria-pressed") === "true")
        .map((c) => Number(c.getAttribute("data-seq-cell"))),
      [0, 4, 8]
    );
    assert.equal(cells(root)[0].getAttribute("aria-label"), "Tile 1, pick 1");
    const verifyAgain = root.querySelector("[data-act=verify]");
    assert.equal(verifyAgain.disabled, false);
    assert.match(root.querySelector(".v-attempts").textContent, /2 attempts left/);
    verifyAgain.click();
    await waitFor(() => root.dataset.state === "success", { message: "retry verified" });
    assert.equal(bodies.length, 2);
    assert.deepEqual(bodies[0].answer, { steps: [{ sequence: [0, 4, 8] }] });
    assert.deepEqual(bodies[1].answer, { steps: [{ sequence: [0, 4, 8] }] });
  } finally {
    env.cleanup();
  }
});

test("sequence_recall: Next in a mixed chain enters the sequence watch lock, then accumulates steps on verify", async () => {
  let verifyBody;
  const env = makeEnv({
    challenge: cognitive([orderStep({ prompt: "Order first" }), sequenceStep({ prompt: "Watch now", duration_ms: 120 })]),
    onVerify: (call) => {
      verifyBody = call.body;
      return jsonResponse(200, { status: "verified", token: "vfy_mix", expires_at: nowSec() + 120 });
    },
  });
  try {
    const root = await renderChallenge(env);
    assert.equal(root.querySelector(".v-cog-step").textContent, "Step 1 of 2");
    const stage = root.querySelector(".v-cog-stage");
    const rect = stubRect(stage.querySelector(".v-cog-img"));
    clickStage(env.window, stage, rect, 0.4, 0.6);
    const next = root.querySelector("[data-act=cog-next]");
    assert.equal(next.disabled, false);
    next.click();

    assert.equal(root.querySelector(".v-cog-step").textContent, "Step 2 of 2");
    assert.equal(root.querySelector(".v-prompt").textContent, "Watch now");
    assert.equal(root.querySelector("[data-act=cog-next]"), null);
    assert.equal(root.querySelector("[data-seq-status]").textContent, "Watch the tiles…");
    assert.ok(cells(root).every((c) => c.disabled), "sequence step starts locked when reached via Next");
    assert.ok(root.querySelector("[data-act=verify]").disabled, "verify disabled until sequence complete");
    await waitUnlocked(root);
    pick(root, [2, 6, 1]);
    assert.equal(root.querySelector("[data-act=verify]").disabled, false);
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => root.dataset.state === "success", { message: "mixed sequence chain verified" });
    const steps = verifyBody.answer.steps;
    assert.equal(steps.length, 2);
    assert.equal(steps[0].points.length, 1);
    assert.ok(Math.abs(steps[0].points[0][0] - 0.4) < 1e-6);
    assert.ok(Math.abs(steps[0].points[0][1] - 0.6) < 1e-6);
    assert.deepEqual(steps[1], { sequence: [2, 6, 1] });
  } finally {
    env.cleanup();
  }
});

test("sequence_recall: prompt is escaped and localized strings exist for every locale", async () => {
  let env = makeEnv({ challenge: cognitive([sequenceStep({ prompt: "Watch <b>tiles & order</b>", duration_ms: 40 })]) });
  try {
    const root = await renderChallenge(env);
    const p = root.querySelector(".v-prompt");
    assert.equal(p.textContent, "Watch <b>tiles & order</b>");
    assert.equal(p.querySelector("b"), null);
  } finally {
    env.cleanup();
  }
  const prompts = new Set();
  for (const locale of ["en", "hi", "es", "fr", "de", "pt"]) {
    env = makeEnv({ challenge: cognitive([sequenceStep({ prompt: "", duration_ms: 40 })]), opts: { locale } });
    try {
      const root = await renderChallenge(env);
      prompts.add(root.querySelector(".v-prompt").textContent);
      assert.ok(root.querySelector("[data-seq-status]").textContent.trim().length > 0);
      assert.ok(cells(root)[0].getAttribute("aria-label").includes("1"), "tile label includes cell number");
      assert.ok(root.querySelector("[data-act=cog-seq-replay]").getAttribute("aria-label").trim().length > 0);
    } finally {
      env.cleanup();
    }
  }
  assert.equal(prompts.size, 6, "all six locales have a distinct sequence prompt");
});
