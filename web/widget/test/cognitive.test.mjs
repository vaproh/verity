import test from "node:test";
import assert from "node:assert/strict";
import { WIDGET_CODE, jsonResponse, nowSec, setup, siteConfig, waitFor } from "./helpers.mjs";

const API = "https://api.test";
const IMG = "data:image/png;base64,iVBORw0KGgo=";
const RECT = { left: 10, top: 20, width: 420, height: 300 };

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

function challengeResponse(ch, session = "ses_cog") {
  return jsonResponse(200, {
    status: "challenge",
    session,
    challenge: {
      id: "chl_cog",
      expires_at: nowSec() + 120,
      expires_in: 120,
      max_attempts: 3,
      ...ch,
    },
  });
}

function clickStep(extra = {}) {
  return { family: "hidden_clicks", kind: "points", prompt: "Click the targets", image: IMG, width: 420, height: 300, ...extra };
}

function rotateStep(extra = {}) {
  return {
    family: "rotate_match",
    kind: "rotate",
    prompt: "Rotate to match",
    reference: IMG,
    image: IMG,
    width: 320,
    height: 260,
    ...extra,
  };
}

function orderStep(extra = {}) {
  return { family: "click_order", kind: "order", prompt: "Click in order", image: IMG, width: 420, height: 300, ...extra };
}

function countStep(extra = {}) {
  return { family: "dot_count", kind: "count", prompt: "How many?", image: IMG, width: 420, height: 300, ...extra };
}

function chooseStep(extra = {}) {
  return { family: "block_fit", kind: "choose", prompt: "Pick the match", image: IMG, width: 420, height: 300, options: [IMG, IMG, IMG, IMG], ...extra };
}

function sliderStep(extra = {}) {
  return {
    family: "slider_fit",
    kind: "slider",
    prompt: "Slide the piece",
    image: IMG,
    piece: IMG,
    width: 420,
    height: 300,
    piece_width: 110,
    piece_height: 110,
    ...extra,
  };
}

function cognitive(steps, extra = {}) {
  return { id: "chl_cog", type: "cognitive", payload: { steps }, ...extra };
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

function slide(env, input, value) {
  input.value = String(value);
  input.dispatchEvent(new env.window.Event("input", { bubbles: true, composed: true }));
}

function typeInto(env, input, value) {
  input.value = String(value);
  input.dispatchEvent(new env.window.Event("input", { bubbles: true, composed: true }));
}

function approx(actual, expected, eps = 1e-6) {
  assert.ok(Math.abs(actual - expected) <= eps, `expected ${actual} ≈ ${expected}`);
}

async function renderChallenge(env, opts = {}) {
  env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, callback: (t) => env.tokens.push(t), ...opts });
  const root = env.root();
  await waitFor(() => root.dataset.state === "challenge", { message: "cognitive challenge" });
  return root;
}

function makeEnv({ challenge, onVerify }) {
  const env = setup({
    handler: router({
      onChallenge: () => challengeResponse(challenge),
      onVerify: onVerify || (() => jsonResponse(200, { status: "verified", token: "vfy_cog", expires_at: nowSec() + 120 })),
    }),
  });
  env.tokens = [];
  return env;
}

test("cognitive: malformed or unsafe payloads become invalid_challenge", async () => {
  const invalid = [
    {},
    { steps: [] },
    { steps: [clickStep(), clickStep(), clickStep(), clickStep()] },
    { steps: [{ family: "unknown", kind: "points", image: IMG, width: 100, height: 100 }] },
    { steps: [{ family: "hidden_clicks", kind: "point", image: IMG, width: 100, height: 100 }] },
    { steps: [{ family: "path_trace", kind: "points", image: IMG, width: 100, height: 100 }] },
    { steps: [{ family: "rotate_match", kind: "rotate", image: IMG, width: 100, height: 100 }] },
    { steps: [clickStep({ image: "data:image/svg+xml;base64,PHN2Zz4=" })] },
    { steps: [clickStep({ image: "javascript:alert(1)" })] },
    { steps: [clickStep({ width: 0 })] },
    { steps: [rotateStep({ reference: "data:image/svg+xml;base64,PHN2Zz4=" })] },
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
      await waitFor(() => root.dataset.state === "error", { message: "invalid cognitive challenge" });
      assert.equal(errors.length, 1);
      assert.equal(errors[0].code, "invalid_challenge");
      assert.equal(env.calls.filter((c) => c.url.endsWith("/verify")).length, 0);
    } finally {
      env.cleanup();
    }
  }
});

test("hidden_clicks: numbered markers, remove/clear, prompt escaping, verify requires >=1 point and sends normalized points", async () => {
  let verifyBody;
  const env = makeEnv({
    challenge: cognitive([clickStep({ prompt: "Click <b>cats & dogs</b>" })]),
    onVerify: (call) => {
      verifyBody = call.body;
      return jsonResponse(200, { status: "verified", token: "vfy_cog", expires_at: nowSec() + 120 });
    },
  });
  try {
    const root = await renderChallenge(env);
    const prompt = root.querySelector(".v-prompt");
    assert.equal(prompt.textContent, "Click <b>cats & dogs</b>");
    assert.equal(prompt.querySelector("b"), null, "prompt is sanitized text");
    assert.equal(root.querySelectorAll(".v-cog-step").length, 0, "single step has no chain indicator");
    const verify = root.querySelector("[data-act=verify]");
    assert.ok(verify.disabled, "verify disabled before any point");
    const clear = root.querySelector("[data-act=cog-clear]");
    assert.equal(clear.hidden, true, "clear hidden without points");
    const stage = root.querySelector(".v-cog-stage");
    assert.equal(stage.getAttribute("role"), "group");
    assert.equal(stage.getAttribute("tabindex"), "0");
    assert.equal(stage.querySelector(".v-cog-img").getAttribute("alt"), "Puzzle image");
    const rect = stubRect(stage.querySelector(".v-cog-img"));

    clickStage(env.window, stage, rect, 0.25, 0.5);
    let pins = [...root.querySelectorAll(".v-cog-pin")];
    assert.equal(pins.length, 1);
    assert.equal(pins[0].textContent, "1");
    assert.equal(pins[0].getAttribute("aria-label"), "Remove point 1");
    assert.equal(parseFloat(pins[0].style.left), 25);
    assert.equal(parseFloat(pins[0].style.top), 50);
    assert.equal(clear.hidden, false);
    assert.equal(verify.disabled, false, "verify enabled with one point");

    clickStage(env.window, stage, rect, 0.7, 0.4);
    pins = [...root.querySelectorAll(".v-cog-pin")];
    assert.equal(pins.length, 2);
    assert.equal(pins[1].textContent, "2");
    assert.equal(parseFloat(pins[1].style.left), 70);
    assert.equal(parseFloat(pins[1].style.top), 40);

    pins[0].click();
    pins = [...root.querySelectorAll(".v-cog-pin")];
    assert.equal(pins.length, 1, "clicking a marker removes it");
    assert.equal(parseFloat(pins[0].style.left), 70, "remaining marker is renumbered and keeps its point");

    clear.click();
    assert.equal(root.querySelectorAll(".v-cog-pin").length, 0, "clear removes all points");
    assert.ok(verify.disabled, "verify disabled after clear");
    assert.equal(clear.hidden, true);

    clickStage(env.window, stage, rect, 0.25, 0.5);
    clickStage(env.window, stage, rect, 0.7, 0.4);
    verify.click();
    await waitFor(() => root.dataset.state === "success", { message: "cognitive verified" });
    assert.equal(verifyBody.answer.steps.length, 1);
    assert.equal(verifyBody.answer.steps[0].points.length, 2);
    approx(verifyBody.answer.steps[0].points[0][0], 0.25);
    approx(verifyBody.answer.steps[0].points[0][1], 0.5);
    approx(verifyBody.answer.steps[0].points[1][0], 0.7);
    approx(verifyBody.answer.steps[0].points[1][1], 0.4);
    assert.deepEqual(env.tokens, ["vfy_cog"]);
  } finally {
    env.cleanup();
  }
});

test("hidden_clicks: collects at most 12 points", async () => {
  let verifyBody;
  const env = makeEnv({
    challenge: cognitive([clickStep()]),
    onVerify: (call) => {
      verifyBody = call.body;
      return jsonResponse(200, { status: "verified", token: "vfy_cog", expires_at: nowSec() + 120 });
    },
  });
  try {
    const root = await renderChallenge(env);
    const stage = root.querySelector(".v-cog-stage");
    const rect = stubRect(stage.querySelector(".v-cog-img"));
    for (let i = 0; i < 14; i++) clickStage(env.window, stage, rect, 0.05 + i * 0.06, 0.2 + (i % 5) * 0.1);
    assert.equal(root.querySelectorAll(".v-cog-pin").length, 12, "13th and 14th clicks are ignored");
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => root.dataset.state === "success");
    assert.equal(verifyBody.answer.steps[0].points.length, 12);
  } finally {
    env.cleanup();
  }
});

test("path_trace: single marker replaced by each click, fallback prompt, verify sends one point", async () => {
  let verifyBody;
  const env = makeEnv({
    challenge: cognitive([{ family: "path_trace", kind: "point", prompt: "", image: IMG, width: 420, height: 300 }]),
    onVerify: (call) => {
      verifyBody = call.body;
      return jsonResponse(200, { status: "verified", token: "vfy_cog", expires_at: nowSec() + 120 });
    },
  });
  try {
    const root = await renderChallenge(env);
    assert.equal(root.querySelector(".v-prompt").textContent, "Click the matching point in the image");
    const stage = root.querySelector(".v-cog-stage");
    const rect = stubRect(stage.querySelector(".v-cog-img"));
    const verify = root.querySelector("[data-act=verify]");
    assert.ok(verify.disabled);

    clickStage(env.window, stage, rect, 0.2, 0.3);
    assert.equal(root.querySelectorAll(".v-cog-pin").length, 1);
    root.querySelector(".v-cog-pin").click();
    assert.equal(root.querySelectorAll(".v-cog-pin").length, 0);
    assert.ok(verify.disabled, "removing the only point disables verify");

    clickStage(env.window, stage, rect, 0.2, 0.3);
    clickStage(env.window, stage, rect, 0.85, 0.9);
    const pins = [...root.querySelectorAll(".v-cog-pin")];
    assert.equal(pins.length, 1, "new click replaces old marker");
    assert.equal(pins[0].textContent, "1");
    assert.equal(parseFloat(pins[0].style.left), 85);
    assert.equal(parseFloat(pins[0].style.top), 90);
    assert.equal(verify.disabled, false);
    verify.click();
    await waitFor(() => root.dataset.state === "success");
    assert.equal(verifyBody.answer.steps.length, 1);
    assert.equal(verifyBody.answer.steps[0].points.length, 1);
    approx(verifyBody.answer.steps[0].points[0][0], 0.85);
    approx(verifyBody.answer.steps[0].points[0][1], 0.9);
  } finally {
    env.cleanup();
  }
});

test("rotate_match: reference/subject layout, accessible slider, transform update, angle 0 allowed, submits angle", async () => {
  let verifyBody;
  const env = makeEnv({
    challenge: cognitive([rotateStep({ prompt: "" })]),
    onVerify: (call) => {
      verifyBody = call.body;
      return jsonResponse(200, { status: "verified", token: "vfy_cog", expires_at: nowSec() + 120 });
    },
  });
  try {
    const root = await renderChallenge(env);
    assert.equal(root.querySelector(".v-prompt").textContent, "Rotate the image to match the reference");
    const ref = root.querySelector(".v-cog-ref");
    assert.equal(ref.getAttribute("src"), IMG);
    assert.equal(ref.getAttribute("alt"), "Reference image");
    const subject = root.querySelector(".v-cog-subject");
    assert.equal(subject.getAttribute("src"), IMG);
    assert.equal(subject.getAttribute("alt"), "Image to rotate");
    assert.equal(subject.style.transform, "rotate(0deg)");
    const slider = root.querySelector(".v-cog-slider");
    assert.equal(slider.getAttribute("type"), "range");
    assert.equal(slider.getAttribute("min"), "0");
    assert.equal(slider.getAttribute("max"), "359");
    assert.equal(slider.getAttribute("step"), "1");
    assert.equal(slider.value, "0");
    assert.equal(slider.getAttribute("aria-label"), "Rotation angle");
    const verify = root.querySelector("[data-act=verify]");
    assert.equal(verify.disabled, false, "angle 0 is a valid answer");

    slide(env, slider, 400);
    assert.equal(slider.value, "359");
    assert.equal(subject.style.transform, "rotate(359deg)");
    assert.equal(root.querySelector("[data-cog-deg]").textContent, "359°");
    slide(env, slider, 90);
    assert.equal(subject.style.transform, "rotate(90deg)");
    assert.equal(root.querySelector("[data-cog-deg]").textContent, "90°");

    verify.click();
    await waitFor(() => root.dataset.state === "success");
    assert.deepEqual(verifyBody.answer, { steps: [{ angle: 90 }] });
  } finally {
    env.cleanup();
  }
});

test("chain: Next accumulates answers, final verify sends steps, failed verify keeps step answers for retry", async () => {
  let attempts = 0;
  const bodies = [];
  const env = makeEnv({
    challenge: cognitive([
      { family: "path_trace", kind: "point", prompt: "Trace the symbol", image: IMG, width: 420, height: 300 },
      rotateStep({ prompt: "Align the symbol" }),
    ]),
    onVerify: (call) => {
      bodies.push(call.body);
      attempts++;
      if (attempts === 1) return jsonResponse(200, { status: "failed", attempts_left: 2 });
      return jsonResponse(200, { status: "verified", token: "vfy_chain", expires_at: nowSec() + 120 });
    },
  });
  try {
    const root = await renderChallenge(env);
    assert.equal(root.querySelector(".v-cog-step").textContent, "Step 1 of 2");
    assert.equal(root.querySelector(".v-prompt").textContent, "Trace the symbol");
    assert.equal(root.querySelector("[data-act=verify]"), null);
    let next = root.querySelector("[data-act=cog-next]");
    assert.equal(next.textContent, "Next");
    assert.ok(next.disabled, "Next disabled until current step is valid");
    const stage = root.querySelector(".v-cog-stage");
    const rect = stubRect(stage.querySelector(".v-cog-img"));
    clickStage(env.window, stage, rect, 0.4, 0.6);
    assert.equal(next.disabled, false);

    next.click();
    assert.equal(root.querySelector(".v-cog-step").textContent, "Step 2 of 2");
    assert.equal(root.querySelector(".v-prompt").textContent, "Align the symbol");
    assert.equal(root.querySelector("[data-act=cog-next]"), null);
    assert.equal(root.querySelector(".v-cog-stage"), null);
    const slider = root.querySelector(".v-cog-slider");
    assert.equal(slider.value, "0");
    const verify = root.querySelector("[data-act=verify]");
    assert.equal(verify.disabled, false, "rotate step valid at angle 0");
    slide(env, slider, 135);
    verify.click();

    await waitFor(() => root.querySelector(".v-err"), { message: "failed verify inline error" });
    assert.equal(root.dataset.state, "challenge");
    assert.equal(root.querySelector(".v-err").textContent, "Incorrect, try again");
    assert.equal(root.querySelector(".v-cog-step").textContent, "Step 2 of 2", "stays on final step");
    assert.equal(root.querySelector(".v-cog-slider").value, "135", "keeps rotation answer on retry");
    assert.equal(root.querySelector(".v-cog-subject").style.transform, "rotate(135deg)");
    const verifyAgain = root.querySelector("[data-act=verify]");
    assert.equal(verifyAgain.disabled, false, "re-enabled for retry");
    assert.match(root.querySelector(".v-attempts").textContent, /2 attempts left/);

    verifyAgain.click();
    await waitFor(() => root.dataset.state === "success", { message: "chain verified" });
    assert.equal(bodies.length, 2);
    for (const body of bodies) {
      assert.equal(body.answer.steps.length, 2);
      assert.equal(body.answer.steps[0].points.length, 1);
      approx(body.answer.steps[0].points[0][0], 0.4);
      approx(body.answer.steps[0].points[0][1], 0.6);
      assert.deepEqual(body.answer.steps[1], { angle: 135 });
    }
    assert.deepEqual(env.tokens, ["vfy_chain"]);
  } finally {
    env.cleanup();
  }
});

test("chain: accepts three steps defensively and keeps sequential indicators", async () => {
  const env = makeEnv({ challenge: cognitive([rotateStep({ prompt: "One" }), rotateStep({ prompt: "Two" }), rotateStep({ prompt: "Three" })]) });
  try {
    const root = await renderChallenge(env);
    assert.equal(root.querySelector(".v-cog-step").textContent, "Step 1 of 3");
    const next = () => root.querySelector("[data-act=cog-next]");
    assert.equal(next().disabled, false, "rotate step valid at angle 0");
    next().click();
    assert.equal(root.querySelector(".v-cog-step").textContent, "Step 2 of 3");
    assert.equal(root.querySelector("[data-act=verify]"), null);
    next().click();
    assert.equal(root.querySelector(".v-cog-step").textContent, "Step 3 of 3");
    assert.equal(next(), null);
    assert.equal(root.querySelector("[data-act=verify]").disabled, false);
  } finally {
    env.cleanup();
  }
});

test("cognitive: malformed new-family payloads become invalid_challenge", async () => {
  const invalid = [
    { steps: [{ family: "unknown", kind: "order", image: IMG, width: 100, height: 100 }] },
    { steps: [{ family: "click_order", kind: "points", image: IMG, width: 100, height: 100 }] },
    { steps: [{ family: "dot_count", kind: "order", image: IMG, width: 100, height: 100 }] },
    { steps: [{ family: "block_fit", kind: "order", image: IMG, width: 100, height: 100, options: [IMG] }] },
    { steps: [{ family: "click_order", kind: "order", width: 100, height: 100 }] },
    { steps: [{ family: "dot_count", kind: "count", image: "data:image/svg+xml;base64,PHN2Zz4=", width: 100, height: 100 }] },
    { steps: [{ family: "dot_count", kind: "count", image: IMG, width: 0, height: 100 }] },
    { steps: [{ family: "block_fit", kind: "choose", image: IMG, width: 100, height: 100 }] },
    { steps: [{ family: "block_fit", kind: "choose", image: IMG, width: 100, height: 100, options: IMG }] },
    { steps: [{ family: "block_fit", kind: "choose", image: IMG, width: 100, height: 100, options: [] }] },
    { steps: [{ family: "block_fit", kind: "choose", image: IMG, width: 100, height: 100, options: [IMG, IMG, IMG, IMG, IMG, IMG, IMG] }] },
    { steps: [{ family: "block_fit", kind: "choose", image: IMG, width: 100, height: 100, options: [IMG, "javascript:alert(1)", IMG, IMG] }] },
    { steps: [{ family: "block_fit", kind: "choose", image: IMG, width: 100, height: 100, options: [IMG, "data:image/svg+xml;base64,PHN2Zz4=", IMG, IMG] }] },
    { steps: [{ family: "block_fit", kind: "choose", image: IMG, width: 100, height: 100, options: [IMG, 42, IMG, IMG] }] },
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
      await waitFor(() => root.dataset.state === "error", { message: "invalid cognitive challenge" });
      assert.equal(errors.length, 1);
      assert.equal(errors[0].code, "invalid_challenge");
    } finally {
      env.cleanup();
    }
  }
});

test("click_order: appends ordered pins, pins are fixed, clear resets, max 10, verify sends ordered points", async () => {
  let verifyBody;
  const env = makeEnv({
    challenge: cognitive([orderStep()]),
    onVerify: (call) => {
      verifyBody = call.body;
      return jsonResponse(200, { status: "verified", token: "vfy_cog", expires_at: nowSec() + 120 });
    },
  });
  try {
    const root = await renderChallenge(env);
    const verify = root.querySelector("[data-act=verify]");
    assert.ok(verify.disabled, "verify disabled before any click");
    assert.ok(root.querySelector(".v-cog-tools"), "toolbar is reserved even before Clear appears");
    const clear = root.querySelector("[data-act=cog-clear]");
    assert.equal(clear.hidden, true);
    const stage = root.querySelector(".v-cog-stage");
    const rect = stubRect(stage.querySelector(".v-cog-img"));
    assert.equal(stage.querySelector(".v-cog-img").getAttribute("alt"), "Puzzle image");

    clickStage(env.window, stage, rect, 0.1, 0.2);
    clickStage(env.window, stage, rect, 0.6, 0.7);
    let pins = [...root.querySelectorAll(".v-cog-pin")];
    assert.equal(pins.length, 2);
    assert.equal(pins[0].tagName, "SPAN");
    assert.equal(pins[0].textContent, "1");
    assert.equal(pins[1].textContent, "2");
    assert.equal(pins[0].getAttribute("aria-hidden"), "true");
    assert.equal(parseFloat(pins[0].style.left), 10);
    assert.equal(parseFloat(pins[0].style.top), 20);
    assert.equal(parseFloat(pins[1].style.left), 60);
    assert.equal(clear.hidden, false);
    assert.equal(verify.disabled, false);

    pins[0].click();
    assert.equal(root.querySelectorAll(".v-cog-pin").length, 2, "fixed pins are not removable");
    clickStage(env.window, stage, rect, 0.1, 0.2);
    pins = [...root.querySelectorAll(".v-cog-pin")];
    assert.equal(pins.length, 3, "same spot clicked again appends another ordered point");
    assert.equal(pins[2].textContent, "3");

    clear.click();
    assert.equal(root.querySelectorAll(".v-cog-pin").length, 0);
    assert.ok(verify.disabled);
    assert.equal(clear.hidden, true);

    for (let i = 0; i < 12; i++) clickStage(env.window, stage, rect, 0.05 + i * 0.05, 0.1 + i * 0.04);
    assert.equal(root.querySelectorAll(".v-cog-pin").length, 10, "capped at 10 clicks");
    assert.equal(verify.disabled, false);
    verify.click();
    await waitFor(() => root.dataset.state === "success");
    const pts = verifyBody.answer.steps[0].points;
    assert.equal(verifyBody.answer.steps.length, 1);
    assert.equal(pts.length, 10);
    approx(pts[0][0], 0.05);
    approx(pts[0][1], 0.1);
    approx(pts[9][0], 0.5);
    approx(pts[9][1], 0.46);
  } finally {
    env.cleanup();
  }
});

test("dot_count: numeric input validates non-negative integers and sends count", async () => {
  let verifyBody;
  const env = makeEnv({
    challenge: cognitive([countStep({ prompt: "How many dots?" })]),
    onVerify: (call) => {
      verifyBody = call.body;
      return jsonResponse(200, { status: "verified", token: "vfy_cog", expires_at: nowSec() + 120 });
    },
  });
  try {
    const root = await renderChallenge(env);
    const prompt = root.querySelector(".v-prompt");
    assert.equal(prompt.textContent, "How many dots?");
    const input = root.querySelector(".v-cog-count");
    assert.ok(input, "numeric input rendered");
    assert.equal(input.tagName, "INPUT");
    assert.ok(input.classList.contains("v-input"), "reuses v-input styling");
    assert.equal(input.getAttribute("type"), "text");
    assert.equal(input.getAttribute("inputmode"), "numeric");
    assert.equal(input.getAttribute("pattern"), "[0-9]*");
    assert.equal(input.getAttribute("maxlength"), "4");
    assert.equal(input.getAttribute("aria-label"), "Count answer");
    assert.equal(root.querySelector(".v-cog-img").getAttribute("alt"), "Puzzle image");
    assert.equal(root.querySelector(".v-cog-stage"), null, "count image is not a click stage");
    const verify = root.querySelector("[data-act=verify]");
    assert.ok(verify.disabled, "verify disabled while empty");

    for (const bad of ["", " ", "abc", "-1", "1.5", "12.0", "1e3", "+2", "10000", " 4 5 "]) {
      typeInto(env, input, bad);
      assert.ok(verify.disabled, `verify stays disabled for ${JSON.stringify(bad)}`);
    }
    typeInto(env, input, "0");
    assert.equal(verify.disabled, false, "zero is a valid non-negative integer");
    typeInto(env, input, "42");
    assert.equal(verify.disabled, false);

    verify.click();
    await waitFor(() => root.dataset.state === "success");
    assert.deepEqual(verifyBody.answer, { steps: [{ count: 42 }] });
  } finally {
    env.cleanup();
  }
});

test("block_fit: single-select option grid uses aria-pressed and sends zero-based choice", async () => {
  let verifyBody;
  const opts = [IMG, "data:image/png;base64,AAAA", "/assets/opt2.png", "https://cdn.test/o.png"];
  const env = makeEnv({
    challenge: cognitive([chooseStep({ options: opts })]),
    onVerify: (call) => {
      verifyBody = call.body;
      return jsonResponse(200, { status: "verified", token: "vfy_cog", expires_at: nowSec() + 120 });
    },
  });
  try {
    const root = await renderChallenge(env);
    assert.equal(root.querySelector(".v-prompt").textContent, "Pick the match");
    const matrix = root.querySelector(".v-cog-figure .v-cog-img");
    assert.equal(matrix.getAttribute("src"), IMG);
    assert.equal(matrix.getAttribute("alt"), "Puzzle image");
    assert.equal(root.querySelector(".v-cog-stage"), null, "choose image is not a click stage");
    const buttons = [...root.querySelectorAll(".v-cog-options .v-cog-opt")];
    assert.equal(buttons.length, 4);
    const expectedSrcs = [IMG, "data:image/png;base64,AAAA", API + "/assets/opt2.png", "https://cdn.test/o.png"];
    buttons.forEach((b, i) => {
      assert.equal(b.tagName, "BUTTON");
      assert.equal(b.getAttribute("aria-pressed"), "false");
      assert.equal(b.getAttribute("aria-label"), "Option " + (i + 1));
      const img = b.querySelector("img");
      assert.equal(img.getAttribute("src"), expectedSrcs[i]);
      assert.equal(img.getAttribute("alt"), "");
    });
    const verify = root.querySelector("[data-act=verify]");
    assert.ok(verify.disabled);

    buttons[2].click();
    assert.deepEqual(buttons.map((b) => b.getAttribute("aria-pressed")), ["false", "false", "true", "false"]);
    assert.equal(verify.disabled, false);
    buttons[0].click();
    assert.deepEqual(buttons.map((b) => b.getAttribute("aria-pressed")), ["true", "false", "false", "false"]);
    assert.equal(verify.disabled, false);
    buttons[2].click();
    assert.deepEqual(buttons.map((b) => b.getAttribute("aria-pressed")), ["false", "false", "true", "false"]);
    buttons[2].click();
    assert.deepEqual(buttons.map((b) => b.getAttribute("aria-pressed")), ["false", "false", "true", "false"], "selected option stays selected");

    verify.click();
    await waitFor(() => root.dataset.state === "success");
    assert.deepEqual(verifyBody.answer, { steps: [{ choice: 2 }] });
  } finally {
    env.cleanup();
  }
});

test("new families: kinds derive from family or match payload, prompts fall back and are capped", async () => {
  const longPrompt = "x".repeat(400);
  let env = makeEnv({
    challenge: cognitive([
      { family: "click_order", prompt: "", image: IMG, width: 420, height: 300 },
      { family: "dot_count", kind: "count", prompt: longPrompt, image: IMG, width: 420, height: 300 },
      { family: "block_fit", prompt: "", image: IMG, width: 420, height: 300, options: [IMG, IMG, IMG, IMG, IMG, IMG] },
    ]),
  });
  try {
    const root = await renderChallenge(env);
    assert.equal(root.querySelector(".v-prompt").textContent, "Click the targets in the order instructed");
    const stage = root.querySelector(".v-cog-stage");
    const rect = stubRect(stage.querySelector(".v-cog-img"));
    clickStage(env.window, stage, rect, 0.5, 0.5);
    root.querySelector("[data-act=cog-next]").click();
    assert.equal(root.querySelector(".v-prompt").textContent, longPrompt.slice(0, 300), "prompt length capped");
    assert.ok(root.querySelector(".v-cog-count"));
    const input = root.querySelector(".v-cog-count");
    typeInto(env, input, "3");
    root.querySelector("[data-act=cog-next]").click();
    assert.equal(root.querySelector(".v-prompt").textContent, "Select the option that matches");
    assert.equal(root.querySelectorAll(".v-cog-opt").length, 6, "up to 6 options accepted");
  } finally {
    env.cleanup();
  }
});

test("mixed chain: click_order, dot_count and block_fit accumulate with Next/Verify and keep answers on retry", async () => {
  let attempts = 0;
  const bodies = [];
  const env = makeEnv({
    challenge: cognitive([orderStep({ prompt: "Order up" }), countStep({ prompt: "How many?" }), chooseStep({ prompt: "Pick one" })]),
    onVerify: (call) => {
      bodies.push(call.body);
      attempts++;
      if (attempts === 1) return jsonResponse(200, { status: "failed", attempts_left: 2 });
      return jsonResponse(200, { status: "verified", token: "vfy_mix", expires_at: nowSec() + 120 });
    },
  });
  try {
    const root = await renderChallenge(env);
    assert.equal(root.querySelector(".v-cog-step").textContent, "Step 1 of 3");
    assert.equal(root.querySelector(".v-prompt").textContent, "Order up");
    assert.equal(root.querySelector("[data-act=verify]"), null);
    let next = root.querySelector("[data-act=cog-next]");
    assert.ok(next.disabled);
    const stage = root.querySelector(".v-cog-stage");
    const rect = stubRect(stage.querySelector(".v-cog-img"));
    clickStage(env.window, stage, rect, 0.2, 0.3);
    clickStage(env.window, stage, rect, 0.8, 0.7);
    assert.equal(root.querySelectorAll(".v-cog-pin").length, 2);
    assert.equal(next.disabled, false);
    next.click();

    assert.equal(root.querySelector(".v-cog-step").textContent, "Step 2 of 3");
    assert.equal(root.querySelector(".v-prompt").textContent, "How many?");
    next = root.querySelector("[data-act=cog-next]");
    assert.ok(next.disabled);
    const input = root.querySelector(".v-cog-count");
    typeInto(env, input, "4");
    assert.equal(next.disabled, false);
    next.click();

    assert.equal(root.querySelector(".v-cog-step").textContent, "Step 3 of 3");
    assert.equal(root.querySelector(".v-prompt").textContent, "Pick one");
    assert.equal(root.querySelector("[data-act=cog-next]"), null);
    const verify = root.querySelector("[data-act=verify]");
    assert.ok(verify.disabled);
    const options = [...root.querySelectorAll(".v-cog-opt")];
    options[2].click();
    assert.equal(verify.disabled, false);
    verify.click();

    await waitFor(() => root.querySelector(".v-err"), { message: "failed verify inline error" });
    assert.equal(root.querySelector(".v-err").textContent, "Incorrect, try again");
    assert.equal(root.querySelector(".v-cog-step").textContent, "Step 3 of 3");
    assert.equal(root.querySelector(".v-cog-opt[aria-pressed=true]").getAttribute("data-cog-choice"), "2", "choice preserved on retry");
    const verifyAgain = root.querySelector("[data-act=verify]");
    assert.equal(verifyAgain.disabled, false);
    verifyAgain.click();
    await waitFor(() => root.dataset.state === "success");
    assert.equal(bodies.length, 2);
    for (const body of bodies) {
      const steps = body.answer.steps;
      assert.equal(steps.length, 3);
      assert.equal(steps[0].points.length, 2);
      approx(steps[0].points[0][0], 0.2);
      approx(steps[0].points[0][1], 0.3);
      approx(steps[0].points[1][0], 0.8);
      approx(steps[0].points[1][1], 0.7);
      assert.deepEqual(steps[1], { count: 4 });
      assert.deepEqual(steps[2], { choice: 2 });
    }
    assert.deepEqual(env.tokens, ["vfy_mix"]);
  } finally {
    env.cleanup();
  }
});

test("slider_fit: malformed payloads become invalid_challenge", async () => {
  const invalid = [
    { steps: [{ family: "slider_fit", kind: "slider", image: IMG, width: 420, height: 300, piece_width: 110, piece_height: 110 }] },
    { steps: [sliderStep({ piece: "data:image/svg+xml;base64,PHN2Zz4=" })] },
    { steps: [sliderStep({ piece: "javascript:alert(1)" })] },
    { steps: [sliderStep({ piece: 42 })] },
    { steps: [sliderStep({ piece: undefined, piece_url: IMG })] },
    { steps: [sliderStep({ kind: "rotate" })] },
    { steps: [sliderStep({ kind: "points" })] },
    { steps: [{ ...sliderStep(), family: "rotate_match" }] },
    { steps: [sliderStep({ image: "data:image/svg+xml;base64,PHN2Zz4=" })] },
    { steps: [sliderStep({ width: 0 })] },
    { steps: [sliderStep({ piece_width: undefined })] },
    { steps: [sliderStep({ piece_height: undefined })] },
    { steps: [sliderStep({ piece_width: 0 })] },
    { steps: [sliderStep({ piece_height: 0 })] },
    { steps: [sliderStep({ piece_width: 23 })] },
    { steps: [sliderStep({ piece_height: 23 })] },
    { steps: [sliderStep({ piece_width: 421 })] },
    { steps: [sliderStep({ piece_height: 301 })] },
    { steps: [sliderStep({ piece_width: 110.5 })] },
    { steps: [sliderStep({ piece_height: "110.5" })] },
    { steps: [sliderStep({ piece_width: -48 })] },
    { steps: [sliderStep({ piece_width: "abc" })] },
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
      await waitFor(() => root.dataset.state === "error", { message: "invalid slider cognitive challenge" });
      assert.equal(errors.length, 1);
      assert.equal(errors[0].code, "invalid_challenge");
    } finally {
      env.cleanup();
    }
  }
});

test("slider_fit: renders background and piece, slider maps to center fraction, verify sends x", async () => {
  let verifyBody;
  const env = makeEnv({
    challenge: cognitive([sliderStep({ prompt: "" })]),
    onVerify: (call) => {
      verifyBody = call.body;
      return jsonResponse(200, { status: "verified", token: "vfy_slider", expires_at: nowSec() + 120 });
    },
  });
  try {
    const root = await renderChallenge(env);
    assert.equal(root.querySelector(".v-prompt").textContent, "Slide the puzzle piece into the matching gap.");
    const stage = root.querySelector(".v-cog-stage");
    assert.equal(stage.getAttribute("role"), "group");
    assert.equal(stage.getAttribute("aria-label"), "Fit the puzzle piece");
    const bg = stage.querySelector(".v-cog-img");
    assert.equal(bg.getAttribute("src"), IMG);
    assert.equal(bg.getAttribute("alt"), "Puzzle image");
    const piece = stage.querySelector(".v-cog-piece");
    assert.ok(piece, "piece overlay rendered");
    assert.equal(piece.getAttribute("src"), IMG);
    assert.equal(piece.getAttribute("alt"), "");
    assert.equal(piece.getAttribute("draggable"), "false");
    const expectedWidth = (110 / 420) * 100;
    approx(parseFloat(piece.style.width), expectedWidth, 1e-4);
    const expectedAtZero = (55 / 420) * 100;
    approx(parseFloat(piece.style.left), expectedAtZero, 1e-4);
    assert.match(piece.style.transform, /translate\(-50%,\s*-50%\)/);
    const slider = root.querySelector(".v-cog-slider");
    assert.equal(slider.getAttribute("type"), "range");
    assert.equal(slider.getAttribute("min"), "0");
    assert.equal(slider.getAttribute("max"), "1000");
    assert.equal(slider.getAttribute("step"), "1");
    assert.equal(slider.value, "0");
    assert.equal(slider.getAttribute("aria-label"), "Piece position");
    assert.equal(root.querySelector(".v-cog-stage .v-cog-slider"), null, "slider is outside the image stage");
    const verify = root.querySelector("[data-act=verify]");
    assert.equal(verify.disabled, false, "initial slider 0 is allowed");

    slide(env, slider, 1000);
    assert.equal(slider.value, "1000");
    approx(parseFloat(piece.style.left), ((365 / 420) * 100), 1e-4);
    slide(env, slider, 500);
    approx(parseFloat(piece.style.left), 50, 1e-4);
    verify.click();
    await waitFor(() => root.dataset.state === "success");
    assert.equal(verifyBody.answer.steps.length, 1);
    approx(verifyBody.answer.steps[0].x, 0.5);
    assert.deepEqual(env.tokens, ["vfy_slider"]);
  } finally {
    env.cleanup();
  }
});

test("slider_fit: endpoints answer, retry preserves slider value and answer", async () => {
  let attempts = 0;
  const bodies = [];
  const env = makeEnv({
    challenge: cognitive([sliderStep({ prompt: "Fit it" })]),
    onVerify: (call) => {
      bodies.push(call.body);
      attempts++;
      if (attempts === 1) return jsonResponse(200, { status: "failed", attempts_left: 2 });
      return jsonResponse(200, { status: "verified", token: "vfy_slider2", expires_at: nowSec() + 120 });
    },
  });
  try {
    const root = await renderChallenge(env);
    assert.equal(root.querySelector(".v-prompt").textContent, "Fit it");
    const slider = root.querySelector(".v-cog-slider");
    const piece = root.querySelector(".v-cog-piece");
    slide(env, slider, 0);
    const verify = root.querySelector("[data-act=verify]");
    assert.equal(verify.disabled, false);
    verify.click();
    await waitFor(() => root.querySelector(".v-err"), { message: "failed slider verify" });
    assert.equal(root.querySelector(".v-cog-slider").value, "0", "slider value preserved on retry");
    assert.ok(Math.abs(parseFloat(root.querySelector(".v-cog-piece").style.left) - (55 / 420) * 100) < 1e-4);
    approx(bodies[0].answer.steps[0].x, 55 / 420);

    slide(env, root.querySelector(".v-cog-slider"), 1000);
    assert.equal(piece.style.left, root.querySelector(".v-cog-piece").style.left);
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => root.dataset.state === "success");
    assert.equal(bodies.length, 2);
    for (const body of bodies) assert.equal(body.answer.steps.length, 1);
    approx(bodies[1].answer.steps[0].x, 365 / 420);
    assert.deepEqual(env.tokens, ["vfy_slider2"]);
  } finally {
    env.cleanup();
  }
});

test("slider_fit: mixed chain with other kinds accumulates and submits slider x", async () => {
  let verifyBody;
  const env = makeEnv({
    challenge: cognitive([
      clickStep({ prompt: "Targets" }),
      sliderStep({ prompt: "Slide" }),
      countStep({ prompt: "Count" }),
    ]),
    onVerify: (call) => {
      verifyBody = call.body;
      return jsonResponse(200, { status: "verified", token: "vfy_smix", expires_at: nowSec() + 120 });
    },
  });
  try {
    const root = await renderChallenge(env);
    assert.equal(root.querySelector(".v-cog-step").textContent, "Step 1 of 3");
    const stage = root.querySelector(".v-cog-stage");
    const rect = stubRect(stage.querySelector(".v-cog-img"));
    clickStage(env.window, stage, rect, 0.3, 0.6);
    root.querySelector("[data-act=cog-next]").click();

    assert.equal(root.querySelector(".v-cog-step").textContent, "Step 2 of 3");
    assert.equal(root.querySelector(".v-prompt").textContent, "Slide");
    const slider = root.querySelector(".v-cog-slider");
    assert.equal(slider.value, "0");
    slide(env, slider, 750);
    assert.equal(slider.value, "750");
    root.querySelector("[data-act=cog-next]").click();

    assert.equal(root.querySelector(".v-cog-step").textContent, "Step 3 of 3");
    const input = root.querySelector(".v-cog-count");
    typeInto(env, input, "7");
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => root.dataset.state === "success");
    const steps = verifyBody.answer.steps;
    assert.equal(steps.length, 3);
    approx(steps[0].points[0][0], 0.3);
    approx(steps[0].points[0][1], 0.6);
    approx(steps[1].x, (55 + 0.75 * 310) / 420);
    assert.deepEqual(steps[2], { count: 7 });
  } finally {
    env.cleanup();
  }
});

test("dist styles: dark inner surface derives from theme tokens and turnstile uses card surface", () => {
  const js = WIDGET_CODE();
  assert.equal(js.includes("#0b1220"), false, "hardcoded navy input surface is gone");
  assert.match(js, /\.v-turnstile\{[^}]*background:var\(--card-bg\)/);
  assert.match(js, /--d-in:var\(--bg\);--d-in:color-mix\(in srgb,var\(--bg\) 90%,var\(--tx\) 10%\)/);
  assert.match(js, /--in-bg:var\(--v-input-background,var\(--d-in\)\)/);
  assert.match(js, /\.v-cog-stage\{/);
});
