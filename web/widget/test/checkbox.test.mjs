import test from "node:test";
import assert from "node:assert/strict";
import {
  arithmeticChallenge,
  imageChallenge,
  jsonResponse,
  nowSec,
  setInput,
  setup,
  siteConfig,
  sleep,
  waitFor,
} from "./helpers.mjs";
import { TEST_SALT } from "./pq-node.mjs";

const API = "https://api.test";

function router({ config, onChallenge, onVerify }) {
  return async (call) => {
    if (call.method === "GET" && call.url === `${API}/api/v1/sites/pub_test/config`) {
      const cfg = config === undefined ? siteConfig() : config;
      return jsonResponse(200, typeof cfg === "function" ? cfg(call) : cfg);
    }
    if (call.method === "POST" && call.url === `${API}/api/v1/challenges`) return onChallenge(call);
    if (call.method === "POST" && /\/api\/v1\/challenges\/[^/]+\/verify$/.test(call.url)) return onVerify(call);
    return jsonResponse(404, { error: { code: "not_found", message: "no route " + call.url } });
  };
}

function challengeResponse(ch, session = "ses_c") {
  return jsonResponse(200, { status: "challenge", session, challenge: { ...ch, id: ch.id || "chl_c", expires_at: ch.expires_at || nowSec() + 120, expires_in: 120, max_attempts: ch.max_attempts || 3 } });
}

async function checklist(env) {
  const root = env.root();
  await waitFor(() => root.dataset.state === "idle", { message: "idle checkbox" });
  return root.querySelector('[data-act="start"]');
}

test("checkbox mode (default): shows I'm not a bot, sends no challenge until clicked, passive succeeds inline", async () => {
  const env = setup({
    verificationMode: "checkbox",
    handler: router({
      onChallenge: () => jsonResponse(200, { status: "verified", session: "ses_pass", token: "vfy_pass", expires_at: nowSec() + 120, expires_in: 120 }),
      onVerify: () => jsonResponse(500, {}),
    }),
  });
  try {
    const tokens = [];
    const w = env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, callback: (t) => tokens.push(t) });
    const root = env.root();
    const box = await checklist(env);
    assert.ok(box, "checkbox button exists");
    assert.equal(box.getAttribute("role"), "checkbox");
    assert.equal(box.getAttribute("aria-checked"), "false");
    assert.match(box.textContent, /I'm not a bot/);
    assert.equal(root.querySelector(".v-title").textContent.trim(), "Verify you are human");
    await sleep(40);
    assert.equal(env.calls.filter((c) => c.method === "POST").length, 0, "no challenge request before the click");
    assert.equal(env.calls.filter((c) => c.method === "GET" && c.url.endsWith("/config")).length, 1, "config fetched to resolve the mode");

    box.click();
    await waitFor(() => root.dataset.state === "success", { message: "passive success after click" });
    assert.equal(w.getResponse(), "vfy_pass");
    assert.deepEqual(tokens, ["vfy_pass"]);
    assert.equal(root.querySelector(".v-overlay"), null, "passive approval needs no popup");
    assert.equal(env.calls.filter((c) => c.method === "POST" && c.url.endsWith("/challenges")).length, 1);

    // reset() returns to the unchecked checkbox, not an automatic request.
    await w.reset();
    await waitFor(() => root.dataset.state === "idle");
    assert.equal(root.querySelector('[data-act="start"]').getAttribute("aria-checked"), "false");
    assert.equal(w.getResponse(), null);
    // execute() starts the flow like a click.
    await w.execute();
    await waitFor(() => env.calls.filter((c) => c.method === "POST" && c.url.endsWith("/challenges")).length === 2);
  } finally {
    env.cleanup();
  }
});

test("checkbox mode: image challenge opens in a popup, close returns to idle, solve closes popup", async () => {
  let verifyCalls = 0;
  const env = setup({
    verificationMode: "checkbox",
    handler: router({
      onChallenge: () => challengeResponse(imageChallenge("select_category", { category: "animals", prompt: "Select all animals" }), "ses_img"),
      onVerify: (call) => {
        verifyCalls++;
        const ok = Array.isArray(call.body.answer) && call.body.answer.slice().sort().join(",") === "t0,t2";
        return ok
          ? jsonResponse(200, { status: "verified", token: "vfy_img", expires_at: nowSec() + 120 })
          : jsonResponse(200, { status: "failed", attempts_left: 2 });
      },
    }),
  });
  try {
    const tokens = [];
    const w = env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, callback: (t) => tokens.push(t) });
    const root = env.root();
    const box = await checklist(env);
    box.click();
    await waitFor(() => root.dataset.state === "challenge", { message: "challenge popup" });

    const overlay = root.querySelector(".v-overlay");
    const dialog = root.querySelector(".v-dialog");
    assert.ok(overlay && dialog, "popup overlay and dialog rendered");
    assert.equal(dialog.getAttribute("role"), "dialog");
    assert.equal(dialog.getAttribute("aria-modal"), "true");
    assert.equal(root.dataset.modal, "open");
    assert.equal(dialog.querySelector(".v-prompt").textContent, "Select all images with animals");
    assert.equal(root.querySelectorAll(".v-tile").length, 6);
    assert.equal(root.querySelector(".v-title").textContent.trim(), "Checking your browser");
    assert.match(root.querySelector(".v-body").textContent, /Verifying…/);
    assert.equal(env.shadow().activeElement, dialog.querySelector(".v-tile"), "focus moves into popup");

    // Close button returns to the unchecked checkbox without verifying.
    dialog.querySelector('[data-act="close-popup"]').click();
    await waitFor(() => root.dataset.state === "idle");
    assert.equal(root.querySelector(".v-overlay"), null);
    assert.equal(root.dataset.modal, "closed");
    assert.equal(verifyCalls, 0);
    assert.equal(env.shadow().activeElement, root.querySelector('[data-act="start"]'));

    // Start again, solve inside the popup.
    root.querySelector('[data-act="start"]').click();
    await waitFor(() => root.dataset.state === "challenge" && root.querySelector(".v-dialog"));
    const tiles = [...root.querySelectorAll(".v-tile")];
    tiles[0].click();
    tiles[2].click();
    root.querySelector('[data-act="verify"]').click();
    await waitFor(() => root.dataset.state === "success", { message: "verified after popup solve" });
    assert.equal(root.querySelector(".v-overlay"), null, "popup closes on success");
    assert.equal(w.getResponse(), "vfy_img");
    assert.deepEqual(tokens, ["vfy_img"]);
    assert.equal(verifyCalls, 1);
  } finally {
    env.cleanup();
  }
});

test("checkbox mode: arithmetic, text, audio and pow challenges all open in the popup", async () => {
  const cases = [
    {
      type: "arithmetic",
      challenge: arithmeticChallenge(),
      answer: "75",
    },
    {
      type: "text",
      challenge: { id: "chl_text", type: "text", payload: { image: "/api/v1/assets/text.png", width: 160, height: 48, prompt: "" } },
      answer: "abcde",
    },
    {
      type: "audio",
      challenge: { id: "chl_audio", type: "audio", payload: { audio: "data:audio/wav;base64,UklGRg==", prompt: "", language: "en" } },
      answer: "1234",
    },
    {
      type: "pow",
      challenge: {
        id: "chl_pow",
        type: "pow",
        max_attempts: 1,
        payload: {
          algorithm: "argon2id-memory-bound-v1",
          challenge: "YWJj",
          session: "row",
          expires_at: nowSec() + 120,
          difficulty: 4,
          salt: TEST_SALT,
          m_kib: 64,
          time: 1,
          threads: 1,
        },
      },
      answer: "42",
    },
  ];
  for (const tc of cases) {
    let verifyCalls = 0;
    const fakeWorker =
      tc.type === "pow"
        ? class {
            onmessage = null;
            onerror = null;
            postMessage() {}
            terminate() {}
          }
        : undefined;
    const env = setup({
      verificationMode: "checkbox",
      worker: fakeWorker,
      handler: router({
        onChallenge: () => challengeResponse(tc.challenge, "ses_" + tc.type),
        onVerify: () => {
          verifyCalls++;
          return jsonResponse(200, { status: "verified", token: "vfy_" + tc.type, expires_at: nowSec() + 120 });
        },
      }),
    });
    try {
      const w = env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
      const root = env.root();
      const box = await checklist(env);
      box.click();
      await waitFor(() => root.dataset.state === "challenge" && root.querySelector(".v-dialog"), { message: tc.type + " popup" });
      const dialog = root.querySelector(".v-dialog");
      assert.ok(dialog, tc.type + " popup dialog");
      if (tc.type === "pow") {
        assert.equal(dialog.querySelector(".v-dialog__title").textContent.trim(), "Checking your browser");
        assert.ok(dialog.querySelector(".v-pow"));
        assert.ok(dialog.querySelector('[data-act="close-popup"]'));
      } else if (tc.type === "image") {
        assert.ok(dialog.querySelector(".v-grid"));
      } else {
        assert.ok(dialog.querySelector(".v-prompt"), tc.type + " prompt inside dialog");
        if (tc.type !== "audio") {
          const input = dialog.querySelector("input.v-input");
          setInput(env.window, input, tc.answer);
          dialog.querySelector('[data-act="verify"]').click();
          await waitFor(() => root.dataset.state === "success", { message: tc.type + " success" });
          assert.equal(w.getResponse(), "vfy_" + tc.type);
          assert.equal(verifyCalls, 1);
          assert.equal(root.querySelector(".v-overlay"), null);
        }
      }
    } finally {
      env.cleanup();
    }
  }
});

test("verification flow is a customization: server inline mode auto-starts; explicit render option wins", async () => {
  // Server config inline -> old auto-start inline challenge, no checkbox.
  const inlineCfg = siteConfig({ widget: { verification_mode: "inline" } });
  const env = setup({
    verificationMode: "checkbox", // do not inject an inline override
    handler: router({
      config: inlineCfg,
      onChallenge: () => challengeResponse(arithmeticChallenge()),
      onVerify: () => jsonResponse(200, { status: "verified", token: "vfy_inline", expires_at: nowSec() + 120 }),
    }),
  });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge", { message: "inline auto start" });
    assert.equal(root.querySelector('[data-act="start"]'), null);
    assert.equal(root.querySelector(".v-overlay"), null, "inline mode has no popup");
    assert.ok(root.querySelector(".v-body .v-prompt"), "challenge rendered inline");
  } finally {
    env.cleanup();
  }

  // Server config checkbox + explicit inline render option -> inline wins.
  const env2 = setup({
    verificationMode: "checkbox",
    handler: router({
      config: inlineCfg,
      onChallenge: () => challengeResponse(arithmeticChallenge()),
      onVerify: () => jsonResponse(200, { status: "verified", token: "vfy_i2", expires_at: nowSec() + 120 }),
    }),
  });
  try {
    env2.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, verificationMode: "inline" });
    const root = env2.root();
    await waitFor(() => root.dataset.state === "challenge");
    assert.equal(root.querySelector(".v-overlay"), null);
  } finally {
    env2.cleanup();
  }
});
