import test from "node:test";
import assert from "node:assert/strict";
import {
  WIDGET_CODE,
  arithmeticChallenge,
  imageChallenge,
  jsonResponse,
  keyEnter,
  nowSec,
  setInput,
  setup,
  siteConfig,
  sleep,
  waitFor,
} from "./helpers.mjs";
import { TEST_SALT, pqAnswer, powPassword } from "./pq-node.mjs";

const API = "https://api.test";

function apiRouter({ config, onChallenge, onVerify }) {
  return async (call) => {
    if (call.method === "GET" && call.url === `${API}/api/v1/sites/pub_test/config`) {
      if (config === undefined) return jsonResponse(200, siteConfig());
      if (config === null) return jsonResponse(500, { error: { code: "internal_error", message: "x" } });
      return jsonResponse(200, typeof config === "function" ? config(call) : config);
    }
    if (call.method === "POST" && call.url === `${API}/api/v1/challenges`) return onChallenge(call);
    if (call.method === "POST" && /\/api\/v1\/challenges\/[^/]+\/verify$/.test(call.url)) return onVerify(call);
    return jsonResponse(404, { error: { code: "not_found", message: "no route " + call.url } });
  };
}

test("preview mode renders the verified state without any network request", async () => {
  const calls = [];
  const env = setup({
    handler: async (call) => {
      calls.push(call);
      return jsonResponse(500, { error: { code: "internal_error", message: "preview must not call the API" } });
    },
  });
  try {
    const tokens = [];
    const errors = [];
    const w = env.window.Verity.render("#captcha", {
      sitekey: "pub_preview",
      apiBase: API,
      preview: true,
      callback: (t) => tokens.push(t),
      error: (e) => errors.push(e),
    });
    await sleep(60);
    const root = env.root();
    assert.equal(root.dataset.state, "success");
    assert.equal(root.querySelector(".v-title").textContent.trim(), "Verified");
    assert.equal(w.getResponse(), null);
    assert.deepEqual(tokens, []);
    assert.deepEqual(errors, []);
    await w.reset();
    await w.execute();
    await sleep(30);
    assert.equal(calls.length, 0, "preview mode must never fetch config, challenge or verify");
    assert.equal(root.dataset.state, "success");
  } finally {
    env.cleanup();
  }
});

test("passive auto-verify: token, callback once, success UI, no global leaks, double-load guard", async () => {
  const env = setup({
    handler: apiRouter({
      onChallenge: () => jsonResponse(200, { status: "verified", session: "ses_pass", token: "vfy_pass", expires_at: nowSec() + 120, expires_in: 120 }),
      onVerify: () => jsonResponse(500, {}),
    }),
  });
  try {
    const tokens = [];
    const errors = [];
    const w = env.window.Verity.render("#captcha", {
      sitekey: "pub_test",
      apiBase: API,
      callback: (t) => tokens.push(t),
      error: (e) => errors.push(e),
    });
    assert.equal(env.window.Verity.version, "1.0.0");
    assert.deepEqual(env.addedKeys.sort(), ["Verity"]);
    assert.equal(w.el, env.host());
    // double-loading keeps the same global
    const first = env.window.Verity;
    env.window.eval(WIDGET_CODE());
    assert.equal(env.window.Verity, first);

    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_pass", { message: "passive token" });
    assert.equal(w.getResponse(), "vfy_pass");
    assert.deepEqual(tokens, ["vfy_pass"]);
    assert.deepEqual(errors, []);
    const root = env.root();
    assert.equal(root.dataset.state, "success");
    assert.equal(root.querySelector(".v-title").textContent.trim(), "Verified");
    assert.match(root.querySelector(".v-body").textContent, /Verification complete/);
    assert.match(root.querySelector(".v-foot").textContent, /Protected by Verity/);
    assert.equal(env.debug.length, 0, "no debug errors logged: " + env.debug.join("\n"));

    // request shape
    const chCall = env.calls.find((c) => c.method === "POST" && c.url.endsWith("/challenges"));
    assert.equal(chCall.credentials, "omit"); // public API uses no cookies
    assert.equal(chCall.headers.Accept, "application/json");
    assert.equal(chCall.body.sitekey, "pub_test");
    assert.equal(chCall.body.action, "default");
    assert.equal(chCall.body.hostname, "page.test");
    assert.equal(chCall.body.preferred_type, undefined);
    assert.equal(chCall.body.browser.js, true);
    assert.equal(typeof chCall.body.browser.worker, "boolean");
    assert.equal(typeof chCall.body.browser.webcrypto, "boolean");
    assert.ok(chCall.body.browser.init_ms >= 0);
    // config request shape
    const cfgCall = env.calls.find((c) => c.method === "GET");
    assert.equal(cfgCall.credentials, "omit");
    assert.equal(cfgCall.mode, "cors");

    // execute() is a no-op while a token exists
    await w.execute();
    assert.equal(env.calls.filter((c) => c.method === "POST" && c.url.endsWith("/challenges")).length, 1);
    assert.deepEqual(tokens, ["vfy_pass"]);
  } finally {
    env.cleanup();
  }
});

test("arithmetic: prompt, wrong answer attempts, keyboard Enter submit, success callback", async () => {
  let verifyCalls = 0;
  const env = setup({
    handler: apiRouter({
      config: siteConfig({ widget: { theme: "light" } }),
      onChallenge: () => jsonResponse(200, { status: "challenge", session: "ses_a", challenge: arithmeticChallenge({ payload: { expression: "47 * 28" } }) }),
      onVerify: (call) => {
        verifyCalls++;
        assert.equal(call.url, `${API}/api/v1/challenges/chl_arith_1/verify`);
        assert.equal(call.headers["X-Verity-Session"], "ses_a");
        assert.equal(call.headers["Content-Type"], "application/json");
        assert.equal(call.headers.Accept, "application/json");
        assert.equal(call.credentials, "omit");
        assert.equal(call.body.session, "ses_a");
        if (call.body.answer === "1316") return jsonResponse(200, { status: "verified", token: "vfy_arith", expires_at: nowSec() + 120 });
        return jsonResponse(200, { status: "failed", attempts_left: 2 });
      },
    }),
  });
  try {
    const tokens = [];
    const errors = [];
    const w = env.window.Verity.render("#captcha", {
      sitekey: "pub_test",
      apiBase: API,
      action: "signup",
      callback: (t) => tokens.push(t),
      error: (e) => errors.push(e),
    });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge", { message: "challenge state" });
    assert.equal(root.querySelector(".v-title").textContent.trim(), "Solve the challenge");
    assert.equal(root.querySelector(".v-prompt").textContent, "What is 47 × 28?");
    const input = root.querySelector("input.v-input");
    assert.ok(input);
    assert.equal(input.getAttribute("inputmode"), "numeric");
    assert.equal(input.getAttribute("pattern"), "-?[0-9]*");
    assert.equal(input.getAttribute("autocomplete"), "off");
    assert.equal(input.getAttribute("autocapitalize"), "off");
    assert.equal(input.getAttribute("spellcheck"), "false");
    assert.equal(input.getAttribute("aria-label"), "Your answer");
    assert.ok(input.hasAttribute("autofocus"));
    // initial focus moved to input
    assert.equal(env.shadow().activeElement, input);

    const verifyBtn = root.querySelector("[data-act=verify]");
    assert.equal(verifyBtn.disabled, true, "verify disabled while empty");
    // The countdown may already have ticked to 1:59 on a slow machine.
    assert.match(root.querySelector(".v-timer").textContent, /^(2:00|1:59)$/);
    assert.equal(root.querySelector(".v-attempts"), null);

    // wrong answer via Enter key
    setInput(env.window, input, " 70 ");
    assert.equal(verifyBtn.disabled, false);
    keyEnter(env.window, input);
    await waitFor(() => root.querySelector(".v-err"), { message: "incorrect error" });
    assert.equal(verifyCalls, 1);
    assert.equal(env.calls.filter((c) => c.url.endsWith("/verify"))[0].body.answer, "70");
    assert.equal(root.querySelector(".v-err").getAttribute("role"), "alert");
    assert.match(root.querySelector(".v-err").textContent, /Incorrect, try again/);
    assert.equal(root.querySelector(".v-attempts").textContent, "2 attempts left");
    assert.equal(root.querySelector(".v-title").textContent.trim(), "Solve the challenge");
    assert.equal(input.disabled, false, "input re-enabled after failure");
    assert.equal(root.querySelector("[data-act=verify]").disabled, false, "verify re-enabled with existing value");
    assert.equal(env.shadow().activeElement, input, "focus returns to input after failure");
    assert.deepEqual(tokens, []);
    assert.deepEqual(errors, []);

    // typing clears the inline error; correct answer via button click
    setInput(env.window, input, "1316");
    assert.equal(root.querySelector(".v-err"), null);
    root.querySelector("[data-act=verify]").click();
    // verifying state disables controls and shows Verifying…
    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_arith", { message: "arithmetic token" });
    assert.equal(verifyCalls, 2);
    assert.equal(env.calls.filter((c) => c.url.endsWith("/verify"))[1].body.answer, "1316");
    assert.deepEqual(tokens, ["vfy_arith"]);
    assert.equal(root.dataset.state, "success");
    assert.equal(root.querySelector(".v-title").textContent.trim(), "Verified");
    assert.ok(root.querySelector(".v-checkmark"));
    assert.equal(w.getResponse(), "vfy_arith");
    assert.equal(env.calls.filter((c) => c.url.endsWith("/challenges"))[0].body.action, "signup");
  } finally {
    env.cleanup();
  }
});

test("arithmetic verifying state disables controls and shows Verifying…", async () => {
  let releaseVerify;
  const env = setup({
    handler: apiRouter({
      onChallenge: () => jsonResponse(200, { status: "challenge", session: "ses_v", challenge: arithmeticChallenge() }),
      onVerify: () =>
        new Promise((resolve) => {
          releaseVerify = () => resolve(jsonResponse(200, { status: "verified", token: "vfy_v", expires_at: nowSec() + 120 }));
        }),
    }),
  });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    const input = root.querySelector("input.v-input");
    setInput(env.window, input, "75");
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => root.querySelector("[data-act=verify]").disabled && /Verifying…/.test(root.querySelector("[data-act=verify]").textContent));
    assert.equal(input.disabled, true);
    assert.equal(root.querySelector("[data-act=refresh]").disabled, true);
    assert.equal(root.getAttribute("aria-busy"), "true");
    assert.equal(root.querySelector(".v-title").textContent.trim(), "Solve the challenge");
    releaseVerify();
    await waitFor(() => root.dataset.state === "success");
    assert.equal(env.window.Verity.getResponse("#captcha"), "vfy_v");
  } finally {
    env.cleanup();
  }
});

test("image select_category: multi-select aria-pressed, prefixed URLs, verify payload, failure then success", async () => {
  const verifyAnswers = [];
  const env = setup({
    handler: apiRouter({
      onChallenge: () =>
        jsonResponse(200, {
          status: "challenge",
          session: "ses_i",
          challenge: imageChallenge("select_category", { category: "animals", prompt: "Select all animals" }),
        }),
      onVerify: (call) => {
        verifyAnswers.push(call.body.answer);
        const ok = Array.isArray(call.body.answer) && call.body.answer.slice().sort().join(",") === "t0,t2,t5";
        return ok
          ? jsonResponse(200, { status: "verified", token: "vfy_img", expires_at: nowSec() + 120 })
          : jsonResponse(200, { status: "failed", attempts_left: 2 });
      },
    }),
  });
  try {
    const w = env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    assert.equal(root.querySelector(".v-prompt").textContent, "Select all images with animals");
    const tiles = [...root.querySelectorAll(".v-tile")];
    assert.equal(tiles.length, 6);
    assert.equal(tiles[0].getAttribute("aria-label"), "Option 1");
    assert.equal(tiles[5].getAttribute("aria-label"), "Option 6");
    assert.equal(tiles[0].querySelector("img").getAttribute("alt"), "");
    assert.equal(tiles[0].querySelector("img").getAttribute("src"), `${API}/api/v1/assets/t0/image`);
    assert.equal(root.querySelector(".v-grid").style.getPropertyValue("--v-cols"), "3");
    assert.equal(env.shadow().activeElement, tiles[0], "first tile focused");
    assert.equal(root.querySelector("[data-act=verify]").disabled, true);

    // wrong selection first
    tiles[1].click();
    assert.equal(tiles[1].getAttribute("aria-pressed"), "true");
    assert.equal(root.querySelector("[data-act=verify]").disabled, false);
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => root.querySelector(".v-err"));
    assert.deepEqual(verifyAnswers[0], ["t1"]);
    assert.match(root.querySelector(".v-err").textContent, /Incorrect/);
    assert.equal(root.querySelector(".v-attempts").textContent, "2 attempts left");
    assert.equal(env.shadow().activeElement, tiles[0]);
    // selection is preserved after a failed attempt
    assert.equal(root.querySelectorAll(".v-tile")[1].getAttribute("aria-pressed"), "true");

    // deselect t1, select t0, t2, t5 (toggle t2 twice to test toggling)
    tiles[1].click();
    tiles[0].click();
    tiles[2].click();
    tiles[2].click();
    tiles[2].click();
    tiles[5].click();
    assert.equal(tiles[1].getAttribute("aria-pressed"), "false");
    assert.equal(tiles[2].getAttribute("aria-pressed"), "true");
    tiles[4].click();
    tiles[4].click();
    assert.equal(tiles[4].getAttribute("aria-pressed"), "false");
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => w.getResponse() === "vfy_img", { message: "image token" });
    assert.deepEqual(verifyAnswers[1], ["t0", "t2", "t5"]);
    assert.equal(root.dataset.state, "success");
  } finally {
    env.cleanup();
  }
});

test("image odd_one_out is single-select and needs exactly one tile", async () => {
  let answer;
  const env = setup({
    handler: apiRouter({
      onChallenge: () => jsonResponse(200, { status: "challenge", session: "s", challenge: imageChallenge("odd_one_out") }),
      onVerify: (call) => {
        answer = call.body.answer;
        return jsonResponse(200, { status: "verified", token: "vfy_odd", expires_at: nowSec() + 120 });
      },
    }),
  });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    assert.equal(root.querySelector(".v-prompt").textContent, "Select the image that does not belong");
    const tiles = [...root.querySelectorAll(".v-tile")];
    tiles[0].click();
    assert.equal(tiles[0].getAttribute("aria-pressed"), "true");
    assert.equal(root.querySelector("[data-act=verify]").disabled, false);
    tiles[2].click();
    assert.equal(tiles[0].getAttribute("aria-pressed"), "false");
    assert.equal(tiles[2].getAttribute("aria-pressed"), "true");
    // clicking the selected tile again deselects it
    tiles[2].click();
    assert.equal(tiles[2].getAttribute("aria-pressed"), "false");
    assert.equal(root.querySelector("[data-act=verify]").disabled, true);
    tiles[3].click();
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_odd");
    assert.deepEqual(answer, ["t3"]);
  } finally {
    env.cleanup();
  }
});

test("image pairs: max two selections and verify requires exactly two", async () => {
  let answer;
  const env = setup({
    handler: apiRouter({
      onChallenge: () => jsonResponse(200, { status: "challenge", session: "s", challenge: imageChallenge("pairs") }),
      onVerify: (call) => {
        answer = call.body.answer;
        return jsonResponse(200, { status: "verified", token: "vfy_pairs", expires_at: nowSec() + 120 });
      },
    }),
  });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    assert.equal(root.querySelector(".v-prompt").textContent, "Select the two images that are the same");
    const tiles = [...root.querySelectorAll(".v-tile")];
    assert.equal(root.querySelector("[data-act=verify]").disabled, true);
    tiles[0].click();
    assert.equal(root.querySelector("[data-act=verify]").disabled, true);
    tiles[1].click();
    assert.equal(root.querySelector("[data-act=verify]").disabled, false);
    tiles[2].click(); // third is ignored
    assert.equal(tiles[2].getAttribute("aria-pressed"), "false");
    assert.equal(tiles[0].getAttribute("aria-pressed"), "true");
    assert.equal(tiles[1].getAttribute("aria-pressed"), "true");
    // deselect then reselect another
    tiles[1].click();
    assert.equal(tiles[1].getAttribute("aria-pressed"), "false");
    assert.equal(root.querySelector("[data-act=verify]").disabled, true);
    tiles[4].click();
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_pairs");
    assert.deepEqual(answer, ["t0", "t4"]);
  } finally {
    env.cleanup();
  }
});

test("exhausted via attempts_left 0: Too many attempts, no expired callback, Try again creates new challenge", async () => {
  let challengeN = 0;
  const env = setup({
    handler: apiRouter({
      onChallenge: () => {
        challengeN++;
        return jsonResponse(200, {
          status: "challenge",
          session: "ses_ex",
          challenge: arithmeticChallenge({ id: "chl_" + challengeN, max_attempts: 1, payload: { expression: "1 + 1" } }),
        });
      },
      onVerify: (call) => {
        if (challengeN === 1) return jsonResponse(200, { status: "failed", attempts_left: 0 });
        assert.equal(call.body.answer, "2");
        return jsonResponse(200, { status: "verified", token: "vfy_after_ex", expires_at: nowSec() + 120 });
      },
    }),
  });
  try {
    const expired = [];
    const errors = [];
    env.window.Verity.render("#captcha", {
      sitekey: "pub_test",
      apiBase: API,
      expired: () => expired.push(1),
      error: (e) => errors.push(e),
    });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    const input = root.querySelector("input.v-input");
    setInput(env.window, input, "3");
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => root.dataset.state === "exhausted");
    assert.equal(root.querySelector(".v-title").textContent.trim(), "Too many attempts");
    assert.equal(root.querySelector(".v-prompt"), null);
    assert.equal(root.querySelector(".v-timer"), null);
    assert.deepEqual(expired, []);
    assert.deepEqual(errors, []);
    assert.equal(env.shadow().activeElement, root.querySelector("[data-act=new]"), "Try again focused");
    // execute() starts a new challenge because none is active
    root.querySelector("[data-act=new]").click();
    await waitFor(() => challengeN === 2 && root.dataset.state === "challenge");
    assert.equal(root.querySelector("input.v-input").disabled, false);
    const input2 = root.querySelector("input.v-input");
    setInput(env.window, input2, "2");
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_after_ex");
    assert.equal(challengeN, 2);
  } finally {
    env.cleanup();
  }
});

test("exhausted via 410 challenge_exhausted does not call expired", async () => {
  const env = setup({
    handler: apiRouter({
      onChallenge: () => jsonResponse(200, { status: "challenge", session: "s", challenge: arithmeticChallenge() }),
      onVerify: () => jsonResponse(410, { error: { code: "challenge_exhausted", message: "used up" } }),
    }),
  });
  try {
    const expired = [];
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, expired: () => expired.push(1) });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    setInput(env.window, root.querySelector("input.v-input"), "75");
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => root.dataset.state === "exhausted");
    assert.deepEqual(expired, []);
    assert.equal(root.querySelector(".v-title").textContent.trim(), "Too many attempts");
    assert.ok(root.querySelector("[data-act=new]"));
  } finally {
    env.cleanup();
  }
});

test("expired: local countdown timeout fires expired() once, clears challenge, Try again requests a new challenge", async () => {
  let creates = 0;
  const env = setup({
    handler: apiRouter({
      onChallenge: () => {
        creates++;
        return jsonResponse(200, {
          status: "challenge",
          session: "ses_e",
          challenge:
            creates === 1
              ? arithmeticChallenge({ expires_at: Date.now() / 1000 + 0.25, expires_in: 1 })
              : arithmeticChallenge({ id: "chl_new" }),
        });
      },
      onVerify: () => jsonResponse(500, {}),
    }),
  });
  try {
    const expired = [];
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, expired: () => expired.push(Date.now()) });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    await waitFor(() => root.dataset.state === "expired", { timeout: 1500, message: "expired state" });
    assert.equal(root.querySelector(".v-title").textContent.trim(), "Challenge expired");
    assert.match(root.querySelector(".v-body").textContent, /timed out/);
    assert.equal(expired.length, 1);
    await sleep(300);
    assert.equal(expired.length, 1, "expired fires once");
    root.querySelector("[data-act=new]").click();
    await waitFor(() => creates === 2 && root.dataset.state === "challenge");
    assert.equal(root.querySelector(".v-prompt").textContent, "What is 47 + 28?");
  } finally {
    env.cleanup();
  }
});

test("expired: verify 410 challenge_expired calls expired() once", async () => {
  let challenges = 0;
  const env = setup({
    handler: apiRouter({
      onChallenge: () => {
        challenges++;
        return jsonResponse(200, { status: "challenge", session: "s", challenge: arithmeticChallenge({ id: "chl_" + challenges }) });
      },
      onVerify: () => jsonResponse(410, { error: { code: "challenge_expired", message: "gone" } }),
    }),
  });
  try {
    const expired = [];
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, expired: () => expired.push(1) });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    setInput(env.window, root.querySelector("input.v-input"), "75");
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => root.dataset.state === "expired");
    assert.equal(expired.length, 1);
    assert.equal(root.querySelector(".v-title").textContent.trim(), "Challenge expired");
    // clicking Try again starts a new challenge
    root.querySelector("[data-act=new]").click();
    await waitFor(() => challenges === 2 && root.dataset.state === "challenge");
  } finally {
    env.cleanup();
  }
});

test("reset/destroy/getResponse/global helpers and style/class cleanup", async () => {
  let n = 0;
  const env = setup({
    html: '<div id="captcha" class="page-owned" style="--v-primary: #111111; color: red"></div>',
    handler: apiRouter({
      onChallenge: () => {
        n++;
        return jsonResponse(200, { status: "verified", session: "s", token: "vfy_" + n, expires_at: nowSec() + 120 });
      },
      onVerify: () => jsonResponse(500, {}),
    }),
  });
  try {
    const host = env.host();
    const tokens = [];
    const w = env.window.Verity.render(host, {
      sitekey: "pub_test",
      apiBase: API,
      colors: { primary: "#ff0000", background: "#fafafa" },
      radius: 20,
      font: '"Inter", sans-serif',
      background: "linear-gradient(#fff, #eee)",
    });
    await waitFor(() => env.window.Verity.getResponse(host) === "vfy_1");
    assert.equal(w.getResponse(), "vfy_1");
    assert.equal(env.window.Verity.getResponse("#captcha"), "vfy_1");
    assert.deepEqual(tokens, []);
    assert.ok(host.classList.contains("verity-widget"));
    assert.ok(host.classList.contains("verity-host"));
    assert.ok(host.classList.contains("verity-size-normal"));
    assert.ok(host.classList.contains("page-owned"));
    assert.equal(host.style.getPropertyValue("--v-primary"), "#ff0000");
    assert.equal(host.style.getPropertyValue("--v-on-primary"), "#000000");
    assert.equal(host.style.getPropertyValue("--v-background"), "#fafafa");
    assert.equal(host.style.getPropertyValue("--v-radius"), "20px");
    assert.match(host.style.getPropertyValue("--v-font"), /Inter/);
    assert.equal(host.style.getPropertyValue("--v-card-background"), "linear-gradient(#fff, #eee)");
    assert.equal(host.style.getPropertyValue("color"), "red");

    // re-rendering on the same element destroys the old instance first
    const w2 = env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, callback: (t) => tokens.push(t) });
    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_2");
    assert.equal(w.getResponse(), null, "old instance destroyed");
    assert.equal(w2.getResponse(), "vfy_2");
    assert.deepEqual(tokens, ["vfy_2"]);

    // reset clears the token, fires no callback until the new token arrives
    const p = env.window.Verity.reset("#captcha");
    assert.equal(env.window.Verity.getResponse("#captcha"), null);
    await p;
    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_3");
    assert.deepEqual(tokens, ["vfy_2", "vfy_3"]);
    assert.equal(n, 3);

    // destroy cleans up host classes, inline styles (restoring prior inline values) and shadow DOM
    env.window.Verity.destroy("#captcha");
    assert.equal(env.window.Verity.getResponse("#captcha"), null);
    assert.equal(w2.getResponse(), null);
    assert.equal(host.classList.contains("verity-widget"), false);
    assert.equal(host.classList.contains("verity-host"), false);
    assert.equal(host.classList.contains("verity-size-normal"), false);
    assert.ok(host.classList.contains("page-owned"));
    assert.equal(host.style.getPropertyValue("--v-primary"), "#111111");
    assert.equal(host.style.getPropertyValue("--v-background"), "");
    assert.equal(host.style.getPropertyValue("--v-radius"), "");
    assert.equal(host.style.getPropertyValue("color"), "red");
    assert.equal(host.shadowRoot.innerHTML, "");
    // helpers after destroy are harmless
    await env.window.Verity.reset("#captcha");
    env.window.Verity.destroy("#captcha");
    assert.equal(env.window.Verity.getResponse("#captcha"), null);

    // render again on the same element after destroy works (shadow root reused)
    const w3 = env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_4");
    assert.equal(w3.getResponse(), "vfy_4");
    await w3.reset();
    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_5");
    assert.equal(w3.getResponse(), "vfy_5");
  } finally {
    env.cleanup();
  }
});

test("destroy removes inline style attribute when it did not exist before", async () => {
  const env = setup({
    handler: apiRouter({
      onChallenge: () => jsonResponse(200, { status: "challenge", session: "s", challenge: arithmeticChallenge() }),
      onVerify: () => jsonResponse(500, {}),
    }),
  });
  try {
    const host = env.host();
    const w = env.window.Verity.render(host, { sitekey: "pub_test", apiBase: API, colors: { primary: "#123456" } });
    await waitFor(() => env.root().dataset.state === "challenge");
    assert.equal(host.style.getPropertyValue("--v-primary"), "#123456");
    w.destroy();
    assert.equal(host.hasAttribute("style"), false);
  } finally {
    env.cleanup();
  }
});

test("429 rate limit with Retry-After: error callback, countdown on Retry, then retry creates a challenge", async () => {
  let creates = 0;
  const env = setup({
    handler: apiRouter({
      config: null, // config failure falls back to defaults and still requests a challenge
      onChallenge: () => {
        creates++;
        if (creates === 1) {
          return jsonResponse(429, { error: { code: "rate_limited", message: "slow down" } }, { "Retry-After": "1" });
        }
        return jsonResponse(200, { status: "challenge", session: "s", challenge: arithmeticChallenge() });
      },
      onVerify: () => jsonResponse(500, {}),
    }),
  });
  try {
    const errors = [];
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, error: (e) => errors.push(e) });
    const root = env.root();
    await waitFor(() => root.dataset.state === "error");
    assert.equal(errors.length, 1);
    assert.equal(errors[0].code, "rate_limited");
    assert.match(errors[0].message, /Too many attempts\. Please wait a moment/);
    assert.match(root.querySelector(".v-msg").textContent, /Too many attempts/);
    assert.equal(root.querySelector(".v-msg").getAttribute("role"), "alert");
    const retry = root.querySelector("[data-act=error-retry]");
    assert.ok(retry);
    assert.equal(retry.disabled, true);
    assert.match(retry.textContent, /Retry in \d+s/);
    retry.click();
    assert.equal(creates, 1, "click while countdown ignored");
    await waitFor(() => !root.querySelector("[data-act=error-retry]").disabled, { timeout: 2500, message: "retry enabled" });
    assert.equal(root.querySelector("[data-act=error-retry]").textContent, "Retry");
    root.querySelector("[data-act=error-retry]").click();
    await waitFor(() => root.dataset.state === "challenge" && creates === 2);
    assert.equal(root.querySelector(".v-prompt").textContent, "What is 47 + 28?");
  } finally {
    env.cleanup();
  }
});

test("429 risk_blocked on create uses localized risk message and error code", async () => {
  const env = setup({
    handler: apiRouter({
      onChallenge: () => jsonResponse(429, { error: { code: "risk_blocked", message: "blocked" } }, { "Retry-After": "120" }),
      onVerify: () => jsonResponse(500, {}),
    }),
  });
  try {
    const errors = [];
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, error: (e) => errors.push(e) });
    const root = env.root();
    await waitFor(() => root.dataset.state === "error");
    assert.equal(errors[0].code, "risk_blocked");
    assert.equal(errors[0].message, "Verification temporarily unavailable");
    const retry = root.querySelector("[data-act=error-retry]");
    assert.equal(retry.disabled, true);
    // capped at 60s
    assert.match(retry.textContent, /Retry in (60|59|58)s/);
  } finally {
    env.cleanup();
  }
});

test("network error on verify keeps challenge; Retry re-renders and resubmits the same answer", async () => {
  let verifies = 0;
  const env = setup({
    handler: apiRouter({
      onChallenge: () => jsonResponse(200, { status: "challenge", session: "ses_n", challenge: arithmeticChallenge() }),
      onVerify: () => {
        verifies++;
        if (verifies === 1) throw new TypeError("Failed to fetch");
        return jsonResponse(200, { status: "verified", token: "vfy_net", expires_at: nowSec() + 120 });
      },
    }),
  });
  try {
    const errors = [];
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, error: (e) => errors.push(e) });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    setInput(env.window, root.querySelector("input.v-input"), "75");
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => root.dataset.state === "error");
    assert.equal(errors.length, 1);
    assert.equal(errors[0].code, "network_error");
    assert.match(root.querySelector(".v-msg").textContent, /Network error/);
    const retry = root.querySelector("[data-act=error-retry]");
    assert.equal(retry.disabled, false);
    assert.equal(retry.textContent, "Retry");
    retry.click();
    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_net");
    assert.equal(verifies, 2);
    const verifyCalls = env.calls.filter((c) => c.url.endsWith("/verify"));
    assert.equal(verifyCalls[1].url, verifyCalls[0].url, "same challenge verified again");
    assert.equal(verifyCalls[1].body.answer, "75");
  } finally {
    env.cleanup();
  }
});

test("create network error shows error state with Retry that creates a challenge", async () => {
  let creates = 0;
  const env = setup({
    handler: apiRouter({
      onChallenge: () => {
        creates++;
        if (creates === 1) throw new TypeError("offline");
        return jsonResponse(200, { status: "challenge", session: "s", challenge: arithmeticChallenge() });
      },
      onVerify: () => jsonResponse(500, {}),
    }),
  });
  try {
    const errors = [];
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, error: (e) => errors.push(e) });
    const root = env.root();
    await waitFor(() => root.dataset.state === "error");
    assert.equal(errors[0].code, "network_error");
    root.querySelector("[data-act=error-retry]").click();
    await waitFor(() => root.dataset.state === "challenge" && creates === 2);
  } finally {
    env.cleanup();
  }
});

test("409 verification_in_progress retries after a delay then succeeds", async () => {
  let verifies = 0;
  const env = setup({
    handler: apiRouter({
      onChallenge: () => jsonResponse(200, { status: "challenge", session: "ses_r", challenge: arithmeticChallenge() }),
      onVerify: () => {
        verifies++;
        if (verifies === 1) return jsonResponse(409, { error: { code: "verification_in_progress", message: "busy" } });
        return jsonResponse(200, { status: "verified", token: "vfy_retry", expires_at: nowSec() + 120 });
      },
    }),
  });
  try {
    const w = env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    setInput(env.window, root.querySelector("input.v-input"), "75");
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => verifies === 2 && w.getResponse() === "vfy_retry", { timeout: 2500, message: "retry verify" });
    assert.equal(root.dataset.state, "success");
  } finally {
    env.cleanup();
  }
});

test("403 session_mismatch creates a new challenge without the previous session", async () => {
  const challengeBodies = [];
  const env = setup({
    handler: apiRouter({
      onChallenge: (call) => {
        challengeBodies.push(call.body);
        return jsonResponse(200, {
          status: "challenge",
          session: "ses_" + challengeBodies.length,
          challenge: arithmeticChallenge({ id: "chl_" + challengeBodies.length }),
        });
      },
      onVerify: (call) => {
        if (call.url.includes("chl_1")) return jsonResponse(403, { error: { code: "session_mismatch", message: "mismatch" } });
        return jsonResponse(200, { status: "verified", token: "vfy_sm", expires_at: nowSec() + 120 });
      },
    }),
  });
  try {
    const w = env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    setInput(env.window, root.querySelector("input.v-input"), "75");
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => challengeBodies.length === 2 && root.dataset.state === "challenge");
    assert.equal(challengeBodies[0].session, undefined);
    assert.equal(challengeBodies[1].session, undefined, "session reset after session_mismatch");
    assert.equal(root.querySelector(".v-prompt").textContent, "What is 47 + 28?");
    setInput(env.window, root.querySelector("input.v-input"), "75");
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => w.getResponse() === "vfy_sm");
    assert.equal(env.calls.filter((c) => c.url.endsWith("/verify")).length, 2);
  } finally {
    env.cleanup();
  }
});

test("409 already_verified loads a new challenge", async () => {
  let creates = 0;
  const env = setup({
    handler: apiRouter({
      onChallenge: () => {
        creates++;
        return jsonResponse(200, { status: "challenge", session: "ses", challenge: arithmeticChallenge({ id: "chl_" + creates }) });
      },
      onVerify: () => jsonResponse(409, { error: { code: "already_verified", message: "done" } }),
    }),
  });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    setInput(env.window, root.querySelector("input.v-input"), "75");
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => creates === 2 && root.dataset.state === "challenge");
  } finally {
    env.cleanup();
  }
});

function makeFakeWorker() {
  class FakeWorker {
    constructor(url) {
      this.url = url;
      this.onmessage = null;
      this.onerror = null;
      this.posted = [];
      this.terminated = false;
      FakeWorker.instances.push(this);
    }
    postMessage(msg) {
      this.posted.push(msg);
    }
    terminate() {
      this.terminated = true;
    }
    emit(data) {
      if (this.onmessage) this.onmessage({ data });
    }
  }
  FakeWorker.instances = [];
  return FakeWorker;
}

function powPayload(overrides = {}) {
  const payload = {
    algorithm: "argon2id-memory-bound-v1",
    challenge: "YWJj",
    difficulty: 12,
    expires_at: 1767225600,
    session: "row_session_1",
    salt: TEST_SALT,
    m_kib: 64,
    time: 1,
    threads: 1,
    ...overrides,
  };
  const answer = pqAnswer({
    password: powPassword(payload),
    salt: payload.salt,
    m_kib: payload.m_kib,
    time: payload.time,
    threads: payload.threads,
  });
  return { payload, answer };
}

function powChallenge(payload) {
  return {
    id: "chl_pow",
    type: "pow",
    expires_at: nowSec() + 120,
    expires_in: 120,
    max_attempts: 1,
    payload,
  };
}

test("pow: solves in worker with wasm URL params, auto-verifies answer string, cleans up worker and blob URL", async () => {
  const FakeWorker = makeFakeWorker();
  const { payload, answer } = powPayload();
  const env = setup({
    worker: FakeWorker,
    handler: apiRouter({
      onChallenge: () =>
        jsonResponse(200, { status: "challenge", session: "ses_token", challenge: powChallenge(payload) }),
      onVerify: (call) => {
        assert.equal(call.headers["X-Verity-Session"], "ses_token");
        if (call.body.answer === answer) return jsonResponse(200, { status: "verified", token: "vfy_pow", expires_at: nowSec() + 120 });
        return jsonResponse(200, { status: "failed", attempts_left: 0 });
      },
    }),
  });
  try {
    const tokens = [];
    const errors = [];
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, callback: (t) => tokens.push(t), error: (e) => errors.push(e) });
    const root = env.root();
    await waitFor(() => FakeWorker.instances.length === 1, { message: "worker started" });
    assert.equal(root.dataset.state, "challenge");
    assert.equal(root.querySelector(".v-title").textContent.trim(), "Checking your browser");
    assert.match(root.querySelector(".v-body").textContent, /Verifying your browser…/);
    assert.ok(root.querySelector(".v-pow .v-bar"));
    const worker = FakeWorker.instances[0];
    assert.equal(worker.terminated, false);
    assert.equal(env.createdUrls.length, 1);
    assert.equal(worker.url, env.createdUrls[0].url);
    assert.deepEqual(JSON.parse(JSON.stringify(worker.posted)), [
      {
        wasmUrl: `${API}/widget-pq.wasm`,
        password: powPassword(payload),
        salt: payload.salt,
        m_kib: payload.m_kib,
        time: payload.time,
        threads: payload.threads,
      },
    ]);
    // silent: no verify yet
    assert.equal(env.calls.filter((c) => c.url.endsWith("/verify")).length, 0);

    worker.emit({ answer });
    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_pow", { message: "pow token" });
    assert.equal(worker.terminated, true);
    assert.deepEqual(env.revokedUrls, [env.createdUrls[0].url]);
    const verifyCall = env.calls.find((c) => c.url.endsWith("/verify"));
    assert.equal(verifyCall.body.answer, answer);
    assert.equal(typeof verifyCall.body.answer, "string");
    assert.deepEqual(tokens, ["vfy_pow"]);
    assert.deepEqual(errors, []);
    assert.equal(root.querySelector(".v-title").textContent.trim(), "Verified");
  } finally {
    env.cleanup();
  }
});

test("pow: solves with real WebAssembly on the main thread when Worker is unavailable", async () => {
  const { payload, answer } = powPayload();
  const env = setup({
    worker: undefined,
    handler: apiRouter({
      onChallenge: () => jsonResponse(200, { status: "challenge", session: "ses_main", challenge: powChallenge(payload) }),
      onVerify: (call) => {
        if (call.body.answer === answer) return jsonResponse(200, { status: "verified", token: "vfy_main", expires_at: nowSec() + 120 });
        return jsonResponse(200, { status: "failed", attempts_left: 0 });
      },
    }),
  });
  try {
    const errors = [];
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, error: (e) => errors.push(e) });
    const root = env.root();
    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_main", { message: "main-thread wasm pow token", timeout: 5000 });
    assert.deepEqual(errors, []);
    assert.equal(env.calls.filter((c) => c.url.endsWith("/verify"))[0].body.answer, answer);
    assert.ok(env.calls.some((c) => c.url === `${API}/widget-pq.wasm`));
    assert.equal(root.querySelector(".v-title").textContent.trim(), "Verified");
  } finally {
    env.cleanup();
  }
});

test("pow: worker error falls back to main-thread real WebAssembly", async () => {
  const FakeWorker = makeFakeWorker();
  const { payload, answer } = powPayload();
  let creates = 0;
  const env = setup({
    worker: FakeWorker,
    handler: apiRouter({
      onChallenge: () => {
        creates++;
        return jsonResponse(200, { status: "challenge", session: "ses_w", challenge: powChallenge(payload) });
      },
      onVerify: (call) => {
        if (call.body.answer === answer) return jsonResponse(200, { status: "verified", token: "vfy_fb", expires_at: nowSec() + 120 });
        return jsonResponse(200, { status: "failed", attempts_left: 0 });
      },
    }),
  });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    await waitFor(() => FakeWorker.instances.length === 1);
    FakeWorker.instances[0].onerror(new Error("boom"));
    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_fb", { message: "worker error main-thread fallback", timeout: 5000 });
    assert.equal(FakeWorker.instances[0].terminated, true);
    assert.equal(creates, 1, "no new challenge request on worker failure");
  } finally {
    env.cleanup();
  }
});

test("pow: WebAssembly unavailable shows localized error, no retry and no fallback", async () => {
  const { payload } = powPayload();
  const bodies = [];
  const env = setup({
    worker: undefined,
    evalExtra(win) {
      win.WebAssembly = undefined;
    },
    handler: apiRouter({
      onChallenge: (call) => {
        bodies.push(call.body);
        return jsonResponse(200, { status: "challenge", session: "ses_p", challenge: powChallenge(payload) });
      },
      onVerify: () => jsonResponse(500, {}),
    }),
  });
  try {
    const errs = [];
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, error: (e) => errs.push(e) });
    const root = env.root();
    await waitFor(() => root.dataset.state === "error", { message: "wasm unavailable error" });
    assert.equal(errs.length, 1);
    assert.equal(errs[0].code, "wasm_unavailable");
    assert.match(errs[0].message, /WebAssembly/);
    assert.equal(bodies.length, 1, "no arithmetic fallback request");
    assert.equal(env.calls.filter((c) => c.url.endsWith("/verify")).length, 0);
    assert.equal(root.querySelector(".v-msg").textContent, errs[0].message);
  } finally {
    env.cleanup();
  }
});

test("pow: payload with old algorithm is rejected as invalid challenge", async () => {
  const { payload } = powPayload({ algorithm: "legacy-algorithm" });
  const env = setup({
    worker: undefined,
    handler: apiRouter({
      onChallenge: () => jsonResponse(200, { status: "challenge", session: "ses_p", challenge: powChallenge(payload) }),
      onVerify: () => jsonResponse(500, {}),
    }),
  });
  try {
    const errs = [];
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, error: (e) => errs.push(e) });
    const root = env.root();
    await waitFor(() => root.dataset.state === "error");
    assert.equal(errs[0].code, "invalid_challenge");
    assert.equal(env.calls.filter((c) => c.url.endsWith("/verify")).length, 0);
  } finally {
    env.cleanup();
  }
});

test("multiple widgets on one page are isolated", async () => {
  const env = setup({
    html: '<div id="a"></div><div id="b"></div>',
    handler: async (call) => {
      if (call.method === "GET") {
        return jsonResponse(200, siteConfig({ sitekey: call.url.includes("/pub_a/") ? "pub_a" : "pub_b" }));
      }
      if (call.method === "POST" && call.url.endsWith("/challenges")) {
        if (call.body.sitekey === "pub_a") {
          return jsonResponse(200, { status: "challenge", session: "ses_a", challenge: arithmeticChallenge({ id: "chl_a", payload: { expression: "2 + 3" } }) });
        }
        return jsonResponse(200, { status: "challenge", session: "ses_b", challenge: arithmeticChallenge({ id: "chl_b", payload: { expression: "10 + 10" } }) });
      }
      if (call.method === "POST" && call.url.includes("/chl_a/")) {
        return call.body.answer === "5"
          ? jsonResponse(200, { status: "verified", token: "vfy_a", expires_at: nowSec() + 120 })
          : jsonResponse(200, { status: "failed", attempts_left: 2 });
      }
      if (call.method === "POST" && call.url.includes("/chl_b/")) {
        return call.body.answer === "20"
          ? jsonResponse(200, { status: "verified", token: "vfy_b", expires_at: nowSec() + 120 })
          : jsonResponse(200, { status: "failed", attempts_left: 2 });
      }
      return jsonResponse(404, {});
    },
  });
  try {
    const tokensA = [];
    const tokensB = [];
    const wa = env.window.Verity.render("#a", { sitekey: "pub_a", apiBase: API, callback: (t) => tokensA.push(t) });
    const wb = env.window.Verity.render("#b", { sitekey: "pub_b", apiBase: API, callback: (t) => tokensB.push(t) });
    const rootA = env.root("#a");
    const rootB = env.root("#b");
    await waitFor(() => rootA.querySelector(".v-prompt") && rootB.querySelector(".v-prompt"));
    assert.equal(rootA.querySelector(".v-prompt").textContent, "What is 2 + 3?");
    assert.equal(rootB.querySelector(".v-prompt").textContent, "What is 10 + 10?");
    // only the most recently focused widget holds focus
    assert.equal(env.shadow("#b").activeElement, rootB.querySelector("input.v-input"));
    rootB.querySelector("input.v-input").blur();
    rootA.querySelector("input.v-input").focus();
    assert.equal(env.shadow("#a").activeElement, rootA.querySelector("input.v-input"));

    setInput(env.window, rootA.querySelector("input.v-input"), "5");
    rootA.querySelector("[data-act=verify]").click();
    await waitFor(() => wa.getResponse() === "vfy_a");
    assert.deepEqual(tokensA, ["vfy_a"]);
    assert.deepEqual(tokensB, []);
    assert.equal(wb.getResponse(), null);
    assert.equal(rootB.dataset.state, "challenge");
    assert.equal(rootB.querySelector("[data-act=verify]").disabled, true);

    // resetting A does not affect B
    await wa.reset();
    await waitFor(() => rootA.dataset.state === "challenge");
    assert.equal(rootB.querySelector("input.v-input").value, "");

    // destroying A leaves B functional
    wa.destroy();
    assert.equal(env.shadow("#a").innerHTML, "");
    setInput(env.window, rootB.querySelector("input.v-input"), "20");
    rootB.querySelector("[data-act=verify]").click();
    await waitFor(() => wb.getResponse() === "vfy_b");
    assert.deepEqual(tokensB, ["vfy_b"]);
    assert.equal(env.window.Verity.getResponse("#a"), null);
    assert.equal(env.window.Verity.getResponse("#b"), "vfy_b");
  } finally {
    env.cleanup();
  }
});

test("apiBase defaults from aliased script URL and stays origin for root /widget.js", async () => {
  for (const tc of [
    { name: "alias", src: "https://static.test/v/abcdef123456/widget.js", base: "https://static.test/v/abcdef123456" },
    { name: "root", src: "/widget.js", base: "https://page.test" },
  ]) {
    const seen = [];
    const env = setup({
      html: `<script src="${tc.src}"></script><div id="captcha"></div>`,
      handler: async (call) => {
        seen.push(call.url);
        if (call.method === "GET" && call.url === `${tc.base}/api/v1/sites/pub_test/config`) {
          return jsonResponse(200, siteConfig());
        }
        if (call.method === "POST" && call.url === `${tc.base}/api/v1/challenges`) {
          return jsonResponse(200, { status: "verified", session: "ses_alias", token: "vfy_alias", expires_at: nowSec() + 120, expires_in: 120 });
        }
        return jsonResponse(404, { error: { code: "not_found", message: "unexpected " + call.url } });
      },
    });
    try {
      env.window.Verity.render("#captcha", { sitekey: "pub_test" });
      const root = env.root();
      await waitFor(() => root.dataset.state === "success", { message: tc.name + " widget success" });
      assert.ok(seen.includes(`${tc.base}/api/v1/sites/pub_test/config`), tc.name + " config URL: " + seen.join(", "));
      assert.ok(seen.includes(`${tc.base}/api/v1/challenges`), tc.name + " challenge URL: " + seen.join(", "));
    } finally {
      env.cleanup();
    }
  }
});
