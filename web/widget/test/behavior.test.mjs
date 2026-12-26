import test from "node:test";
import assert from "node:assert/strict";
import {
  jsonResponse,
  nowSec,
  setup,
  siteConfig,
  waitFor,
} from "./helpers.mjs";

const API = "https://api.test";

function router({ onChallenge }) {
  return async (call) => {
    if (call.method === "GET" && call.url === `${API}/api/v1/sites/pub_test/config`) return jsonResponse(200, siteConfig());
    if (call.method === "POST" && call.url === `${API}/api/v1/challenges`) return onChallenge(call);
    return jsonResponse(404, { error: { code: "not_found", message: "no route " + call.url } });
  };
}

function captureListeners() {
  const added = [];
  const removed = [];
  function install(win) {
    const targets = [win, win.document];
    for (const target of targets) {
      const add = target.addEventListener.bind(target);
      const rem = target.removeEventListener.bind(target);
      target.addEventListener = (type, fn, opts) => {
        added.push({ target, type, fn });
        return add(type, fn, opts);
      };
      target.removeEventListener = (type, fn, opts) => {
        removed.push({ target, type, fn });
        return rem(type, fn, opts);
      };
    }
  }
  function fireTrusted(win, type) {
    for (const entry of added) {
      if (entry.type === type) entry.fn({ type, isTrusted: true });
    }
    return added.length;
  }
  return { added, removed, install, fireTrusted };
}

test("behavior: aggregate interaction summary is included in fingerprint", async () => {
  let seen;
  const spy = captureListeners();
  const env = setup({
    verificationMode: "checkbox",
    evalExtra: (win) => spy.install(win),
    handler: router({
      onChallenge: (call) => {
        seen = call.body;
        return jsonResponse(200, { status: "verified", session: "ses_b", token: "vfy_b", expires_at: nowSec() + 120 });
      },
    }),
  });
  try {
    const w = env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = env.root();
    await waitFor(() => root.dataset.state === "idle", { message: "idle" });
    const box = root.querySelector('[data-act="start"]');

    // 2 trusted pointerdown, 1 untrusted pointerdown, 3 trusted pointermove.
    spy.fireTrusted(env.window, "pointerdown");
    spy.fireTrusted(env.window, "pointerdown");
    env.window.dispatchEvent(new env.window.Event("pointerdown", { bubbles: true }));
    for (let i = 0; i < 3; i++) spy.fireTrusted(env.window, "pointermove");
    // 2 trusted keydown, 1 untrusted keydown.
    spy.fireTrusted(env.window, "keydown");
    spy.fireTrusted(env.window, "keydown");
    env.window.dispatchEvent(new env.window.KeyboardEvent("keydown", { key: "c", bubbles: true }));
    // 3 focus/visibility transitions.
    env.document.dispatchEvent(new env.window.Event("visibilitychange"));
    env.window.dispatchEvent(new env.window.Event("blur"));
    env.window.dispatchEvent(new env.window.Event("focus"));

    box.click();
    await waitFor(() => root.dataset.state === "success", { message: "success" });
    const fp = seen.fingerprint;
    // trusted pointerdown + keydown = 4 of 6 total events -> 67%.
    assert.equal(fp.trusted, 67);
    // ptr trusted ticks = 2 + 3 = 5 -> bucket 1.
    assert.equal(fp.ptr, 1);
    // key trusted ticks = 2 -> bucket 1.
    assert.equal(fp.key, 1);
    // focus count = 3 -> bucket 1.
    assert.equal(fp.focus, 1);
    assert.equal(fp.vis, 2);
    assert.ok(Number.isInteger(fp.elapsed) && fp.elapsed >= 0 && fp.elapsed <= 600000);
    assert.equal(fp.v, 1);
    assert.equal(typeof fp.webdriver, "boolean");
    assert.ok(!JSON.stringify(fp).includes("clientX"), "no raw coordinates");
    assert.ok(!JSON.stringify(fp).includes("\"a\""), "no raw keys");
    w.destroy();
  } finally {
    env.cleanup();
  }
});

test("behavior: no events yields zero trusted ratio and listeners are removed on destroy", async () => {
  const spy = captureListeners();
  const { added, removed } = spy;
  const env = setup({
    verificationMode: "checkbox",
    evalExtra: (win) => spy.install(win),
    handler: router({
      onChallenge: () => jsonResponse(200, { status: "verified", token: "vfy_n", expires_at: nowSec() + 120 }),
    }),
  });
  try {
    const w = env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    await waitFor(() => env.root().dataset.state === "idle", { message: "idle" });
    const tracked = new Set(["pointerdown", "pointermove", "keydown", "blur", "focus", "visibilitychange"]);
    const mine = added.filter((x) => tracked.has(x.type));
    assert.ok(mine.length >= 5, "behavior listeners registered");
    assert.ok(
      mine.every((x) => x.type === "visibilitychange" || x.target === env.window),
      "pointer/key/focus listeners are on window, visibility on document"
    );

    // reset() keeps the widget alive and must not tear down listeners.
    await w.reset();
    await waitFor(() => env.root().dataset.state === "idle", { message: "idle after reset" });
    const afterReset = added.filter((x) => tracked.has(x.type)).length;
    assert.equal(afterReset, mine.length, "reset does not re-register or remove listeners");

    const root = env.root();
    const box = root.querySelector('[data-act="start"]');
    box.click();
    await waitFor(() => root.dataset.state === "success", { message: "success" });
    const call = env.calls.find((c) => c.method === "POST" && c.url.endsWith("/challenges"));
    assert.equal(call.body.fingerprint.trusted, 0);
    assert.equal(call.body.fingerprint.ptr, 0);
    assert.equal(call.body.fingerprint.key, 0);

    w.destroy();
    for (const entry of mine) {
      assert.ok(
        removed.some((r) => r.type === entry.type && r.fn === entry.fn && r.target === entry.target),
        "listener removed: " + entry.type
      );
    }
  } finally {
    env.cleanup();
  }
});
