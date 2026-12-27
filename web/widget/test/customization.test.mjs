import test from "node:test";
import assert from "node:assert/strict";
import {
  arithmeticChallenge,
  jsonResponse,
  nowSec,
  setup,
  siteConfig,
  setInput,
  waitFor,
} from "./helpers.mjs";
import { TEST_SALT, pqAnswer, powPassword } from "./pq-node.mjs";

const API = "https://api.test";

function onPrimaryExpected(hex) {
  const h = hex.slice(1);
  const rgb = [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4)));
  const l = 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2];
  const cw = 1.05 / (l + 0.05);
  const cb = (l + 0.05) / 0.05;
  return cw >= cb ? "#ffffff" : "#000000";
}

function router({ config, onChallenge, onVerify } = {}) {
  return async (call) => {
    if (call.method === "GET" && call.url === `${API}/api/v1/sites/pub_test/config`) {
      return jsonResponse(200, config === undefined ? siteConfig() : config);
    }
    if (call.method === "POST" && call.url === `${API}/api/v1/challenges`) {
      return onChallenge
        ? onChallenge(call)
        : jsonResponse(200, { status: "challenge", session: "ses_1", challenge: arithmeticChallenge() });
    }
    if (call.method === "POST" && /\/api\/v1\/challenges\/[^/]+\/verify$/.test(call.url)) {
      return onVerify
        ? onVerify(call)
        : jsonResponse(200, { status: "verified", token: "vfy_ok", expires_at: nowSec() + 120 });
    }
    return jsonResponse(404, { error: { code: "not_found", message: "no route " + call.url } });
  };
}

test("customization: defaults keep backward-compatible rounded/comfortable/bottom-right/inline", async () => {
  const env = setup({ handler: router() });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    assert.equal(root.dataset.shape, "rounded");
    assert.equal(root.dataset.density, "comfortable");
    assert.equal(root.dataset.position, "bottom-right");
    assert.equal(root.dataset.trigger, "inline");
    assert.equal(root.dataset.float, "inline");
    assert.equal(root.querySelector(".v-fab"), null);
    assert.equal(root.querySelector(".v-float-panel"), null);
  } finally {
    env.cleanup();
  }
});

test("customization: render options shape/density/position/accent and server config fields apply", async () => {
  const cfg = siteConfig({
    widget: {
      verification_mode: "checkbox",
      shape: "pill",
      density: "spacious",
      position: "top-left",
      trigger: "floating",
      accent: "#0ea5e9",
      radius: 12,
    },
  });
  const env = setup({ verificationMode: "checkbox", handler: router({ config: cfg }) });
  try {
    const host = env.host();
    env.window.Verity.render(host, { sitekey: "pub_test", apiBase: API, shape: "square", density: "compact", accent: "#16a34a" });
    const root = env.root();
    await waitFor(() => root.dataset.state === "idle");
    assert.equal(root.dataset.shape, "square", "render option overrides server shape");
    assert.equal(root.dataset.density, "compact", "render option overrides server density");
    assert.equal(root.dataset.position, "top-left");
    assert.equal(root.dataset.trigger, "floating");
    assert.equal(root.dataset.float, "closed");
    assert.equal(host.style.getPropertyValue("--v-primary"), "#16a34a");
    assert.equal(host.style.getPropertyValue("--v-on-primary"), onPrimaryExpected("#16a34a"));
    assert.ok(root.querySelector(".v-fab"));
    assert.equal(root.querySelector(".v-float-panel"), null);
  } finally {
    env.cleanup();
  }

  // Server accent replaces API default primary; server shape suppresses default radius :host rule.
  const cfg2 = siteConfig({
    widget: {
      verification_mode: "checkbox",
      shape: "pill",
      density: "spacious",
      position: "bottom-left",
      accent: "#0ea5e9",
      radius: 12,
    },
  });
  const env2 = setup({ verificationMode: "checkbox", handler: router({ config: cfg2 }) });
  try {
    env2.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = env2.root();
    await waitFor(() => root.dataset.state === "idle");
    assert.equal(root.dataset.shape, "pill");
    assert.equal(root.dataset.density, "spacious");
    assert.equal(root.dataset.position, "bottom-left");
    assert.equal(root.dataset.trigger, "inline");
    assert.equal(env2.host().style.getPropertyValue("--v-primary"), "");
    const css = env2.shadow().querySelector("style").textContent;
    assert.match(css, /--v-primary:#0ea5e9/);
    assert.match(css, /--v-shape-radius:999px/);
    assert.doesNotMatch(css, /--v-radius:12px/);
  } finally {
    env2.cleanup();
  }

  // Explicit colors.primary beats accent on render options.
  const env3 = setup({ handler: router() });
  try {
    const host = env3.host();
    env3.window.Verity.render(host, { sitekey: "pub_test", apiBase: API, accent: "#16a34a", colors: { primary: "#dc2626" } });
    await waitFor(() => env3.root().dataset.state === "challenge");
    assert.equal(host.style.getPropertyValue("--v-primary"), "#dc2626");
  } finally {
    env3.cleanup();
  }
});

test("customization: floating trigger opens the checkbox card and popup, closes back to the corner button", async () => {
  let verifyCalls = 0;
  const env = setup({
    verificationMode: "checkbox",
    handler: router({
      config: siteConfig({ widget: { verification_mode: "checkbox", trigger: "floating", position: "bottom-right" } }),
      onVerify: (call) => {
        verifyCalls++;
        if (call.body.answer === "75") return jsonResponse(200, { status: "verified", token: "vfy_float", expires_at: nowSec() + 120 });
        return jsonResponse(200, { status: "failed", attempts_left: 2 });
      },
    }),
  });
  try {
    const tokens = [];
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, callback: (t) => tokens.push(t) });
    const root = env.root();
    await waitFor(() => root.dataset.state === "idle");
    assert.equal(root.dataset.trigger, "floating");
    assert.equal(root.dataset.float, "closed");
    const fab = root.querySelector(".v-fab");
    assert.ok(fab);
    assert.equal(fab.getAttribute("aria-expanded"), "false");
    assert.equal(fab.getAttribute("aria-label"), "Verify you are human");
    assert.equal(root.querySelector(".v-float-panel"), null);
    assert.equal(env.calls.filter((c) => c.method === "POST").length, 0);

    fab.click();
    assert.equal(root.dataset.float, "open");
    const panel = root.querySelector(".v-float-panel");
    assert.ok(panel);
    const checkbox = panel.querySelector('[data-act="start"]');
    assert.ok(checkbox);
    assert.equal(root.querySelector(".v-fab"), null);

    checkbox.click();
    await waitFor(() => root.dataset.state === "challenge" && root.querySelector(".v-dialog"));
    assert.ok(root.querySelector(".v-float-panel"), "floating panel remains behind the challenge popup");
    setInput(env.window, root.querySelector(".v-dialog input.v-input"), "75");
    root.querySelector(".v-dialog [data-act=verify]").click();
    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_float");
    assert.equal(verifyCalls, 1);
    assert.deepEqual(tokens, ["vfy_float"]);
  } finally {
    env.cleanup();
  }

  // Close popup returns to idle card inside open panel; float-close collapses to FAB.
  const env2 = setup({
    verificationMode: "checkbox",
    handler: router({
      config: siteConfig({ widget: { verification_mode: "checkbox", trigger: "floating" } }),
      onChallenge: () => jsonResponse(200, { status: "challenge", session: "ses_f", challenge: arithmeticChallenge() }),
    }),
  });
  try {
    env2.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = env2.root();
    await waitFor(() => root.dataset.state === "idle");
    root.querySelector(".v-fab").click();
    root.querySelector(".v-float-panel [data-act=start]").click();
    await waitFor(() => root.dataset.state === "challenge" && root.querySelector(".v-dialog"));
    root.querySelector(".v-dialog [data-act=close-popup]").click();
    await waitFor(() => root.dataset.state === "idle");
    assert.ok(root.querySelector(".v-float-panel"));
    root.querySelector(".v-float-close").click();
    await waitFor(() => root.dataset.float === "closed");
    assert.equal(root.querySelector(".v-float-panel"), null);
    assert.ok(root.querySelector(".v-fab"));
  } finally {
    env2.cleanup();
  }
});

test("customization: polish CSS keyframes and reduced motion rules are present", async () => {
  const env = setup({ handler: router() });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, reducedMotion: true });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    const css = env.shadow().querySelector("style").textContent;
    for (const name of ["v-shimmer", "v-btn-shimmer", "v-shake", "v-pop", "v-success-in", "v-overlay-in", "v-dialog-in", "v-float-in"]) {
      assert.ok(css.includes("@keyframes " + name), "missing keyframe " + name);
    }
    assert.match(css, /\.v-primary\.is-verifying\{/);
    assert.match(css, /\.v-fab\{/);
    assert.match(css, /\.v-float-panel\{/);
    assert.match(css, /\.v-float-close\{/);
    assert.match(css, /\[data-shape=square\]/);
    assert.match(css, /\[data-density=compact\]/);
    assert.match(css, /\.v-shake\{animation:v-shake/);
    assert.match(css, /@media \(prefers-reduced-motion:reduce\)/);
    assert.equal(root.dataset.reduced, "true");
  } finally {
    env.cleanup();
  }
});

test("pow: wasm URL resolves relative to an aliased widget script URL", async () => {
  const payload = {
    algorithm: "argon2id-memory-bound-v1",
    challenge: "YWJj",
    difficulty: 8,
    expires_at: nowSec() + 120,
    session: "row_alias",
    salt: TEST_SALT,
    m_kib: 64,
    time: 1,
    threads: 1,
  };
  const answer = pqAnswer({ password: powPassword(payload), salt: payload.salt, m_kib: payload.m_kib, time: payload.time, threads: payload.threads });
  const base = "https://static.test/v/abcdef123456";
  const env = setup({
    html: '<script src="https://static.test/v/abcdef123456/widget.js"></script><div id="captcha"></div>',
    worker: undefined,
    handler: async (call) => {
      if (call.method === "GET" && call.url === `${base}/api/v1/sites/pub_test/config`) return jsonResponse(200, siteConfig());
      if (call.method === "POST" && call.url === `${base}/api/v1/challenges`) {
        return jsonResponse(200, { status: "challenge", session: "ses_alias_pow", challenge: { id: "chl_pow", type: "pow", expires_at: nowSec() + 120, max_attempts: 1, payload } });
      }
      if (call.method === "POST" && call.url.endsWith("/verify")) {
        return jsonResponse(200, { status: "verified", token: "vfy_alias_pow", expires_at: nowSec() + 120 });
      }
      return jsonResponse(404, { error: { code: "not_found", message: "unexpected " + call.url } });
    },
  });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test" });
    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_alias_pow", { message: "alias pow solved", timeout: 5000 });
    assert.ok(env.calls.some((c) => c.url === `${base}/widget-pq.wasm`), "wasm fetched from script directory: " + env.calls.map((c) => c.url).join(", "));
    const verify = env.calls.find((c) => c.url.endsWith("/verify"));
    assert.equal(verify.body.answer, answer);
  } finally {
    env.cleanup();
  }
});
