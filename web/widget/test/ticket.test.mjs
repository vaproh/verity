import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  arithmeticChallenge,
  jsonResponse,
  nowSec,
  setup,
  siteConfig,
  setInput,
  sleep,
  waitFor,
} from "./helpers.mjs";

const API = "https://api.test";
const CLIENT_KEY = "verity.client.pub_test";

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

function ticketRequired(ticket, difficulty, clientId = "vcid_test_1") {
  return jsonResponse(403, {
    error: { code: "ticket_required", message: "Verification ticket required" },
    ticket: { ticket, difficulty, expires_at: nowSec() + 120 },
    client_id: clientId,
  });
}

function leadingZeroBits(buf) {
  let bits = 0;
  for (const byte of buf) {
    if (byte === 0) {
      bits += 8;
      continue;
    }
    bits += Math.clz32(byte) - 24;
    break;
  }
  return bits;
}

function validTicketNonce(ticket, difficulty, nonce) {
  assert.match(String(nonce), /^\d+$/);
  const n = Number(nonce);
  assert.ok(Number.isInteger(n) && n >= 0 && n < 2 ** 32);
  const digest = createHash("sha256").update("verity-ticket-v1:" + ticket + ":" + nonce, "utf8").digest();
  return leadingZeroBits(digest) >= difficulty;
}

test("ticket: 403 ticket_required solves PoW, retries with client_id/ticket/ticket_nonce, stores client_id", async () => {
  const ticket = "tkt_opaque_abc123";
  const difficulty = 10;
  let challengeCalls = 0;
  const env = setup({
    handler: router({
      onChallenge: (call) => {
        challengeCalls++;
        if (challengeCalls === 1) {
          assert.equal(call.body.client_id, undefined);
          return ticketRequired(ticket, difficulty);
        }
        assert.equal(call.body.client_id, "vcid_test_1");
        assert.equal(call.body.ticket, ticket);
        assert.equal(typeof call.body.ticket_nonce, "string");
        assert.ok(validTicketNonce(ticket, difficulty, call.body.ticket_nonce), "valid ticket nonce");
        return jsonResponse(200, { status: "verified", token: "vfy_ticket", expires_at: nowSec() + 120, expires_in: 120 });
      },
      onVerify: () => jsonResponse(500, {}),
    }),
  });
  try {
    const tokens = [];
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, callback: (t) => tokens.push(t) });
    const root = env.root();
    await waitFor(() => root.dataset.state === "success", { message: "success after ticket retry" });
    assert.equal(env.window.Verity.getResponse("#captcha"), "vfy_ticket");
    assert.deepEqual(tokens, ["vfy_ticket"]);
    assert.equal(challengeCalls, 2);
    assert.equal(env.window.localStorage.getItem(CLIENT_KEY), "vcid_test_1");
  } finally {
    env.cleanup();
  }
});

test("ticket: subsequent render uses stored client_id without a ticket", async () => {
  const ticket = "tkt_opaque_rerender";
  let challengeCalls = 0;
  const env = setup({
    handler: router({
      onChallenge: (call) => {
        challengeCalls++;
        if (challengeCalls === 1) return ticketRequired(ticket, 8, "vcid_persisted");
        if (challengeCalls === 2) {
          assert.equal(call.body.client_id, "vcid_persisted");
          assert.equal(call.body.ticket, ticket);
          return jsonResponse(200, { status: "verified", token: "vfy_first", expires_at: nowSec() + 120 });
        }
        assert.equal(call.body.client_id, "vcid_persisted");
        assert.equal(call.body.ticket, undefined);
        assert.equal(call.body.ticket_nonce, undefined);
        return jsonResponse(200, { status: "verified", token: "vfy_second", expires_at: nowSec() + 120 });
      },
      onVerify: () => jsonResponse(500, {}),
    }),
  });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = env.root();
    await waitFor(() => root.dataset.state === "success", { message: "first render success" });
    assert.equal(env.window.localStorage.getItem(CLIENT_KEY), "vcid_persisted");

    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_second", { message: "second render success" });
    assert.equal(challengeCalls, 3);
  } finally {
    env.cleanup();
  }
});

test("ticket: checkbox mode stays idle until click, then solves ticket and opens popup", async () => {
  const ticket = "tkt_checkbox";
  let challengeCalls = 0;
  const env = setup({
    verificationMode: "checkbox",
    handler: router({
      onChallenge: (call) => {
        challengeCalls++;
        if (challengeCalls === 1) return ticketRequired(ticket, 8, "vcid_checkbox");
        assert.equal(call.body.client_id, "vcid_checkbox");
        assert.equal(call.body.ticket, ticket);
        assert.ok(validTicketNonce(ticket, 8, call.body.ticket_nonce), "valid ticket nonce");
        return jsonResponse(200, {
          status: "challenge",
          session: "ses_cb",
          challenge: { ...arithmeticChallenge(), id: "chl_cb" },
        });
      },
      onVerify: (call) => {
        if (call.body.answer === "75") return jsonResponse(200, { status: "verified", token: "vfy_cb", expires_at: nowSec() + 120 });
        return jsonResponse(200, { status: "failed", attempts_left: 2 });
      },
    }),
  });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = env.root();
    await waitFor(() => root.dataset.state === "idle", { message: "idle checkbox" });
    assert.equal(challengeCalls, 0);
    const box = root.querySelector('[data-act="start"]');
    assert.equal(box.getAttribute("aria-checked"), "false");
    box.click();
    await waitFor(() => root.dataset.state === "challenge" && root.querySelector(".v-dialog"), { message: "challenge popup after ticket" });
    assert.equal(challengeCalls, 2);
    assert.equal(env.window.localStorage.getItem(CLIENT_KEY), "vcid_checkbox");
    assert.equal(root.querySelector(".v-dialog .v-prompt").textContent, "What is 47 + 28?");
    const input = root.querySelector(".v-dialog input.v-input");
    setInput(env.window, input, "75");
    root.querySelector(".v-dialog [data-act=verify]").click();
    await waitFor(() => root.dataset.state === "success", { message: "success after popup solve" });
  } finally {
    env.cleanup();
  }
});

test("ticket: garbage ticket errors once without looping", async () => {
  let challengeCalls = 0;
  const errors = [];
  const env = setup({
    handler: router({
      onChallenge: () => {
        challengeCalls++;
        return jsonResponse(403, {
          error: { code: "ticket_required", message: "Verification ticket required" },
          ticket: { ticket: "", difficulty: 10, expires_at: nowSec() + 120 },
          client_id: "vcid_garbage",
        });
      },
      onVerify: () => jsonResponse(500, {}),
    }),
  });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, error: (e) => errors.push(e) });
    const root = env.root();
    await waitFor(() => root.dataset.state === "error", { message: "generic error" });
    assert.equal(challengeCalls, 1);
    assert.equal(errors.length, 1);
    assert.equal(errors[0].message, "Something went wrong. Please try again.");
    await sleep(50);
    assert.equal(challengeCalls, 1);
  } finally {
    env.cleanup();
  }
});

test("ticket: repeated ticket_required retries at most once per load", async () => {
  let challengeCalls = 0;
  const errors = [];
  const env = setup({
    handler: router({
      onChallenge: () => {
        challengeCalls++;
        return ticketRequired("tkt_repeat", 8, "vcid_repeat");
      },
      onVerify: () => jsonResponse(500, {}),
    }),
  });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, error: (e) => errors.push(e) });
    const root = env.root();
    await waitFor(() => root.dataset.state === "error", { message: "error after second ticket_required" });
    assert.equal(challengeCalls, 2);
    assert.equal(errors.length, 1);
    await sleep(50);
    assert.equal(challengeCalls, 2);
  } finally {
    env.cleanup();
  }
});

test("ticket: abort/destroy during worker solve cancels retry and cleans up worker and blob URL", async () => {
  const instances = [];
  class FakeWorker {
    constructor(url) {
      this.url = url;
      this.onmessage = null;
      this.onerror = null;
      this.posted = [];
      this.terminated = false;
      instances.push(this);
    }
    postMessage(msg) {
      this.posted.push(msg);
    }
    terminate() {
      this.terminated = true;
    }
  }
  let challengeCalls = 0;
  const env = setup({
    worker: FakeWorker,
    handler: router({
      onChallenge: () => {
        challengeCalls++;
        return ticketRequired("tkt_abort", 14, "vcid_abort");
      },
      onVerify: () => jsonResponse(500, {}),
    }),
  });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    await waitFor(() => instances.length === 1, { message: "ticket worker started" });
    assert.deepEqual(JSON.parse(JSON.stringify(instances[0].posted)), [{ mode: "ticket", ticket: "tkt_abort", difficulty: 14 }]);
    env.window.Verity.destroy("#captcha");
    assert.equal(instances[0].terminated, true);
    assert.deepEqual(env.revokedUrls, [env.createdUrls[0].url]);
    await sleep(50);
    assert.equal(challengeCalls, 1);
  } finally {
    env.cleanup();
  }
});

test("fingerprint: challenge request includes privacy-friendly fingerprint fields", async () => {
  let seen;
  const env = setup({
    handler: router({
      onChallenge: (call) => {
        seen = call.body;
        return jsonResponse(200, { status: "verified", token: "vfy_fp", expires_at: nowSec() + 120 });
      },
      onVerify: () => jsonResponse(500, {}),
    }),
  });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = env.root();
    await waitFor(() => root.dataset.state === "success", { message: "success" });
    const fp = seen.fingerprint;
    assert.ok(fp && typeof fp === "object");
    assert.equal(fp.v, 1);
    assert.equal(typeof fp.webdriver, "boolean");
    assert.equal(fp.lang, env.window.navigator.language);
    assert.equal(fp.platform, env.window.navigator.platform);
    assert.equal(fp.tz, Intl.DateTimeFormat().resolvedOptions().timeZone);
    assert.match(fp.screen, /^\d+x\d+@[0-9.]+$/);
    assert.equal(typeof fp.langs, "string");
    assert.equal(typeof fp.hw, "number");
    assert.equal(typeof fp.mem, "number");
    assert.equal(typeof fp.touch, "number");
    assert.equal(typeof fp.colorDepth, "number");
    assert.ok(fp.canvas === "" || /^h[0-9a-f]{8}$/.test(fp.canvas));
    assert.ok(fp.webgl === "" || /^h[0-9a-f]{8}$/.test(fp.webgl));
    assert.ok(!JSON.stringify(fp).includes("data:image"), "no raw canvas data");
  } finally {
    env.cleanup();
  }
});

test("fingerprint: throwing canvas/webgl does not break challenge creation", async () => {
  let seen;
  const env = setup({
    evalExtra(win) {
      win.CanvasRenderingContext2D = function () {};
      win.WebGLRenderingContext = function () {};
      win.HTMLCanvasElement.prototype.getContext = function () {
        throw new Error("canvas blocked");
      };
      win.HTMLCanvasElement.prototype.toDataURL = function () {
        throw new Error("toDataURL blocked");
      };
    },
    handler: router({
      onChallenge: (call) => {
        seen = call.body;
        return jsonResponse(200, { status: "verified", token: "vfy_fp2", expires_at: nowSec() + 120 });
      },
      onVerify: () => jsonResponse(500, {}),
    }),
  });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = env.root();
    await waitFor(() => root.dataset.state === "success", { message: "success despite canvas failure" });
    assert.equal(seen.fingerprint.v, 1);
    assert.equal(seen.fingerprint.canvas, "");
    assert.equal(seen.fingerprint.webgl, "");
  } finally {
    env.cleanup();
  }
});

test("ticket: client_id localStorage key uses server storage_tag when provided", async () => {
  const tag = "k7m2p9q4";
  let challengeCalls = 0;
  const config = { ...siteConfig(), storage_tag: tag };
  const env = setup({
    handler: router({
      config,
      onChallenge: (call) => {
        challengeCalls++;
        if (challengeCalls === 1) return ticketRequired("tkt_tagged", 8, "vcid_tagged");
        assert.equal(call.body.client_id, "vcid_tagged");
        assert.equal(call.body.ticket, "tkt_tagged");
        return jsonResponse(200, { status: "verified", token: "vfy_tagged", expires_at: nowSec() + 120, expires_in: 120 });
      },
      onVerify: () => jsonResponse(500, {}),
    }),
  });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = env.root();
    await waitFor(() => root.dataset.state === "success", { message: "tagged storage success" });
    assert.equal(challengeCalls, 2);
    assert.equal(env.window.localStorage.getItem(tag + ".client.pub_test"), "vcid_tagged");
    assert.equal(env.window.localStorage.getItem(CLIENT_KEY), null, "tagged storage must not touch the untagged key");
  } finally {
    env.cleanup();
  }
});
