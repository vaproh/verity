import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { JSDOM } from "jsdom";

export const WIDGET_PATH = fileURLToPath(new URL("../dist/widget.js", import.meta.url));
export const WASM_PATH = fileURLToPath(new URL("../dist/widget-pq.wasm", import.meta.url));
export const WASM_BYTES = readFileSync(WASM_PATH);
export const WIDGET_CODE = () => readFileSync(WIDGET_PATH, "utf8");
export const SEQUENCE_GIF_DATA_URL =
  "data:image/gif;base64," + readFileSync(fileURLToPath(new URL("./fixtures/sequence.gif", import.meta.url))).toString("base64");

export function jsonResponse(status, body, headers = {}) {
  const h = new Headers();
  for (const [k, v] of Object.entries(headers)) h.set(k, String(v));
  return new Response(body === undefined ? null : JSON.stringify(body), { status, headers: h });
}

export function makeFetch(handler) {
  const calls = [];
  const fn = async (url, init = {}) => {
    const call = {
      url: String(url),
      method: (init.method || "GET").toUpperCase(),
      headers: { ...(init.headers || {}) },
      body: typeof init.body === "string" ? JSON.parse(init.body) : undefined,
      credentials: init.credentials,
      mode: init.mode,
      signal: init.signal,
    };
    calls.push(call);
    if (init.signal && init.signal.aborted) throw new DOMException("Aborted", "AbortError");
    const res = await handler(call, calls.length - 1);
    if (init.signal && init.signal.aborted) throw new DOMException("Aborted", "AbortError");
    return res;
  };
  fn.calls = calls;
  return fn;
}

export function siteConfig(overrides = {}) {
  const widget = {
    theme: "auto",
    size: "normal",
    branding: true,
    locale: "auto",
    colors: {
      primary: "#6366f1",
      background: "#ffffff",
      text: "#18181b",
      border: "#e4e4e7",
      muted: "#71717a",
      success: "#16a34a",
      error: "#dc2626",
    },
    font: "",
    radius: 12,
    logo: "",
    background: "",
    verification_mode: "checkbox",
    ...(overrides.widget || {}),
  };
  const challenges = {
    interactive: ["arithmetic", "image", "text"],
    audio_available: true,
    audio_alternative: true,
    pow_difficulty: 18,
    ...(overrides.challenges || {}),
  };
  return { sitekey: overrides.sitekey || "pub_test", widget, challenges };
}

export function setup(options = {}) {
  const { handler, dark = false, language = "en-US", html = '<div id="captcha"></div>', worker, evalExtra, serveWasm = true } = options;
  const route = handler || (() => jsonResponse(404, { error: { code: "not_found", message: "nope" } }));
  const fetchHandler = async (call, i) => {
    if (serveWasm && /\/widget-pq\.wasm(?:\?.*)?$/.test(call.url)) {
      return new Response(WASM_BYTES, { status: 200, headers: new Headers({ "Content-Type": "application/wasm" }) });
    }
    return route(call, i);
  };
  const fetchMock = makeFetch(fetchHandler);
  const mqls = [];
  const createdUrls = [];
  const revokedUrls = [];
  const debug = [];
  let dom;
  dom = new JSDOM(`<!doctype html><html><body>${html}</body></html>`, {
    runScripts: "dangerously",
    url: "https://page.test/start",
    pretendToBeVisual: true,
    beforeParse(window) {
      Object.defineProperty(window.navigator, "language", { value: language, configurable: true });
      window.fetch = fetchMock;
      window.matchMedia = (query) => {
        const listeners = [];
        const mql = {
          media: query,
          matches: query.includes("dark") ? dark : false,
          onchange: null,
          addEventListener(type, fn) {
            if (type === "change") listeners.push(fn);
          },
          removeEventListener(type, fn) {
            if (type === "change") {
              const i = listeners.indexOf(fn);
              if (i >= 0) listeners.splice(i, 1);
            }
          },
          addListener(fn) {
            listeners.push(fn);
          },
          removeListener(fn) {
            const i = listeners.indexOf(fn);
            if (i >= 0) listeners.splice(i, 1);
          },
          _fire() {
            for (const fn of listeners.slice()) fn({ matches: mql.matches, media: query });
          },
          _listeners: listeners,
        };
        mqls.push(mql);
        return mql;
      };
      window.URL.createObjectURL = (blob) => {
        const u = "blob:https://page.test/" + (createdUrls.length + 1);
        createdUrls.push({ url: u, blob });
        return u;
      };
      window.URL.revokeObjectURL = (u) => revokedUrls.push(u);
      if (worker !== undefined) window.Worker = worker;
      else window.Worker = undefined;
      const dbg = window.console.debug.bind(window.console);
      window.console.debug = (...args) => {
        debug.push(args.map(String).join(" "));
        void dbg;
      };
    },
  });
  const win = dom.window;
  const beforeKeys = new Set(Object.getOwnPropertyNames(win));
  if (typeof evalExtra === "function") evalExtra(win);
  win.eval(WIDGET_CODE());
  // Legacy challenge-flow tests exercise the inline verification mode. Pass
  // setup({ verificationMode: "checkbox" }) in new tests to use the default
  // click-"I'm not a bot" checkbox + popup flow instead.
  if (!options || options.verificationMode !== "checkbox") {
    const baseRender = win.Verity.render.bind(win.Verity);
    win.Verity.render = (target, renderOptions) => baseRender(target, { verificationMode: "inline", ...renderOptions });
  }
  const afterKeys = Object.getOwnPropertyNames(win).filter((k) => !beforeKeys.has(k));

  return {
    dom,
    window: win,
    document: win.document,
    fetch: fetchMock,
    calls: fetchMock.calls,
    debug,
    addedKeys: afterKeys,
    createdUrls,
    revokedUrls,
    setDark(v) {
      for (const mql of mqls) {
        mql.matches = v;
        mql._fire();
      }
    },
    shadow(sel = "#captcha") {
      return win.document.querySelector(sel).shadowRoot;
    },
    root(sel = "#captcha") {
      return win.document.querySelector(sel).shadowRoot.querySelector(".v-root");
    },
    host(sel = "#captcha") {
      return win.document.querySelector(sel);
    },
    cleanup() {
      try {
        win.Verity.destroy("#captcha");
      } catch {
        /* ignore */
      }
      dom.window.close();
    },
  };
}

export function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

export async function waitFor(fn, { timeout = 2500, interval = 10, message = "condition" } = {}) {
  const start = Date.now();
  let lastErr;
  while (Date.now() - start < timeout) {
    try {
      const v = await fn();
      if (v) return v;
    } catch (e) {
      lastErr = e;
    }
    await sleep(interval);
  }
  throw new Error("Timed out waiting for " + message + (lastErr ? ": " + lastErr.message : ""));
}

export function setInput(win, input, value) {
  input.value = value;
  input.dispatchEvent(new win.Event("input", { bubbles: true }));
}

export function keyEnter(win, el) {
  return el.dispatchEvent(new win.KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }));
}

export function nowSec() {
  return Math.floor(Date.now() / 1000);
}

export function arithmeticChallenge(overrides = {}) {
  return {
    id: "chl_arith_1",
    type: "arithmetic",
    expires_at: nowSec() + 120,
    expires_in: 120,
    max_attempts: 3,
    payload: { expression: "47 + 28" },
    ...overrides,
  };
}

export function tile(id, image) {
  return { id, image: image || `/api/v1/assets/${id}/image` };
}

export function imageChallenge(mode, extra = {}) {
  return {
    id: "chl_img_1",
    type: "image",
    expires_at: nowSec() + 120,
    expires_in: 120,
    max_attempts: 3,
    payload: {
      mode,
      columns: 3,
      tiles: [tile("t0"), tile("t1"), tile("t2"), tile("t3"), tile("t4"), tile("t5")],
      ...extra,
    },
  };
}
