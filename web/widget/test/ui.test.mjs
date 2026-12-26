import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import {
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

const API = "https://api.test";

function router({ config, onChallenge, onVerify }) {
  return async (call) => {
    if (call.method === "GET" && call.url.endsWith("/config")) {
      const cfg = typeof config === "function" ? config(call) : config;
      if (cfg === null) return jsonResponse(500, { error: { code: "internal_error", message: "x" } });
      return jsonResponse(200, cfg === undefined ? siteConfig() : cfg);
    }
    if (call.method === "POST" && call.url === `${API}/api/v1/challenges`) return onChallenge(call);
    if (call.method === "POST" && /\/api\/v1\/challenges\/[^/]+\/verify$/.test(call.url)) {
      if (onVerify) return onVerify(call);
      return jsonResponse(200, { status: "verified", token: "vfy_ok", expires_at: nowSec() + 120 });
    }
    return jsonResponse(404, { error: { code: "not_found", message: "no route " + call.url } });
  };
}

const arithmetic = (call) => jsonResponse(200, { status: "challenge", session: "ses_1", challenge: arithmeticChallenge() });

test("theme dark applies server accents via :host but uses built-in dark surfaces; live auto switches", async () => {
  const env = setup({
    handler: router({ onChallenge: arithmetic }),
  });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, theme: "dark", colors: { primary: "#ff0000" } });
    const root = env.root();
    const host = env.host();
    await waitFor(() => root.dataset.state === "challenge");
    assert.equal(root.dataset.theme, "dark");
    const css = env.shadow().querySelector("style").textContent;
    // server default primary/success/error apply; the default light surfaces do not
    assert.match(css, /:host\{[^}]*--v-primary:#6366f1/);
    assert.match(css, /--v-on-primary:#000000/);
    assert.match(css, /--v-success:#16a34a/);
    assert.match(css, /--v-error:#dc2626/);
    assert.doesNotMatch(css, /--v-background:/);
    assert.doesNotMatch(css, /--v-text:/);
    // explicit colors are inline on the host (highest precedence)
    assert.equal(host.style.getPropertyValue("--v-primary"), "#ff0000");
    assert.equal(host.style.getPropertyValue("--v-on-primary"), "#000000");
    assert.match(host.getAttribute("style"), /--v-primary:\s*#ff0000/);
  } finally {
    env.cleanup();
  }

  const lightEnv = setup({ handler: router({ onChallenge: arithmetic }) });
  try {
    lightEnv.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, theme: "light" });
    await waitFor(() => lightEnv.root().dataset.state === "challenge");
    const css = lightEnv.shadow().querySelector("style").textContent;
    assert.match(css, /:host\{/);
    assert.match(css, /--v-background:#ffffff/);
    assert.match(css, /--v-text:#18181b/);
    assert.match(css, /--v-border:#e4e4e7/);
    assert.match(css, /--v-muted:#71717a/);
    assert.equal(lightEnv.host().style.getPropertyValue("--v-primary"), "", "server colors are not inline");
    assert.equal(lightEnv.root().dataset.theme, "light");
  } finally {
    lightEnv.cleanup();
  }
});

test("theme auto follows prefers-color-scheme live; customized server surfaces honored in dark", async () => {
  const customized = siteConfig({
    widget: {
      theme: "auto",
      colors: {
        primary: "#22c55e",
        background: "#101010",
        text: "#f5f5f5",
        border: "#333333",
        muted: "#aaaaaa",
        success: "#4ade80",
        error: "#f87171",
      },
      background: "linear-gradient(135deg,#101010,#1e293b)",
      font: "Georgia, serif",
      radius: "18px",
    },
  });
  const env = setup({ handler: router({ config: customized, onChallenge: arithmetic }) });
  try {
    const host = env.host();
    const w = env.window.Verity.render(host, {
      sitekey: "pub_test",
      apiBase: API,
      background: "#fefefe",
      radius: 4,
      font: "monospace",
    });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    assert.equal(root.dataset.theme, "light");
    let css = env.shadow().querySelector("style").textContent;
    assert.match(css, /--v-background:#101010/);
    assert.match(css, /--v-text:#f5f5f5/);
    assert.match(css, /--v-primary:#22c55e/);
    assert.match(css, /--v-card-background:linear-gradient\(135deg,#101010,#1e293b\)/);
    assert.match(css, /--v-font:Georgia, serif/);
    assert.match(css, /--v-radius:18px/);
    // explicit options win via inline host styles
    assert.equal(host.style.getPropertyValue("--v-card-background"), "#fefefe");
    assert.equal(host.style.getPropertyValue("--v-radius"), "4px");
    assert.equal(host.style.getPropertyValue("--v-font"), "monospace");
    // switching OS scheme updates theme and stylesheet without losing entered input
    const input = root.querySelector("input.v-input");
    setInput(env.window, input, "12");
    env.setDark(true);
    assert.equal(root.dataset.theme, "dark");
    css = env.shadow().querySelector("style").textContent;
    assert.match(css, /--v-background:#101010/, "customized surfaces still apply in dark");
    assert.match(css, /--v-text:#f5f5f5/);
    assert.match(css, /--v-on-primary:#000000/);
    env.setDark(false);
    assert.equal(root.dataset.theme, "light");
    assert.equal(root.querySelector("input.v-input").value, "12", "theme switch did not re-render the challenge");

    // reset with auto theme: when OS is dark, default server light surfaces are dropped
    env.setDark(true);
    await w.reset();
    await waitFor(() => root.dataset.state === "challenge" && root.dataset.theme === "dark");
    css = env.shadow().querySelector("style").textContent;
    assert.match(css, /--v-primary:#22c55e/);
    assert.match(css, /--v-background:#101010/, "customized surface palette sticks in dark");
  } finally {
    env.cleanup();
  }

  const defEnv = setup({ dark: true, handler: router({ config: siteConfig({ widget: { theme: "auto" } }), onChallenge: arithmetic }) });
  try {
    defEnv.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = defEnv.root();
    await waitFor(() => root.dataset.state === "challenge");
    assert.equal(root.dataset.theme, "dark");
    let css = defEnv.shadow().querySelector("style").textContent;
    assert.match(css, /--v-primary:#6366f1/);
    assert.doesNotMatch(css, /--v-background:/, "default light surfaces dropped in dark");
    assert.doesNotMatch(css, /--v-muted:/);
    // switching back to light brings server surfaces back
    defEnv.setDark(false);
    assert.equal(root.dataset.theme, "light");
    css = defEnv.shadow().querySelector("style").textContent;
    assert.match(css, /--v-background:#ffffff/);
    assert.match(css, /--v-text:#18181b/);
  } finally {
    defEnv.cleanup();
  }
});

test("size classes: compact slim bar, normal card, expanded helper hint", async () => {
  const env = setup({ handler: router({ onChallenge: arithmetic }) });
  try {
    const host = env.host();
    const w = env.window.Verity.render(host, { sitekey: "pub_test", apiBase: API, size: "compact" });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    assert.ok(host.classList.contains("verity-size-compact"));
    assert.equal(root.dataset.size, "compact");
    assert.equal(root.querySelector(".v-title").textContent.trim(), "Solve the challenge");
    assert.equal(root.querySelector(".v-prompt").textContent, "What is 47 + 28?");
    assert.equal(root.querySelector(".v-hint"), null);
    assert.ok(root.querySelector(".v-foot"));

    const compactSuccessEnv = setup({
      handler: router({ onChallenge: () => jsonResponse(200, { status: "verified", session: "s", token: "vfy_c", expires_at: nowSec() + 120 }) }),
    });
    try {
      compactSuccessEnv.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, size: "compact" });
      await waitFor(() => compactSuccessEnv.root().dataset.state === "success");
      assert.equal(compactSuccessEnv.root().querySelector(".v-body").innerHTML, "", "compact success keeps slim body");
      assert.ok(compactSuccessEnv.root().querySelector(".v-title-check"));
    } finally {
      compactSuccessEnv.cleanup();
    }

    env.window.Verity.render(host, { sitekey: "pub_test", apiBase: API, size: "expanded" });
    await waitFor(() => env.root().dataset.state === "challenge" && env.root().dataset.size === "expanded");
    assert.ok(host.classList.contains("verity-size-expanded"));
    assert.equal(env.root().querySelector(".v-hint").textContent, "Complete the challenge to continue");
  } finally {
    env.cleanup();
  }
});

test("i18n: explicit locale hi, auto navigator prefix, fallback en, config locale, all locales", async () => {
  let n = 0;
  const env = setup({
    language: "fr-FR",
    handler: router({
      onChallenge: () => {
        n++;
        return jsonResponse(200, { status: "challenge", session: "s", challenge: imageChallenge("select_category", { category: "animals", prompt: "English fallback" }) });
      },
      onVerify: () => jsonResponse(200, { status: "failed", attempts_left: 2 }),
    }),
  });
  try {
    const w = env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, locale: "hi" });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    assert.equal(root.lang, "hi");
    assert.equal(root.querySelector(".v-title").textContent.trim(), "चुनौती हल करें");
    assert.equal(root.querySelector(".v-prompt").textContent, "सभी जानवर वाली छवियाँ चुनें");
    assert.equal(root.querySelector("[data-act=verify]").textContent, "सत्यापित करें");
    assert.equal(root.querySelector("[data-act=refresh]").getAttribute("aria-label"), "चुनौती रीफ़्रेश करें");
    assert.equal(root.querySelector("[data-act=audio]").getAttribute("aria-label"), "ऑडियो चुनौती");
    assert.equal(root.querySelector(".v-tile").getAttribute("aria-label"), "विकल्प 1");
    const hiBranding = root.querySelector(".v-branding");
    assert.equal(hiBranding.tagName, "A");
    assert.equal(hiBranding.textContent, "Verity द्वारा सुरक्षित");
    assert.equal(hiBranding.getAttribute("href"), "https://github.com/vaproh/verity");
    assert.equal(root.getAttribute("aria-label"), "Verity सत्यापन");
    // wrong answer strings
    root.querySelector(".v-tile").click();
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => root.querySelector(".v-err"));
    assert.equal(root.querySelector(".v-err").textContent, "गलत, फिर से प्रयास करें");
    assert.equal(root.querySelector(".v-attempts").textContent, "2 प्रयास शेष");

    // auto uses navigator.language prefix (fr-FR -> fr) and overrides config locale
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, locale: "auto" });
    await waitFor(() => env.root().dataset.state === "challenge" && env.root().lang === "fr", { message: "fr locale" });
    assert.equal(env.root().querySelector(".v-title").textContent.trim(), "Résolvez le défi");
    assert.equal(env.root().querySelector(".v-prompt").textContent, "Sélectionnez toutes les images avec animaux");
    assert.equal(env.root().querySelector("[data-act=verify]").textContent, "Vérifier");

    // every supported locale has translated UI
    for (const [loc, expectTitle] of [
      ["en", "Solve the challenge"],
      ["es", "Resuelve el desafío"],
      ["fr", "Résolvez le défi"],
      ["de", "Löse die Aufgabe"],
      ["pt", "Resolva o desafio"],
    ]) {
      env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, locale: loc });
      await waitFor(() => env.root().dataset.state === "challenge" && env.root().lang === loc, { message: "locale " + loc });
      assert.equal(env.root().querySelector(".v-title").textContent.trim(), expectTitle);
    }
    assert.ok(n >= 6);
  } finally {
    env.cleanup();
  }

  // unsupported navigator language falls back to English
  const jaEnv = setup({ language: "ja-JP", handler: router({ onChallenge: arithmetic }) });
  try {
    jaEnv.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    await waitFor(() => jaEnv.root().dataset.state === "challenge");
    assert.equal(jaEnv.root().lang, "en");
    assert.equal(jaEnv.root().querySelector(".v-title").textContent.trim(), "Solve the challenge");
  } finally {
    jaEnv.cleanup();
  }

  // config locale is used when option is absent; explicit option overrides config
  const cfgEnv = setup({ language: "en-US", handler: router({ config: siteConfig({ widget: { locale: "de" } }), onChallenge: arithmetic }) });
  try {
    cfgEnv.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    await waitFor(() => cfgEnv.root().dataset.state === "challenge" && cfgEnv.root().lang === "de");
    assert.equal(cfgEnv.root().querySelector(".v-title").textContent.trim(), "Löse die Aufgabe");
    assert.equal(cfgEnv.root().querySelector(".v-prompt").textContent, "Was ist 47 + 28?");
    cfgEnv.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, locale: "es" });
    await waitFor(() => cfgEnv.root().dataset.state === "challenge" && cfgEnv.root().lang === "es");
    assert.equal(cfgEnv.root().querySelector(".v-title").textContent.trim(), "Resuelve el desafío");
    assert.equal(cfgEnv.root().querySelector(".v-prompt").textContent, "¿Cuánto es 47 + 28?");
  } finally {
    cfgEnv.cleanup();
  }
});

test("branding, logo validation and error hiding, background option", async () => {
  const config = siteConfig({ widget: { branding: true, logo: "https://cdn.test/logo.png" } });
  const env = setup({ handler: router({ config, onChallenge: arithmetic }) });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    const logo = root.querySelector("img.v-logo");
    assert.ok(logo);
    assert.equal(logo.getAttribute("src"), "https://cdn.test/logo.png");
    assert.equal(logo.getAttribute("alt"), "Verity");
    assert.equal(root.querySelector(".v-mark"), null);
    assert.equal(root.querySelector(".v-wordmark"), null);
    const branding = root.querySelector(".v-branding");
    assert.equal(branding.tagName, "A");
    assert.equal(branding.textContent, "Protected by Verity");
    assert.equal(branding.getAttribute("href"), "https://github.com/vaproh/verity");
    assert.equal(branding.getAttribute("target"), "_blank");
    assert.equal(branding.getAttribute("rel"), "noopener noreferrer");
    assert.equal(branding.getAttribute("title"), "Verity on GitHub (opens in a new tab)");
    logo.dispatchEvent(new env.window.Event("error"));
    assert.equal(logo.style.display, "none");

    // explicit empty logo disables the server logo; branding false hides footer branding
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, logo: "", branding: false });
    await waitFor(() => env.root().dataset.state === "challenge");
    assert.equal(env.root().querySelector("img.v-logo"), null);
    assert.ok(env.root().querySelector(".v-mark"));
    assert.equal(env.root().querySelector(".v-wordmark").textContent, "Verity");
    assert.equal(env.root().querySelector(".v-branding"), null);

    // hostile logo URLs become the default brand mark
    for (const bad of ["javascript:alert(1)", "data:image/svg+xml;base64,PHN2Zz4=", "//evil.test/logo.png", "http://", "vbscript:x"]) {
      env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, logo: bad });
      await waitFor(() => env.root().dataset.state === "challenge");
      assert.equal(env.root().querySelector("img.v-logo"), null, "rejected logo: " + bad);
      assert.ok(env.root().querySelector(".v-mark"), "default mark for: " + bad);
    }
    // single-leading-slash relative and http(s) logos are allowed
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, logo: "/assets/logo.svg" });
    await waitFor(() => env.root().dataset.state === "challenge" && env.root().querySelector("img.v-logo"));
    assert.equal(env.root().querySelector("img.v-logo").getAttribute("src"), "/assets/logo.svg");
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, logo: "http://cdn.test/l.png" });
    await waitFor(() => env.root().dataset.state === "challenge" && env.root().querySelector("img.v-logo"));
    assert.equal(env.root().querySelector("img.v-logo").getAttribute("src"), "http://cdn.test/l.png");
  } finally {
    env.cleanup();
  }

  // branding false on a passive success hides the footer entirely
  const pEnv = setup({
    handler: router({ onChallenge: () => jsonResponse(200, { status: "verified", session: "s", token: "vfy_p", expires_at: nowSec() + 120 }) }),
  });
  try {
    pEnv.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, branding: false });
    await waitFor(() => pEnv.root().dataset.state === "success");
    assert.equal(pEnv.root().querySelector(".v-foot").hidden, true);
    assert.equal(pEnv.root().querySelector(".v-branding"), null);
  } finally {
    pEnv.cleanup();
  }
});

test("text challenge: image, input attributes, wrong then correct answer", async () => {
  const answers = [];
  const env = setup({
    handler: router({
      onChallenge: () =>
        jsonResponse(200, {
          status: "challenge",
          session: "ses_t",
          challenge: {
            id: "chl_text",
            type: "text",
            expires_at: nowSec() + 120,
            max_attempts: 3,
            payload: { image: "data:image/png;base64,iVBORw0KGgo=", width: 260, height: 84, prompt: "Type the code" },
          },
        }),
      onVerify: (call) => {
        answers.push(call.body.answer);
        if (String(call.body.answer).toLowerCase() === "k7m2") return jsonResponse(200, { status: "verified", token: "vfy_text", expires_at: nowSec() + 120 });
        return jsonResponse(200, { status: "failed", attempts_left: 2 });
      },
    }),
  });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    assert.equal(root.querySelector(".v-prompt").textContent, "Enter the characters shown");
    const img = root.querySelector("img.v-textimg");
    assert.ok(img);
    assert.equal(img.getAttribute("src"), "data:image/png;base64,iVBORw0KGgo=");
    assert.equal(img.getAttribute("alt"), "Text challenge image");
    assert.equal(img.getAttribute("width"), "260");
    assert.equal(img.getAttribute("height"), "84");
    assert.equal(img.getAttribute("draggable"), "false");
    const input = root.querySelector("input.v-input");
    assert.equal(input.getAttribute("autocomplete"), "off");
    assert.equal(input.getAttribute("autocapitalize"), "characters");
    assert.equal(input.getAttribute("spellcheck"), "false");
    assert.equal(input.getAttribute("inputmode"), "text");
    assert.equal(input.getAttribute("maxlength"), "12");
    assert.equal(input.getAttribute("aria-label"), "Text in the image");
    assert.equal(env.shadow().activeElement, input);
    assert.equal(root.querySelector("[data-act=verify]").disabled, true);
    setInput(env.window, input, "abcd");
    keyEnter(env.window, input);
    await waitFor(() => root.querySelector(".v-err"));
    assert.deepEqual(answers, ["abcd"]);
    assert.equal(root.querySelector(".v-attempts").textContent, "2 attempts left");
    setInput(env.window, input, " K7M2 ");
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_text");
    assert.deepEqual(answers, ["abcd", "K7M2"]);
  } finally {
    env.cleanup();
  }
});

test("audio challenge: play rejection hint + fallback Play audio button, playing/Replay labels, verify digits", async () => {
  let playMode = "reject";
  let playCalls = 0;
  const env = setup({
    handler: router({
      onChallenge: () =>
        jsonResponse(200, {
          status: "challenge",
          session: "ses_au",
          challenge: {
            id: "chl_audio",
            type: "audio",
            expires_at: nowSec() + 120,
            max_attempts: 3,
            payload: { audio: "data:audio/wav;base64,UklGRg==", language: "en", length: 5, prompt: "Listen" },
          },
        }),
      onVerify: (call) => {
        if (call.body.answer === "4821") return jsonResponse(200, { status: "verified", token: "vfy_audio", expires_at: nowSec() + 120 });
        return jsonResponse(200, { status: "failed", attempts_left: 2 });
      },
    }),
  });
  env.window.HTMLMediaElement.prototype.play = function () {
    playCalls++;
    return playMode === "reject" ? Promise.reject(new Error("blocked")) : Promise.resolve();
  };
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    assert.equal(root.querySelector(".v-prompt").textContent, "Listen and enter the digits");
    assert.equal(root.querySelector("[data-act=audio]"), null, "no audio alternative on audio challenge");
    const audioEl = root.querySelector("audio");
    assert.ok(audioEl);
    assert.equal(audioEl.getAttribute("src"), "data:audio/wav;base64,UklGRg==");
    assert.equal(audioEl.hidden, true);
    const playBtn = root.querySelector("[data-act=audio-play]");
    assert.equal(playBtn.textContent.trim(), "Play audio");
    const fallback = root.querySelector("[data-act=audio-play2]");
    assert.equal(fallback.hidden, true);
    const input = root.querySelector("input.v-input");
    assert.equal(input.getAttribute("inputmode"), "numeric");
    assert.equal(input.getAttribute("pattern"), "[0-9]*");
    assert.equal(input.getAttribute("maxlength"), "12");
    assert.equal(input.getAttribute("aria-label"), "Digits you hear");
    assert.equal(env.shadow().activeElement, input);

    // first play rejects -> hint + secondary Play audio button visible
    playBtn.click();
    await waitFor(() => root.querySelector(".v-err"));
    assert.equal(playCalls, 1);
    assert.match(root.querySelector(".v-err").textContent, /Could not play audio/);
    assert.equal(root.querySelector("[data-act=audio-play2]").hidden, false);
    assert.equal(root.querySelector("[data-audio-label]").textContent, "Play audio");
    assert.equal(root.querySelector("[data-act=audio-play]").disabled, false);

    // retry via secondary fallback button succeeds -> Playing…, fallback hidden, hint cleared
    playMode = "ok";
    root.querySelector("[data-act=audio-play2]").click();
    await waitFor(() => root.querySelector("[data-audio-label]").textContent === "Playing…");
    assert.equal(playCalls, 2);
    assert.equal(root.querySelector(".v-err"), null);
    assert.equal(root.querySelector("[data-act=audio-play2]").hidden, true);
    assert.ok(root.querySelector("[data-act=audio-play]").classList.contains("is-playing"));
    assert.equal(root.querySelector("[data-act=audio-play]").disabled, true);
    assert.equal(root.querySelector("input.v-input").disabled, false, "input remains usable while audio plays");

    // ended -> Replay label and button enabled
    audioEl.dispatchEvent(new env.window.Event("ended"));
    assert.equal(root.querySelector("[data-audio-label]").textContent, "Replay");
    assert.equal(root.querySelector("[data-act=audio-play]").disabled, false);
    assert.equal(root.querySelector("[data-act=audio-play]").classList.contains("is-playing"), false);

    // wrong digits then correct digits
    setInput(env.window, input, "1111");
    keyEnter(env.window, input);
    await waitFor(() => root.querySelector(".v-err"));
    assert.equal(root.querySelector(".v-attempts").textContent, "2 attempts left");
    setInput(env.window, input, "4821");
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_audio");
    const verifies = env.calls.filter((c) => c.url.endsWith("/verify"));
    assert.deepEqual(verifies.map((c) => c.body.answer), ["1111", "4821"]);
  } finally {
    env.cleanup();
  }
});

test("Audio challenge and Refresh buttons request new challenges with the right preferred_type", async () => {
  const bodies = [];
  const env = setup({
    handler: router({
      onChallenge: (call) => {
        bodies.push(call.body);
        if (call.body.preferred_type === "audio") {
          return jsonResponse(200, {
            status: "challenge",
            session: "ses_1",
            challenge: {
              id: "chl_audio_1",
              type: "audio",
              expires_at: nowSec() + 120,
              max_attempts: 3,
              payload: { audio: "data:audio/wav;base64,UklGRg==", language: "en", length: 5, prompt: "" },
            },
          });
        }
        return jsonResponse(200, { status: "challenge", session: "ses_1", challenge: arithmeticChallenge({ id: "chl_arith_" + bodies.length }) });
      },
    }),
  });
  try {
    const w = env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, action: "login", preferredType: "image" });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    assert.equal(bodies[0].preferred_type, "image");
    assert.ok(root.querySelector("[data-act=audio]"));
    root.querySelector("[data-act=refresh]").click();
    await waitFor(() => bodies.length === 2 && root.dataset.state === "challenge" && root.querySelector("input.v-input"));
    assert.equal(bodies[1].preferred_type, "image", "refresh keeps preferredType option");
    assert.equal(bodies[1].session, "ses_1");
    root.querySelector("[data-act=audio]").click();
    await waitFor(() => bodies.length === 3 && root.querySelector("[data-act=audio-play]"));
    assert.equal(bodies[2].preferred_type, "audio");
    assert.equal(bodies[2].action, "login");
    assert.equal(bodies[2].session, "ses_1");
    assert.equal(env.window.Verity.getResponse("#captcha"), null);
    assert.ok(w);
  } finally {
    env.cleanup();
  }

  // audio alternative hidden by site config flags
  const noAlt = siteConfig({ challenges: { audio_available: true, audio_alternative: false } });
  const env2 = setup({ handler: router({ config: noAlt, onChallenge: arithmetic }) });
  try {
    env2.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    await waitFor(() => env2.root().dataset.state === "challenge");
    assert.equal(env2.root().querySelector("[data-act=audio]"), null);
    assert.ok(env2.root().querySelector("[data-act=refresh]"));
  } finally {
    env2.cleanup();
  }
  const noAudio = siteConfig({ challenges: { audio_available: false, audio_alternative: true } });
  const env3 = setup({ handler: router({ config: noAudio, onChallenge: arithmetic }) });
  try {
    env3.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    await waitFor(() => env3.root().dataset.state === "challenge");
    assert.equal(env3.root().querySelector("[data-act=audio]"), null);
  } finally {
    env3.cleanup();
  }
});

test("reducedMotion option and prefers-reduced-motion CSS are present", async () => {
  const env = setup({ handler: router({ onChallenge: arithmetic }) });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, reducedMotion: true });
    const root = env.root();
    await waitFor(() => root.dataset.state === "challenge");
    assert.equal(root.dataset.reduced, "true");
    const css = env.shadow().querySelector("style").textContent;
    assert.match(css, /@media \(prefers-reduced-motion:reduce\)/);
    assert.match(css, /\.v-root\[data-reduced=true\] \*\{animation:none!important;transition:none!important\}/);
    assert.match(css, /\.v-root\[data-reduced=true\][^{]*\.v-tile[^{]*\{transform:none!important\}/);
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API });
    await waitFor(() => env.root().dataset.state === "challenge");
    assert.equal(env.root().dataset.reduced, "false");
  } finally {
    env.cleanup();
  }
});

test("callbacks throwing are caught and never break the widget", async () => {
  const env = setup({
    handler: router({ onChallenge: () => jsonResponse(200, { status: "verified", session: "s", token: "vfy_throw", expires_at: nowSec() + 120 }) }),
  });
  try {
    env.window.Verity.render("#captcha", {
      sitekey: "pub_test",
      apiBase: API,
      callback: () => {
        throw new Error("host bug");
      },
    });
    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_throw");
    const root = env.root();
    assert.equal(root.dataset.state, "success");
    assert.equal(env.debug.length, 1);
    assert.match(env.debug[0], /callback error/);
  } finally {
    env.cleanup();
  }
});

test("token expiry fires expired() once but keeps the token until reset(); challenge timer stops on success", async () => {
  const expired = [];
  let creates = 0;
  const env = setup({
    handler: router({
      onChallenge: () => {
        creates++;
        if (creates === 1) {
          return jsonResponse(200, { status: "verified", session: "s", token: "vfy_short", expires_at: Date.now() / 1000 + 0.25, expires_in: 1 });
        }
        return jsonResponse(200, { status: "challenge", session: "s", challenge: arithmeticChallenge({ expires_at: Date.now() / 1000 + 0.6, expires_in: 1 }) });
      },
      onVerify: () => jsonResponse(200, { status: "verified", token: "vfy_long", expires_at: nowSec() + 120 }),
    }),
  });
  try {
    const w = env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API, expired: () => expired.push(1) });
    const root = env.root();
    await waitFor(() => w.getResponse() === "vfy_short");
    await sleep(450);
    assert.deepEqual(expired, [1], "token expiry fired expired() once");
    assert.equal(w.getResponse(), "vfy_short", "token kept after expiry until reset()");
    await sleep(250);
    assert.deepEqual(expired, [1], "expired() not repeated");

    // reset clears token and the timer, starts a new challenge
    const p = w.reset();
    assert.equal(w.getResponse(), null);
    await p;
    await waitFor(() => root.dataset.state === "challenge");
    setInput(env.window, root.querySelector("input.v-input"), "75");
    root.querySelector("[data-act=verify]").click();
    await waitFor(() => w.getResponse() === "vfy_long");
    // the challenge countdown (0.3s) must not fire expired after success
    await sleep(500);
    assert.deepEqual(expired, [1]);
    assert.equal(root.dataset.state, "success");
  } finally {
    env.cleanup();
  }
});

test("default apiBase comes from page location when no apiBase option or script src", async () => {
  const env = setup({
    handler: async (call) => {
      if (call.method === "GET") return jsonResponse(200, siteConfig());
      if (call.method === "POST" && call.url.endsWith("/api/v1/challenges")) {
        return jsonResponse(200, { status: "challenge", session: "s", challenge: arithmeticChallenge() });
      }
      return jsonResponse(404, {});
    },
  });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test" });
    await waitFor(() => env.root().dataset.state === "challenge");
    const urls = env.calls.map((c) => c.url);
    assert.ok(urls.includes("https://page.test/api/v1/sites/pub_test/config"));
    assert.ok(urls.includes("https://page.test/api/v1/challenges"));
  } finally {
    env.cleanup();
  }
});

test("apiBase with trailing slash or /api/v1 suffix is normalized; config is cached per apiBase+sitekey", async () => {
  let configGets = 0;
  const env = setup({
    handler: async (call) => {
      if (call.method === "GET") {
        configGets++;
        return jsonResponse(200, siteConfig());
      }
      if (call.method === "POST" && call.url === `${API}/api/v1/challenges`) {
        return jsonResponse(200, { status: "verified", session: "s", token: "vfy_cache", expires_at: nowSec() + 120 });
      }
      return jsonResponse(404, {});
    },
  });
  try {
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API + "/" });
    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_cache");
    assert.equal(configGets, 1);
    env.window.Verity.render("#captcha", { sitekey: "pub_test", apiBase: API + "/api/v1" });
    await waitFor(() => env.window.Verity.getResponse("#captcha") === "vfy_cache");
    assert.equal(configGets, 1, "config cached in module memory");
    assert.ok(env.calls.every((c) => c.url.startsWith(API + "/api/v1/")));
  } finally {
    env.cleanup();
  }
});

test("dist artifacts: widget.js banner + gzip budget, widget.css generated defaults", () => {
  const jsPath = fileURLToPath(new URL("../dist/widget.js", import.meta.url));
  const cssPath = fileURLToPath(new URL("../dist/widget.css", import.meta.url));
  const js = readFileSync(jsPath, "utf8");
  const css = readFileSync(cssPath, "utf8");
  assert.match(js, /^\/\*! Verity widget v1\.0\.0 \| MIT License \*\//);
  assert.ok(js.includes("1.0.0"));
  const gz = gzipSync(Buffer.from(js)).length;
  assert.ok(gz < 35 * 1024, "gzip " + gz);
  assert.match(css, /\.verity-host\s*\{/);
  assert.match(css, /--v-primary:\s*#4f46e5/);
  assert.match(css, /--v-radius:\s*12px/);
  assert.match(css, /\.verity-host\.verity-size-compact\s*\{\s*max-width:\s*320px/);
  // balanced braces = valid basic CSS
  assert.equal((css.match(/\{/g) || []).length, (css.match(/\}/g) || []).length);
});
