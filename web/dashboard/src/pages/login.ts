// Sign-in screen: dark "instrument" brand panel + quiet form.

import { ApiError, api, errorMessage } from "../api";
import type { LoginConfig } from "../data";
import { brandMark, icon } from "../icons";
import { resolveTheme, subscribeTheme, themeControls } from "../theme";
import { callout, field, h, input, loadingBlock, setBusy, setFieldError } from "../ui";

export interface LoginOptions {
  /** Informational banner, e.g. after the session expired. */
  notice?: string;
  onSuccess: (username: string) => void;
}

const FEATURES: { icon: "shield" | "zap" | "lock"; title: string; text: string }[] = [
  { icon: "shield", title: "Deterministic risk, explained.", text: "Every decision lists the signals, weights and points behind it." },
  { icon: "zap", title: "Challenges that respect people.", text: "Passive approval first; image, text, audio or arithmetic only when needed." },
  { icon: "lock", title: "Yours to run.", text: "One binary, SQLite and your own keys. No third-party calls." },
];

interface VerityWidgetHandle {
  destroy?: () => void;
  reset?: () => Promise<void> | void;
}

interface VerityGlobal {
  render?: (target: Element | string, options: Record<string, unknown>) => VerityWidgetHandle | void;
  destroy?: (target: Element | string) => void;
}

function verityGlobal(): VerityGlobal | undefined {
  return (window as unknown as { Verity?: VerityGlobal }).Verity;
}

let widgetScriptPromise: Promise<void> | null = null;
let renderSeq = 0;

/** Loads /widget.js once, same-origin; failures reset the promise for retry. */
function loadWidgetScript(): Promise<void> {
  const ready = (): boolean => Boolean(verityGlobal()?.render);
  if (ready()) return Promise.resolve();
  if (widgetScriptPromise) return widgetScriptPromise;
  widgetScriptPromise = new Promise<void>((resolve, reject) => {
    const fail = (): void => {
      widgetScriptPromise = null;
      reject(new Error("Couldn’t load the Verity verification widget. Check your connection and try again."));
    };
    const existing = document.querySelector<HTMLScriptElement>("script[data-verity-widget]");
    if (existing) {
      existing.addEventListener("load", () => (ready() ? resolve() : fail()), { once: true });
      existing.addEventListener("error", fail, { once: true });
      return;
    }
    const script = document.createElement("script");
    script.src = `${location.origin}/widget.js`;
    script.async = true;
    script.dataset.verityWidget = "true";
    script.addEventListener("load", () => (ready() ? resolve() : fail()), { once: true });
    script.addEventListener("error", () => {
      script.remove();
      fail();
    }, { once: true });
    document.head.append(script);
  });
  return widgetScriptPromise;
}

function widgetErrorMessage(err: unknown): string {
  if (err && typeof err === "object" && "message" in err) {
    const msg = (err as { message?: unknown }).message;
    if (typeof msg === "string" && msg.trim()) return msg;
  }
  if (typeof err === "string" && err.trim()) return err;
  return "Verification failed. Try again.";
}

function brandPanel(): HTMLElement {
  const segments: [number, string][] = [
    [20, "var(--band-passive)"],
    [20, "var(--band-monitor)"],
    [30, "var(--band-challenge)"],
    [20, "var(--band-strong)"],
    [10, "var(--band-block)"],
  ];
  return h(
    "section",
    { class: "login__brand", attrs: { "aria-label": "About Verity" } },
    h(
      "div",
      { class: "login__brand-top" },
      h("div", { class: "login__wordmark" }, brandMark(30), h("span", { text: "Verity" }), h("span", { class: "brand-tag", text: "CONSOLE" }), h("span", { class: "brand-tag brand-tag--v3", text: "v3" })),
      h("span", { class: "login__edition", text: "Admin console" }),
    ),
    h(
      "div",
      { class: "login__brand-main" },
      h("div", { class: "overline", style: { color: "var(--accent-bright)" }, text: "Verification, measured" }),
      h("p", { class: "login__headline" }, "Verification, ", h("em", { text: "without the surveillance." })),
      h(
        "p",
        { class: "login__sub", text: "Verity decides who is human from signals the server can actually see — then steps aside. Self-hosted, explainable and quiet by design." },
      ),
      h(
        "ul",
        { class: "login__features" },
        FEATURES.map((f) =>
          h("li", { class: "login__feature" }, h("span", { class: "login__feature-icon" }, icon(f.icon, 15)), h("span", {}, h("strong", { text: f.title + " " }), f.text)),
        ),
      ),
    ),
    h(
      "div",
      { class: "login__specimen", attrs: { "aria-hidden": "true" } },
      h(
        "div",
        { class: "login__specimen-top" },
        h("span", { text: "Risk meter · score 14 / 100" }),
        h("span", { class: "login__specimen-verdict" }, icon("check", 13), "Passive approved"),
      ),
      h("div", { class: "login__meter" }, segments.map(([w, color]) => h("span", { style: { width: `${w}%`, background: color } }))),
      h("div", { class: "login__specimen-scale" }, h("span", { text: "0 · passive" }), h("span", { text: "thresholds 20 · 40 · 70 · 90" }), h("span", { text: "block · 100" })),
    ),
    h("div", { class: "login__brand-foot" }, h("span", { text: "Self-hosted CAPTCHA platform" }), h("span", { text: "One binary · zero callbacks" })),
  );
}

function renderLoginError(container: HTMLElement, opts: LoginOptions, message: string): void {
  const retry = h("button", { class: "btn btn-primary", attrs: { type: "button" } }, "Try again");
  retry.addEventListener("click", () => renderLogin(container, opts));
  container.replaceChildren(
    h(
      "div",
      { class: "boot-screen" },
      h(
        "div",
        { class: "boot-card", attrs: { role: "alert" } },
        brandMark(34),
        h("h1", { text: "The sign-in screen couldn’t load" }),
        h("p", { text: message }),
        h("p", { class: "small muted", text: "Check that the Verity server is running and that you are opening the console from the same origin." }),
        retry,
      ),
    ),
  );
}

function renderLoginForm(container: HTMLElement, opts: LoginOptions, config: LoginConfig, seq: number): void {
  const challengeRequired = config.challenge_required;
  if (challengeRequired && !config.sitekey) {
    renderLoginError(container, opts, "The sign-in challenge is not configured correctly. Try again.");
    return;
  }

  const alertSlot = h("div", { class: "login__alert" });
  const username = input({ id: "login-username", name: "username", autocomplete: "username", placeholder: "admin", attrs: { autocapitalize: "none", spellcheck: "false" }, required: true });
  const password = input({ id: "login-password", name: "password", type: "password", autocomplete: "current-password", placeholder: "Enter your password", required: true });
  username.value = "";
  const userField = field({ label: "Username", control: username });
  const passField = field({ label: "Password", control: password });
  const submit = h("button", { class: "btn btn-primary login__submit", attrs: { type: "submit" } }, "Sign in");

  let verityToken = "";
  let widgetHandle: VerityWidgetHandle | null = null;
  let unsubTheme: (() => void) | null = null;
  let destroyed = false;

  const widgetHost = h("div", { class: "login__verify-widget", id: "login-verity-widget" });
  const verifyAlert = h("div", { class: "login__verify-alert" });
  const verifyStatus = h("p", { class: "field__hint login__verify-status", id: "login-verify-status", attrs: { "aria-live": "polite" }, text: "Complete the verification to continue" });
  const verifyBlock = h(
    "div",
    { class: "login__verify", attrs: { role: "group", "aria-labelledby": "login-verify-label", "aria-describedby": "login-verify-status", tabindex: "-1" } },
    h("div", { class: "field__label", id: "login-verify-label", text: "Verity verification" }),
    widgetHost,
    verifyAlert,
    verifyStatus,
  );
  if (challengeRequired) {
    submit.disabled = true;
    submit.setAttribute("aria-describedby", "login-verify-status");
  }

  const updateVerificationUI = (hint?: string): void => {
    if (!challengeRequired) return;
    const verified = verityToken !== "";
    verifyStatus.textContent = hint ?? (verified ? "Verification complete. You can sign in." : "Complete the verification to continue");
    verifyStatus.classList.toggle("is-ok", verified && !hint);
    if (!submit.classList.contains("is-busy")) submit.disabled = !verified;
  };

  const clearToken = (hint?: string): void => {
    verityToken = "";
    updateVerificationUI(hint);
  };

  const replaceAlert = (message: string): void => {
    verifyAlert.replaceChildren(callout("danger", undefined, message));
  };

  const showWidgetError = (message: string, retryable: boolean): void => {
    verifyAlert.replaceChildren();
    if (!retryable) {
      replaceAlert(message);
      return;
    }
    const retry = h("button", { class: "btn btn-secondary btn-sm", attrs: { type: "button" }, text: "Retry verification" });
    retry.addEventListener("click", () => void mountWidget());
    verifyAlert.append(callout("danger", undefined, h("div", { class: "login__verify-error" }, h("span", { text: message }), retry)));
  };

  const mountWidget = async (): Promise<void> => {
    if (!challengeRequired || destroyed) return;
    if (!widgetHost.isConnected) return;
    verifyAlert.replaceChildren();
    clearToken();
    widgetHost.replaceChildren(h("p", { class: "field__hint", text: "Loading verification…" }));
    try {
      await loadWidgetScript();
    } catch (err) {
      if (destroyed || seq !== renderSeq || !widgetHost.isConnected) return;
      widgetHost.replaceChildren();
      showWidgetError(errorMessage(err), true);
      return;
    }
    if (destroyed || seq !== renderSeq || !widgetHost.isConnected) return;
    const Verity = verityGlobal();
    if (!Verity?.render) {
      widgetHost.replaceChildren();
      showWidgetError("Couldn’t load the Verity verification widget. Check your connection and try again.", true);
      return;
    }
    widgetHost.replaceChildren();
    try {
      if (widgetHandle?.destroy) widgetHandle.destroy();
      widgetHandle = null;
      const handle = Verity.render(widgetHost, {
        sitekey: config.sitekey,
        action: "admin_login",
        theme: resolveTheme(),
        callback(token: string) {
          if (destroyed) return;
          verityToken = typeof token === "string" ? token : "";
          verifyAlert.replaceChildren();
          updateVerificationUI();
        },
        expired() {
          if (destroyed) return;
          clearToken("Verification expired. Complete the verification to continue.");
        },
        error(err: unknown) {
          if (destroyed) return;
          clearToken();
          replaceAlert(widgetErrorMessage(err));
        },
      });
      widgetHandle = handle && typeof handle === "object" ? handle : null;
    } catch (err) {
      widgetHandle = null;
      showWidgetError(errorMessage(err), true);
    }
  };

  const resetChallenge = (hint?: string): void => {
    if (!challengeRequired) return;
    verityToken = "";
    verifyAlert.replaceChildren();
    updateVerificationUI(hint);
    if (widgetHandle?.reset) {
      try {
        const res = widgetHandle.reset();
        if (res && typeof (res as Promise<void>).catch === "function") void (res as Promise<void>).catch(() => void mountWidget());
      } catch {
        void mountWidget();
      }
    } else {
      void mountWidget();
    }
  };

  const teardown = (): void => {
    destroyed = true;
    if (unsubTheme) {
      unsubTheme();
      unsubTheme = null;
    }
    if (widgetHandle?.destroy) {
      try {
        widgetHandle.destroy();
      } catch {
        // teardown must never block sign-in
      }
    }
    widgetHandle = null;
  };

  const form = h("form", { attrs: { novalidate: "true" } }, userField, challengeRequired ? verifyBlock : null, passField, submit);

  const setAlert = (kind: "danger" | "info" | null, message?: string): void => {
    if (!kind || !message) {
      alertSlot.replaceChildren();
      return;
    }
    alertSlot.replaceChildren(callout(kind, undefined, message));
  };

  if (opts.notice) setAlert("info", opts.notice);

  const clearErrors = (): void => {
    setFieldError(userField, null);
    setFieldError(passField, null);
  };

  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (submit.classList.contains("is-busy")) return;
    clearErrors();
    const u = username.value.trim();
    const p = password.value;
    if (!u && !p) {
      setAlert("danger", "Enter your username and password.");
      setFieldError(userField, "Enter your username.");
      setFieldError(passField, "Enter your password.");
      username.focus();
      return;
    }
    if (!u) {
      setAlert("danger", "Enter your username.");
      setFieldError(userField, "Enter your username.");
      username.focus();
      return;
    }
    if (!p) {
      setAlert("danger", "Enter your password.");
      setFieldError(passField, "Enter your password.");
      password.focus();
      return;
    }
    if (challengeRequired && !verityToken) {
      setAlert("danger", "Complete the Verity verification to sign in.");
      verifyBlock.focus();
      return;
    }
    setAlert(null);
    setBusy(submit, true);
    try {
      const res = await api.login(u, p, challengeRequired ? verityToken : undefined);
      teardown();
      opts.onSuccess(res.username || u);
    } catch (err) {
      setBusy(submit, false);
      let msg: string;
      const challengeFailed = err instanceof ApiError && (err.code === "challenge_required" || err.code === "invalid_challenge");
      if (err instanceof ApiError && err.status === 401) {
        msg = challengeRequired
          ? "Incorrect username or password. Complete a new verification and try again."
          : "Incorrect username or password. Check both and try again.";
      } else if (err instanceof ApiError && err.status === 429) msg = errorMessage(err);
      else if (err instanceof ApiError && err.status === 0) msg = errorMessage(err);
      else msg = errorMessage(err) || "Sign-in failed. Try again.";
      setAlert("danger", msg);
      if (err instanceof ApiError && err.status === 401) {
        password.setAttribute("aria-invalid", "true");
        username.setAttribute("aria-invalid", "true");
      }
      if (challengeRequired && (err instanceof ApiError && err.status === 401 || challengeFailed)) {
        resetChallenge();
      } else {
        updateVerificationUI();
      }
      if (challengeFailed) {
        verifyBlock.focus();
      } else {
        password.focus();
        password.select();
      }
    }
  });

  username.addEventListener("input", () => {
    if (username.getAttribute("aria-invalid") === "true") {
      username.removeAttribute("aria-invalid");
      setFieldError(userField, null);
    }
  });
  password.addEventListener("input", () => {
    if (password.getAttribute("aria-invalid") === "true") {
      password.removeAttribute("aria-invalid");
      setFieldError(passField, null);
    }
  });

  const formSide = h(
    "main",
    { class: "login__form-side", id: "main" },
    h(
      "div",
      { class: "login__form" },
      h("div", { class: "login__mobile-brand" }, brandMark(28), h("span", { text: "Verity" })),
      h("div", { class: "login__theme" }, themeControls()),
      h(
        "div",
        { class: "login__form-head" },
        h("div", { class: "overline", text: "Admin sign in" }),
        h("h1", { class: "page-title", text: "Sign in to the console" }),
        h("p", { class: "lede", text: "Use the administrator credentials configured for this Verity instance." }),
      ),
      alertSlot,
      form,
      h(
        "div",
        { class: "login__foot" },
        icon("shield", 16),
        h("span", { text: "Sessions end after 30 minutes of inactivity or 12 hours, and when you sign out. The CSRF token stays in this tab’s memory — never in storage." }),
      ),
    ),
  );

  container.replaceChildren(h("div", { class: "login" }, brandPanel(), formSide));
  requestAnimationFrame(() => username.focus());
  if (challengeRequired) {
    unsubTheme = subscribeTheme(() => {
      if (destroyed || seq !== renderSeq || !challengeRequired) return;
      if (!widgetHost.isConnected) {
        if (unsubTheme) unsubTheme();
        unsubTheme = null;
        return;
      }
      // Re-render the widget for the new light/dark theme; the old token is discarded.
      void mountWidget();
    });
    void mountWidget();
  }
}

export function renderLogin(container: HTMLElement, opts: LoginOptions): void {
  const seq = ++renderSeq;
  container.replaceChildren(h("div", { class: "boot-screen" }, loadingBlock("Loading sign-in…")));
  void api
    .loginConfig()
    .then((config) => {
      if (seq !== renderSeq) return;
      renderLoginForm(container, opts, config, seq);
    })
    .catch((err) => {
      if (seq !== renderSeq) return;
      renderLoginError(container, opts, errorMessage(err));
    });
}
