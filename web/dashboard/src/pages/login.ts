// Sign-in screen: dark "instrument" brand panel + quiet form.

import { ApiError, api, errorMessage } from "../api";
import { brandMark, icon } from "../icons";
import { themeControls } from "../theme";
import { callout, field, h, input, setBusy, setFieldError } from "../ui";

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
      h("div", { class: "login__wordmark" }, brandMark(30), h("span", { text: "Verity" }), h("span", { class: "brand-tag", text: "CONSOLE" })),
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

export function renderLogin(container: HTMLElement, opts: LoginOptions): void {
  const alertSlot = h("div", { class: "login__alert" });
  const username = input({ id: "login-username", name: "username", autocomplete: "username", placeholder: "admin", attrs: { autocapitalize: "none", spellcheck: "false" }, required: true });
  const password = input({ id: "login-password", name: "password", type: "password", autocomplete: "current-password", placeholder: "Enter your password", required: true });
  username.value = "";
  const userField = field({ label: "Username", control: username });
  const passField = field({ label: "Password", control: password });
  const submit = h("button", { class: "btn btn-primary login__submit", attrs: { type: "submit" } }, "Sign in");
  const form = h("form", { attrs: { novalidate: "true" } }, userField, passField, submit);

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
    setAlert(null);
    setBusy(submit, true);
    try {
      const res = await api.login(u, p);
      opts.onSuccess(res.username || u);
    } catch (err) {
      setBusy(submit, false);
      let msg: string;
      if (err instanceof ApiError && err.status === 401) msg = "Incorrect username or password. Check both and try again.";
      else if (err instanceof ApiError && err.status === 429) msg = errorMessage(err);
      else if (err instanceof ApiError && err.status === 0) msg = errorMessage(err);
      else msg = errorMessage(err) || "Sign-in failed. Try again.";
      setAlert("danger", msg);
      if (err instanceof ApiError && err.status === 401) {
        password.setAttribute("aria-invalid", "true");
        username.setAttribute("aria-invalid", "true");
      }
      password.focus();
      password.select();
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
        h("span", { text: "Sessions last 12 hours and end when you sign out. The CSRF token stays in this tab’s memory — never in storage." }),
      ),
    ),
  );

  container.replaceChildren(h("div", { class: "login" }, brandPanel(), formSide));
  requestAnimationFrame(() => username.focus());
}
