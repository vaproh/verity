// Console appearance: System/Light/Dark mode + accent scheme.
// Persisted in localStorage ("verity.theme", "verity.accent"); applies
// data-theme / data-accent on <html> so CSS custom properties switch.

import { h } from "./ui";

export type ThemeMode = "system" | "light" | "dark";
export type AccentScheme = "indigo" | "emerald" | "rose" | "slate";

export const THEME_KEY = "verity.theme";
export const ACCENT_KEY = "verity.accent";

export const THEME_MODES: { id: ThemeMode; label: string }[] = [
  { id: "system", label: "System" },
  { id: "light", label: "Light" },
  { id: "dark", label: "Dark" },
];

export const ACCENT_SCHEMES: { id: AccentScheme; label: string }[] = [
  { id: "indigo", label: "Ultramarine" },
  { id: "emerald", label: "Emerald" },
  { id: "rose", label: "Rose" },
  { id: "slate", label: "Slate" },
];

interface ThemeState {
  mode: ThemeMode;
  accent: AccentScheme;
}

const state: ThemeState = { mode: "system", accent: "indigo" };
const listeners = new Set<() => void>();
let mediaBound = false;

function readStored(key: string, allowed: readonly string[], fallback: string): string {
  try {
    const value = window.localStorage.getItem(key);
    return value && allowed.includes(value) ? value : fallback;
  } catch {
    return fallback;
  }
}

function writeStored(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // storage can be unavailable (private mode); the theme still applies in memory
  }
}

function prefersDark(): boolean {
  return typeof window.matchMedia === "function" && window.matchMedia("(prefers-color-scheme: dark)").matches;
}

export function resolveTheme(mode: ThemeMode = state.mode): "light" | "dark" {
  return mode === "system" ? (prefersDark() ? "dark" : "light") : mode;
}

function apply(): void {
  const root = document.documentElement;
  const theme = resolveTheme();
  root.dataset.theme = theme;
  root.dataset.themeMode = state.mode;
  root.dataset.accent = state.accent;
  root.style.colorScheme = theme;
  for (const fn of [...listeners]) fn();
}

export function initTheme(): void {
  state.mode = readStored(THEME_KEY, THEME_MODES.map((m) => m.id), "system") as ThemeMode;
  state.accent = readStored(ACCENT_KEY, ACCENT_SCHEMES.map((s) => s.id), "indigo") as AccentScheme;
  if (!mediaBound && typeof window.matchMedia === "function") {
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = (): void => {
      if (state.mode === "system") apply();
    };
    if (typeof media.addEventListener === "function") media.addEventListener("change", onChange);
    else media.addListener?.(onChange);
    mediaBound = true;
  }
  apply();
}

export function getThemeMode(): ThemeMode {
  return state.mode;
}

export function getAccent(): AccentScheme {
  return state.accent;
}

export function setThemeMode(mode: ThemeMode): void {
  if (!THEME_MODES.some((m) => m.id === mode)) return;
  state.mode = mode;
  writeStored(THEME_KEY, mode);
  apply();
}

export function setAccent(accent: AccentScheme): void {
  if (!ACCENT_SCHEMES.some((s) => s.id === accent)) return;
  state.accent = accent;
  writeStored(ACCENT_KEY, accent);
  apply();
}

export function subscribeTheme(fn: () => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

/** Compact theme mode + color scheme controls, synced with global state. */
export function themeControls(): HTMLElement {
  const modeBtns = new Map<ThemeMode, HTMLButtonElement>();
  const swatchBtns = new Map<AccentScheme, HTMLButtonElement>();

  const modeGroup = h("div", { class: "theme-mode", attrs: { role: "group", "aria-label": "Theme mode" } });
  for (const m of THEME_MODES) {
    const btn = h("button", {
      class: "theme-mode__btn",
      text: m.label,
      attrs: {
        type: "button",
        "data-theme-mode": m.id,
        "aria-pressed": "false",
        title: m.id === "system" ? "Follow the system theme" : `Use the ${m.label.toLowerCase()} theme`,
      },
    });
    btn.addEventListener("click", () => setThemeMode(m.id));
    modeBtns.set(m.id, btn);
    modeGroup.append(btn);
  }

  const swatches = h("div", { class: "theme-swatches", attrs: { role: "group", "aria-label": "Color scheme" } });
  for (const s of ACCENT_SCHEMES) {
    const btn = h(
      "button",
      {
        class: "theme-swatch",
        attrs: { type: "button", "data-accent-option": s.id, "aria-pressed": "false", "aria-label": s.label, title: s.label },
      },
      h("span", { class: "theme-swatch__dot", attrs: { "aria-hidden": "true" } }),
    );
    btn.addEventListener("click", () => setAccent(s.id));
    swatchBtns.set(s.id, btn);
    swatches.append(btn);
  }

  const root = h(
    "div",
    { class: "theme-controls", attrs: { role: "group", "aria-label": "Appearance" } },
    h("div", { class: "theme-controls__row" }, h("span", { class: "theme-controls__label", text: "Theme" }), modeGroup),
    h("div", { class: "theme-controls__row" }, h("span", { class: "theme-controls__label", text: "Palette" }), swatches),
  );

  let unsubscribe: (() => void) | null = null;
  const sync = (): void => {
    for (const [id, btn] of modeBtns) btn.setAttribute("aria-pressed", state.mode === id ? "true" : "false");
    for (const [id, btn] of swatchBtns) btn.setAttribute("aria-pressed", state.accent === id ? "true" : "false");
    if (!root.isConnected && unsubscribe) {
      unsubscribe();
      unsubscribe = null;
    }
  };
  sync();
  unsubscribe = subscribeTheme(sync);
  return root;
}
