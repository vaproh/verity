// Console appearance: System/Light/Dark mode, accent scheme + optional custom
// hex, interface density and motion preference.
// Persisted in localStorage ("verity.theme", "verity.accent", "verity.accent_custom",
// "verity.density", "verity.motion"); applies data-* attributes on <html> so CSS
// custom properties switch.

import { validateHexColor } from "./format";
import { h } from "./ui";

export type ThemeMode = "system" | "light" | "dark";
export type AccentScheme = "indigo" | "emerald" | "rose" | "slate";
export type Density = "comfortable" | "compact";
export type MotionPref = "full" | "reduce";

export const THEME_KEY = "verity.theme";
export const ACCENT_KEY = "verity.accent";
export const ACCENT_CUSTOM_KEY = "verity.accent_custom";
export const DENSITY_KEY = "verity.density";
export const MOTION_KEY = "verity.motion";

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

export const DENSITIES: { id: Density; label: string }[] = [
  { id: "comfortable", label: "Comfortable" },
  { id: "compact", label: "Compact" },
];

interface ThemeState {
  mode: ThemeMode;
  accent: AccentScheme;
  customAccent: string | null;
  density: Density;
  motion: MotionPref;
}

const state: ThemeState = { mode: "system", accent: "indigo", customAccent: null, density: "comfortable", motion: "full" };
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

function readRaw(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeStored(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // storage can be unavailable (private mode); the theme still applies in memory
  }
}

function removeStored(key: string): void {
  try {
    window.localStorage.removeItem(key);
  } catch {
    // ignore
  }
}

function prefersDark(): boolean {
  return typeof window.matchMedia === "function" && window.matchMedia("(prefers-color-scheme: dark)").matches;
}

function systemReducedMotion(): boolean {
  return typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

export function resolveTheme(mode: ThemeMode = state.mode): "light" | "dark" {
  return mode === "system" ? (prefersDark() ? "dark" : "light") : mode;
}

/** True when animations should run (not disabled by system or user preference). */
export function animationsEnabled(): boolean {
  return document.documentElement.dataset.animations !== "off";
}

// ---- Custom accent colour maths ---------------------------------------------

type RGB = [number, number, number];

function hexToRgb(hex: string): RGB | null {
  const res = validateHexColor(hex);
  if (!res.ok) return null;
  const v = res.value;
  const full = v.length === 4 ? `#${v[1]}${v[1]}${v[2]}${v[2]}${v[3]}${v[3]}` : v;
  return [parseInt(full.slice(1, 3), 16), parseInt(full.slice(3, 5), 16), parseInt(full.slice(5, 7), 16)];
}

function clampByte(n: number): number {
  return Math.max(0, Math.min(255, Math.round(n)));
}

function rgbToHex([r, g, b]: RGB): string {
  return `#${[r, g, b].map((n) => clampByte(n).toString(16).padStart(2, "0")).join("")}`;
}

/** Mix `t` (0..1) of `to` into `from`. */
function mix(from: RGB, to: RGB, t: number): RGB {
  return [from[0] + (to[0] - from[0]) * t, from[1] + (to[1] - from[1]) * t, from[2] + (to[2] - from[2]) * t];
}

function luminance([r, g, b]: RGB): number {
  const lin = [r, g, b].map((c) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * lin[0]! + 0.7152 * lin[1]! + 0.0722 * lin[2]!;
}

function rgba([r, g, b]: RGB, alpha: number): string {
  return `rgba(${clampByte(r)}, ${clampByte(g)}, ${clampByte(b)}, ${alpha})`;
}

const BLACK: RGB = [0, 0, 0];
const WHITE: RGB = [255, 255, 255];
const DARK_BASE: RGB = [16, 17, 20];

const ACCENT_VARS = [
  "--accent",
  "--accent-2",
  "--accent-ink",
  "--accent-wash",
  "--accent-line",
  "--accent-border",
  "--accent-ring",
  "--accent-fill",
  "--accent-fill-hover",
  "--accent-bright",
  "--accent-glow",
];

function clearCustomVars(root: HTMLElement): void {
  for (const name of ACCENT_VARS) root.style.removeProperty(name);
}

function applyCustomVars(root: HTMLElement, hex: string, theme: "light" | "dark"): void {
  const rgb = hexToRgb(hex);
  if (!rgb) {
    clearCustomVars(root);
    return;
  }
  const vars: Record<string, string> = {};
  if (theme === "light") {
    // Darken very light picks so white button text keeps contrast.
    const base = luminance(rgb) > 0.42 ? mix(rgb, BLACK, 0.42) : rgb;
    const fill = base;
    vars["--accent"] = rgbToHex(base);
    vars["--accent-2"] = rgbToHex(mix(base, BLACK, 0.14));
    vars["--accent-ink"] = rgbToHex(luminance(base) > 0.18 ? mix(base, BLACK, 0.3) : mix(base, BLACK, 0.12));
    vars["--accent-wash"] = rgbToHex(mix(base, WHITE, 0.88));
    vars["--accent-line"] = rgbToHex(mix(base, WHITE, 0.66));
    vars["--accent-border"] = rgbToHex(mix(base, WHITE, 0.5));
    vars["--accent-ring"] = rgba(base, 0.22);
    vars["--accent-fill"] = rgbToHex(fill);
    vars["--accent-fill-hover"] = rgbToHex(mix(fill, BLACK, 0.1));
    vars["--accent-bright"] = rgbToHex(mix(base, WHITE, 0.34));
    vars["--accent-glow"] = rgba(base, 0.38);
  } else {
    // Lighten dark picks so accent text stays readable on dark surfaces.
    const base = mix(rgb, WHITE, 0.38);
    const fillRaw = luminance(rgb) > 0.16 ? mix(rgb, BLACK, Math.min(0.55, (luminance(rgb) - 0.1) * 1.1)) : rgb;
    const fill = luminance(fillRaw) > 0.18 ? mix(fillRaw, BLACK, 0.3) : fillRaw;
    vars["--accent"] = rgbToHex(base);
    vars["--accent-2"] = rgbToHex(mix(base, WHITE, 0.16));
    vars["--accent-ink"] = rgbToHex(mix(base, WHITE, 0.42));
    vars["--accent-wash"] = rgbToHex(mix(rgb, DARK_BASE, 0.78));
    vars["--accent-line"] = rgbToHex(mix(rgb, DARK_BASE, 0.55));
    vars["--accent-border"] = rgbToHex(mix(rgb, DARK_BASE, 0.42));
    vars["--accent-ring"] = rgba(rgb, 0.35);
    vars["--accent-fill"] = rgbToHex(fill);
    vars["--accent-fill-hover"] = rgbToHex(mix(fill, WHITE, 0.1));
    vars["--accent-bright"] = rgbToHex(mix(base, WHITE, 0.22));
    vars["--accent-glow"] = rgba(rgb, 0.36);
  }
  for (const [name, value] of Object.entries(vars)) root.style.setProperty(name, value);
}

function apply(): void {
  const root = document.documentElement;
  const theme = resolveTheme();
  root.dataset.theme = theme;
  root.dataset.themeMode = state.mode;
  root.dataset.accent = state.accent;
  root.dataset.density = state.density;
  root.dataset.motion = state.motion;
  const reduce = state.motion === "reduce" || systemReducedMotion();
  root.dataset.animations = reduce ? "off" : "on";
  root.style.colorScheme = theme;
  clearCustomVars(root);
  if (state.customAccent) applyCustomVars(root, state.customAccent, theme);
  for (const fn of [...listeners]) fn();
}

export function initTheme(): void {
  state.mode = readStored(THEME_KEY, THEME_MODES.map((m) => m.id), "system") as ThemeMode;
  state.accent = readStored(ACCENT_KEY, ACCENT_SCHEMES.map((s) => s.id), "indigo") as AccentScheme;
  const customRaw = readRaw(ACCENT_CUSTOM_KEY);
  const customRes = customRaw ? validateHexColor(customRaw) : null;
  state.customAccent = customRes && customRes.ok ? customRes.value : null;
  state.density = readStored(DENSITY_KEY, DENSITIES.map((d) => d.id), "comfortable") as Density;
  state.motion = readStored(MOTION_KEY, ["full", "reduce"], "full") as MotionPref;
  if (!mediaBound && typeof window.matchMedia === "function") {
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = (): void => {
      if (state.mode === "system") apply();
    };
    if (typeof media.addEventListener === "function") media.addEventListener("change", onChange);
    else media.addListener?.(onChange);
    const motionMedia = window.matchMedia("(prefers-reduced-motion: reduce)");
    const onMotion = (): void => apply();
    if (typeof motionMedia.addEventListener === "function") motionMedia.addEventListener("change", onMotion);
    else motionMedia.addListener?.(onMotion);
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

export function getCustomAccent(): string | null {
  return state.customAccent;
}

export function getDensity(): Density {
  return state.density;
}

export function getMotionPref(): MotionPref {
  return state.motion;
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
  state.customAccent = null;
  removeStored(ACCENT_CUSTOM_KEY);
  apply();
}

/** Set a custom hex accent (stored as verity.accent_custom). Pass "" to clear. */
export function setCustomAccent(hex: string): boolean {
  const trimmed = hex.trim();
  if (!trimmed) {
    clearCustomAccent();
    return true;
  }
  const res = validateHexColor(trimmed);
  if (!res.ok) return false;
  state.customAccent = res.value;
  writeStored(ACCENT_CUSTOM_KEY, res.value);
  apply();
  return true;
}

export function clearCustomAccent(): void {
  state.customAccent = null;
  removeStored(ACCENT_CUSTOM_KEY);
  apply();
}

export function setDensity(density: Density): void {
  if (!DENSITIES.some((d) => d.id === density)) return;
  state.density = density;
  writeStored(DENSITY_KEY, density);
  apply();
}

export function setMotionPref(motion: MotionPref): void {
  if (motion !== "full" && motion !== "reduce") return;
  state.motion = motion;
  writeStored(MOTION_KEY, motion);
  apply();
}

export function subscribeTheme(fn: () => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

/** Theme mode, accent swatches, custom accent, density and motion controls, synced with global state. */
export function themeControls(): HTMLElement {
  const modeBtns = new Map<ThemeMode, HTMLButtonElement>();
  const swatchBtns = new Map<AccentScheme, HTMLButtonElement>();
  const densityBtns = new Map<Density, HTMLButtonElement>();
  const motionBtns = new Map<MotionPref, HTMLButtonElement>();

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

  const colorInput = h("input", {
    class: "theme-custom__input",
    attrs: { type: "color", value: state.customAccent ?? "#4f46e5", "aria-label": "Custom accent color", title: "Custom accent color", "data-custom-accent": "true" },
  });
  colorInput.addEventListener("input", () => setCustomAccent(colorInput.value));
  const resetCustom = h("button", {
    class: "theme-custom__reset",
    text: "Reset",
    attrs: { type: "button", "aria-label": "Reset custom accent", title: "Reset custom accent to the selected palette", "data-custom-accent-reset": "true" },
  });
  resetCustom.addEventListener("click", () => clearCustomAccent());
  const customRow = h("div", { class: "theme-custom" }, h("span", { class: "theme-controls__label", text: "Custom" }), colorInput, resetCustom);

  const densityGroup = h("div", { class: "theme-mode theme-density", attrs: { role: "group", "aria-label": "Interface density" } });
  for (const d of DENSITIES) {
    const btn = h("button", {
      class: "theme-mode__btn",
      text: d.label,
      attrs: { type: "button", "data-density-option": d.id, "aria-pressed": "false", title: `Use ${d.label.toLowerCase()} density` },
    });
    btn.addEventListener("click", () => setDensity(d.id));
    densityBtns.set(d.id, btn);
    densityGroup.append(btn);
  }

  const motionGroup = h("div", { class: "theme-mode theme-motion", attrs: { role: "group", "aria-label": "Motion" } });
  for (const m of [
    { id: "full" as const, label: "Animations" },
    { id: "reduce" as const, label: "Reduced" },
  ]) {
    const btn = h("button", {
      class: "theme-mode__btn",
      text: m.label,
      attrs: { type: "button", "data-motion-option": m.id, "aria-pressed": "false", title: m.id === "full" ? "Play interface animations" : "Disable interface animations" },
    });
    btn.addEventListener("click", () => setMotionPref(m.id));
    motionBtns.set(m.id, btn);
    motionGroup.append(btn);
  }

  const root = h(
    "div",
    { class: "theme-controls", attrs: { role: "group", "aria-label": "Appearance" } },
    h("div", { class: "theme-controls__row" }, h("span", { class: "theme-controls__label", text: "Theme" }), modeGroup),
    h("div", { class: "theme-controls__row" }, h("span", { class: "theme-controls__label", text: "Palette" }), swatches),
    customRow,
    h("div", { class: "theme-controls__row" }, h("span", { class: "theme-controls__label", text: "Density" }), densityGroup),
    h("div", { class: "theme-controls__row" }, h("span", { class: "theme-controls__label", text: "Motion" }), motionGroup),
  );

  let unsubscribe: (() => void) | null = null;
  const sync = (): void => {
    for (const [id, btn] of modeBtns) btn.setAttribute("aria-pressed", state.mode === id ? "true" : "false");
    for (const [id, btn] of swatchBtns) btn.setAttribute("aria-pressed", state.accent === id && !state.customAccent ? "true" : "false");
    for (const [id, btn] of densityBtns) btn.setAttribute("aria-pressed", state.density === id ? "true" : "false");
    for (const [id, btn] of motionBtns) btn.setAttribute("aria-pressed", state.motion === id ? "true" : "false");
    if (state.customAccent) {
      colorInput.value = state.customAccent;
      resetCustom.hidden = false;
      customRow.classList.add("has-custom");
    } else {
      resetCustom.hidden = true;
      customRow.classList.remove("has-custom");
    }
    if (!root.isConnected && unsubscribe) {
      unsubscribe();
      unsubscribe = null;
    }
  };
  sync();
  unsubscribe = subscribeTheme(sync);
  return root;
}
