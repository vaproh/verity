import {
  API_DEFAULT_COLORS,
  BASE_CSS,
  ColorKey,
  DEFAULT_RADIUS,
  THEME,
} from "./styles";
import {
  LocaleCode,
  StringKey,
  isLocaleCode,
  resolveLocale,
  translate,
} from "./i18n";
import { POW_WORKER_SRC, PqParams, PqUnavailableError, normalizePqParams, resolvePqWasmUrl, solvePq } from "./pow";
import { BehaviorTracker, collectFingerprint, createBehaviorTracker } from "./fingerprint";

export interface VerityOptions {
  sitekey: string;
  action?: string;
  theme?: "auto" | "light" | "dark";
  size?: "compact" | "normal" | "expanded";
  /** checkbox (default): click "I'm not a bot", challenge opens in a popup; inline: auto-start and render inline. */
  verificationMode?: "checkbox" | "inline";
  colors?: Partial<Record<ColorKey, string>>;
  /** Convenience alias for colors.primary when primary is not set. */
  accent?: string;
  /** Corner shape preset; explicit radius still wins. */
  shape?: "rounded" | "square" | "pill";
  /** Vertical spacing density. */
  density?: "compact" | "comfortable" | "spacious";
  /** Corner used by floating trigger. */
  position?: "bottom-right" | "bottom-left" | "top-right" | "top-left";
  /** inline (default): card in place; floating: corner button that opens the card/popup. */
  trigger?: "inline" | "floating";
  radius?: number | string;
  font?: string;
  logo?: string;
  background?: string;
  branding?: boolean;
  locale?: string;
  apiBase?: string;
  preferredType?: string;
  reducedMotion?: boolean;
  /** Disable the success check animation (server widget.success_animation also controls it). */
  successAnimation?: boolean;
  /** Render the verified state only; never fetch config or create a challenge. */
  preview?: boolean;
  callback?: (token: string) => void;
  expired?: () => void;
  error?: (err: { code: string; message: string }) => void;
}

export interface VerityInstance {
  el: HTMLElement;
  reset(): Promise<void>;
  execute(): Promise<void>;
  destroy(): void;
  getResponse(): string | null;
}

type ThemeMode = "auto" | "light" | "dark";
type SizeMode = "compact" | "normal" | "expanded";
type VerificationMode = "checkbox" | "inline";
type ShapeMode = "rounded" | "square" | "pill";
type DensityMode = "compact" | "comfortable" | "spacious";
type PositionMode = "bottom-right" | "bottom-left" | "top-right" | "top-left";
type TriggerMode = "inline" | "floating";
type UiState = "loading" | "idle" | "challenge" | "success" | "expired" | "exhausted" | "error";
type RetryAction = "create" | "verify";
type PqOutcome = { ok: true; answer: string } | { ok: false; reason: "cancelled" | "unavailable" | "failed" };
type CogFamily = "hidden_clicks" | "path_trace" | "rotate_match" | "click_order" | "dot_count" | "block_fit" | "slider_fit" | "sequence_recall";
type CogKind = "points" | "point" | "rotate" | "order" | "count" | "choose" | "slider" | "sequence";
type CogPoint = [number, number];
interface CogStep {
  family: CogFamily;
  kind: CogKind;
  prompt: string;
  image: string;
  reference?: string;
  options?: string[];
  piece?: string;
  piece_width?: number;
  piece_height?: number;
  grid_rows?: number;
  grid_cols?: number;
  sequence_length?: number;
  duration_ms?: number;
  width: number;
  height: number;
}
type CogStepAnswer = { points: CogPoint[] } | { angle: number } | { count: number } | { choice: number } | { x: number } | { sequence: number[] };

interface ServerConfig {
  widget?: Record<string, unknown>;
  challenges?: Record<string, unknown>;
  storage_tag?: string;
}

interface Challenge {
  id: string;
  type: string;
  payload: Record<string, any>;
  max_attempts: number;
  attempts_left: number;
}

interface Resolved {
  theme: ThemeMode;
  size: SizeMode;
  verification: VerificationMode;
  shape: ShapeMode;
  density: DensityMode;
  position: PositionMode;
  trigger: TriggerMode;
  branding: boolean;
  locale: LocaleCode;
  logo: string;
  font: string;
  radius: string;
  background: string;
  reducedMotion: boolean;
  successAnimation: boolean;
  audioAvailable: boolean;
  audioAlternative: boolean;
}

interface ErrorInfo {
  code: string;
  message: string;
  retryAction: RetryAction;
}

const THEMES: readonly ThemeMode[] = ["auto", "light", "dark"];
const SIZES: readonly SizeMode[] = ["compact", "normal", "expanded"];
const VERIFICATION_MODES: readonly VerificationMode[] = ["checkbox", "inline"];
const SHAPES: readonly ShapeMode[] = ["rounded", "square", "pill"];
const DENSITIES: readonly DensityMode[] = ["compact", "comfortable", "spacious"];
const POSITIONS: readonly PositionMode[] = ["bottom-right", "bottom-left", "top-right", "top-left"];
const TRIGGERS: readonly TriggerMode[] = ["inline", "floating"];
const COLOR_KEYS: readonly ColorKey[] = ["primary", "background", "text", "border", "muted", "success", "error"];
const SURFACE_KEYS: readonly ColorKey[] = ["background", "text", "border", "muted"];

const instances = new WeakMap<Element, Widget>();
const configCache = new Map<string, ServerConfig>();
const configInflight = new Map<string, Promise<ServerConfig | null>>();

/** API base captured from this script's URL at load time; falls back to the page origin. */
/** performance.now() when this script was evaluated; basis for browser.init_ms. */
const WIDGET_LOADED_AT = typeof performance !== "undefined" && performance.now ? performance.now() : 0;

const SCRIPT_URL = (() => {
  try {
    let src = "";
    const cs = typeof document !== "undefined" ? (document.currentScript as HTMLScriptElement | null) : null;
    if (cs && cs.src) src = cs.src;
    else if (typeof document !== "undefined" && typeof document.querySelectorAll === "function") {
      const scripts = document.querySelectorAll('script[src*="widget.js"]');
      const last = scripts[scripts.length - 1] as HTMLScriptElement | undefined;
      if (last && last.src) src = last.src;
    }
    if (src) return new URL(src, location.href).href;
  } catch {
    /* ignore */
  }
  return "";
})();

const SCRIPT_BASE = (() => {
  try {
    if (SCRIPT_URL) {
      const u = new URL(SCRIPT_URL);
      // A script served under /v/<alias>/widget.js implies that alias as the
      // API base; root /widget.js keeps the origin.
      const m = u.pathname.match(/^\/v\/([a-z0-9]+)\/(?:api\/v1\/)?widget\.js$/);
      if (m) return u.origin + "/v/" + m[1];
      return u.origin;
    }
  } catch {
    /* ignore */
  }
  try {
    return location.origin && location.origin !== "null" ? location.origin : "";
  } catch {
    return "";
  }
})();

const MARK_SVG =
  '<svg class="v-mark" viewBox="0 0 28 28" aria-hidden="true" focusable="false"><rect x="1" y="1" width="26" height="26" rx="8" fill="var(--p)"/><path d="M8.2 14.6l3.8 3.8 7.8-8.8" fill="none" stroke="var(--on-m)" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/></svg>';
const CHECK_SMALL =
  '<span class="v-title-check" aria-hidden="true"><svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" focusable="false"><path d="M3 8.5l3.2 3.2L13 4.5"/></svg></span>';
const CHECK_BIG =
  '<svg class="v-checkmark" viewBox="0 0 52 52" aria-hidden="true" focusable="false"><circle cx="26" cy="26" r="23" fill="none" stroke="var(--bd)" stroke-width="3"/><circle class="v-c" cx="26" cy="26" r="23" fill="none" stroke="var(--ok)" stroke-width="3" stroke-linecap="round" transform="rotate(-90 26 26)"/><path class="v-k" d="M16 27l7 7 13-15" fill="none" stroke="var(--ok)" stroke-width="3.4" stroke-linecap="round" stroke-linejoin="round"/></svg>';
const TICK_SVG =
  '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M3 8.5l3.2 3.2L13 4.5"/></svg>';
const ICON_REFRESH =
  '<svg class="v-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/></svg>';
const ICON_SOUND =
  '<svg class="v-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M4 9v6h4l5 4V5L8 9H4z"/><path d="M16.5 8.5a5 5 0 0 1 0 7"/><path d="M19 6a8.5 8.5 0 0 1 0 12"/></svg>';
const ICON_PLAY =
  '<svg class="v-icon" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" focusable="false"><path d="M8 5.5v13l11-6.5-11-6.5z"/></svg>';
const SPIN_SMALL = '<span class="v-spin-sm" aria-hidden="true"></span>';

function esc(v: unknown): string {
  return String(v)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function oneOf<T extends string>(v: unknown, list: readonly T[]): T | undefined {
  return typeof v === "string" && (list as readonly string[]).includes(v) ? (v as T) : undefined;
}

function validColor(v: unknown): string {
  if (typeof v !== "string") return "";
  const s = v.trim();
  return /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.test(s) ? s : "";
}

function sanitizeColors(v: unknown): Partial<Record<ColorKey, string>> {
  const out: Partial<Record<ColorKey, string>> = {};
  if (!v || typeof v !== "object") return out;
  for (const k of COLOR_KEYS) {
    const c = validColor((v as Record<string, unknown>)[k]);
    if (c) out[k] = c;
  }
  return out;
}

function luminance(hex: string): number {
  let h = hex.replace("#", "");
  if (h.length === 3) h = h[0] + h[0] + h[1] + h[1] + h[2] + h[2];
  const rgb = [0, 2, 4].map((i) => parseInt(h.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4)));
  return 0.2126 * rgb[0] + 0.7152 * rgb[1] + 0.0722 * rgb[2];
}

function contrast(a: number, b: number): number {
  const hi = Math.max(a, b);
  const lo = Math.min(a, b);
  return (hi + 0.05) / (lo + 0.05);
}

/** Pick white or black button text, whichever has more contrast with the primary color. */
function onPrimary(hex: string): string {
  const l = luminance(validColor(hex) || THEME.light.primary);
  return contrast(l, 1) >= contrast(l, 0) ? "#ffffff" : "#000000";
}

/** Brand mark check: white when it reaches 3:1 (non-text contrast), otherwise black. */
function onMark(hex: string): string {
  const l = luminance(validColor(hex) || THEME.light.primary);
  return contrast(l, 1) >= 3 ? "#ffffff" : "#000000";
}

function normalizeRadius(v: unknown): string {
  if (typeof v === "number") {
    if (!isFinite(v) || v < 0) return "";
    return Math.min(999, v) + "px";
  }
  if (typeof v === "string") {
    const s = v.trim();
    if (/^(0|\d+(\.\d+)?(px|rem|em|%))$/.test(s)) return s;
  }
  return "";
}

function validFont(v: unknown): string {
  if (typeof v !== "string") return "";
  const s = v.trim();
  if (!s || s.length > 200) return "";
  return /^[A-Za-z0-9 _,"'\-.,]+$/.test(s) ? s : "";
}

function validBackground(v: unknown): string {
  if (typeof v !== "string") return "";
  const s = v.trim();
  if (!s || s.length > 240 || /[\r\n;{}<>]/.test(s)) return "";
  if (/url\s*\(|expression\s*\(|javascript:/i.test(s)) return "";
  return s;
}

/** Logo URLs: http(s) or a single-leading-slash absolute path. */
function validLogo(v: unknown): string {
  if (typeof v !== "string") return "";
  const s = v.trim();
  if (!s) return "";
  if (/^https?:\/\//i.test(s)) {
    try {
      const u = new URL(s);
      return u.hostname ? s : "";
    } catch {
      return "";
    }
  }
  if (s.charAt(0) === "/" && s.charAt(1) !== "/" && s.charAt(1) !== "\\") return s;
  return "";
}

/**
 * Media URLs from challenge payloads: base64 data URLs (never SVG, never
 * HTML), http(s), or root-relative paths (prefixed with apiBase).
 */
function safeMediaUrl(v: unknown, kind: "image" | "audio", apiRoot: string): string {
  if (typeof v !== "string") return "";
  const s = v.trim();
  if (!s) return "";
  const lower = s.toLowerCase();
  if (kind === "image" && /^data:image\/(png|jpeg|jpg|webp|gif);base64,/.test(lower)) return s;
  if (kind === "audio" && /^data:audio\/(wav|wave|x-wav|ogg|mpeg|mp3);base64,/.test(lower)) return s;
  if (/^https?:\/\//i.test(s)) return s;
  if (s.charAt(0) === "/" && s.charAt(1) !== "/") return apiRoot + s;
  return "";
}

function normalizeBase(base: unknown): string {
  let s = typeof base === "string" && base.trim() ? base.trim() : SCRIPT_BASE;
  s = s.replace(/\/+$/, "");
  s = s.replace(/\/api\/v1$/, "");
  return s;
}

function parseRetryAfter(header: string | null | undefined): number {
  if (!header) return 0;
  const s = String(header).trim();
  let sec = NaN;
  if (/^\d+$/.test(s)) sec = parseInt(s, 10);
  else {
    const when = Date.parse(s);
    if (!isNaN(when)) sec = Math.ceil((when - Date.now()) / 1000);
  }
  if (!isFinite(sec) || sec <= 0) return 0;
  return Math.min(60, Math.ceil(sec));
}

function fmtTime(ms: number): string {
  const total = Math.max(0, Math.ceil(ms / 1000));
  return Math.floor(total / 60) + ":" + String(total % 60).padStart(2, "0");
}

function prettyExpr(s: string): string {
  return s.replace(/\s*\*\s*/g, " × ").replace(/\s+-\s+/g, " − ");
}

function toPosInt(v: unknown): number {
  const n = Math.floor(Number(v));
  return isFinite(n) && n > 0 && n < 10000 ? n : 0;
}

function wait(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

interface TicketPayload {
  ticket: string;
  salt: string;
  m_kib: number;
  time: number;
  threads: number;
}

function parseTicketPayload(data: any): TicketPayload | null {
  try {
    if (!data || typeof data !== "object") return null;
    const t = data.ticket;
    if (!t || typeof t !== "object") return null;
    if (typeof t.ticket !== "string") return null;
    const ticket = t.ticket;
    if (!ticket.trim() || ticket.length > 4096) return null;
    if (t.algorithm !== "argon2id-memory-bound-v1") return null;
    const pq = normalizePqParams(t.salt, t.m_kib, t.time, t.threads);
    if (!pq) return null;
    return { ticket, ...pq };
  } catch {
    return null;
  }
}

function validClientId(v: unknown): string {
  if (typeof v !== "string") return "";
  const s = v.trim();
  return s && s.length <= 256 ? s : "";
}

function storageKey(siteKey: string, tag: string): string {
  return tag ? tag + ".client." + siteKey : "verity.client." + siteKey;
}

function getSiteConfig(apiRoot: string, sitekey: string): Promise<ServerConfig | null> {
  const key = apiRoot + "|" + sitekey;
  const cached = configCache.get(key);
  if (cached) return Promise.resolve(cached);
  let p = configInflight.get(key);
  if (!p) {
    p = (async () => {
      try {
        const res = await fetch(apiRoot + "/api/v1/sites/" + encodeURIComponent(sitekey) + "/config", {
          method: "GET",
          credentials: "omit",
          mode: "cors",
          headers: { Accept: "application/json" },
        });
        if (!res || !res.ok) return null;
        const data = await res.json();
        if (!data || typeof data !== "object") return null;
        configCache.set(key, data as ServerConfig);
        return data as ServerConfig;
      } catch {
        return null;
      } finally {
        configInflight.delete(key);
      }
    })();
    configInflight.set(key, p);
  }
  return p;
}

class Widget implements VerityInstance {
  el: HTMLElement;
  private shadow: ShadowRoot;
  private styleEl: HTMLStyleElement;
  private root: HTMLElement;
  private live: HTMLElement;
  private opts: VerityOptions;
  private sitekey: string;
  private action: string;
  private apiRoot: string;
  private lang: LocaleCode = "en";
  private resolved!: Resolved;
  private serverConfig: ServerConfig | null = null;
  private configLoaded = false;
  private serverColors: Partial<Record<ColorKey, string>> = {};
  private mq: MediaQueryList | null = null;
  private mqHandler: (() => void) | null = null;
  private addedClasses: string[] = [];
  private prevStyles: Record<string, { value: string; priority: string }> = {};
  private hadStyleAttr = false;

  private state: UiState = "loading";
  private session: string | null = null;
  private clientId: string | null = null;
  private challenge: Challenge | null = null;
  private token: string | null = null;
  private tokenExpiresAt = 0;
  private notifiedToken: string | null = null;
  private lastAnswer: unknown = undefined;
  private selected: string[] = [];
  private verifying = false;
  private inFlight = false;
  private inlineError = "";
  private errorInfo: ErrorInfo | null = null;
  private retryUntil = 0;
  private challengeExpiresAt = 0;
  private expiredFired = false;
  private gen = 0;
  private abort: AbortController | null = null;
  private tickId: number | null = null;
  private tokenTimer: number | null = null;
  private worker: Worker | null = null;
  private workerUrl: string | null = null;
  private floatOpen = false;
  private closing = false;
  private destroyed = false;
  private behavior: BehaviorTracker | null = null;
  private audioEl: HTMLAudioElement | null = null;
  private audioPlaying = false;
  private audioPlayed = false;
  private audioFailed = false;
  private hadFocusForVerify = false;
  private cogIndex = 0;
  private cogAnswers: CogStepAnswer[] = [];
  private cogPoints: CogPoint[] = [];
  private cogAngle = 0;
  private cogChoice = -1;
  private cogSlider = 0;
  private cogSeq: number[] = [];
  private cogSeqUntil = 0;
  private seqTimer: number | null = null;

  constructor(host: HTMLElement, options: VerityOptions) {
    this.el = host;
    this.opts = options;
    this.sitekey = String(options.sitekey);
    this.action = typeof options.action === "string" && /^[A-Za-z0-9_.:-]{1,64}$/.test(options.action) ? options.action : "default";
    this.apiRoot = normalizeBase(options.apiBase);

    // The shadow root survives destroy() on the same element; reuse it when re-rendering.
    this.shadow = host.shadowRoot || host.attachShadow({ mode: "open" });
    this.shadow.innerHTML =
      '<style></style><div class="v-root" role="group" tabindex="-1"></div><div class="v-live" role="status" aria-live="polite" aria-atomic="true"></div>';
    this.styleEl = this.shadow.querySelector("style") as HTMLStyleElement;
    this.root = this.shadow.querySelector(".v-root") as HTMLElement;
    this.live = this.shadow.querySelector(".v-live") as HTMLElement;

    this.hadStyleAttr = host.hasAttribute("style");
    for (const c of ["verity-widget", "verity-host"]) this.addHostClass(c);
    this.applyExplicitHostVars();

    try {
      if (typeof window.matchMedia === "function") {
        this.mq = window.matchMedia("(prefers-color-scheme: dark)");
        this.mqHandler = () => {
          if (!this.destroyed && this.resolved.theme === "auto") this.updateVisuals();
        };
        if (this.mq.addEventListener) this.mq.addEventListener("change", this.mqHandler);
        else if (typeof (this.mq as any).addListener === "function") (this.mq as any).addListener(this.mqHandler);
      }
    } catch {
      this.mq = null;
    }

    this.resolved = this.computeResolved();
    try {
      this.behavior = createBehaviorTracker();
    } catch {
      this.behavior = null;
    }
    this.root.addEventListener("click", this.guard((ev) => this.onClick(ev)));
    this.root.addEventListener("keydown", this.guard((ev) => this.onKeyDown(ev)));
    this.root.addEventListener("input", this.guard((ev) => this.onInput(ev)));

    this.render();
    try {
      Object.defineProperty(host, "__verity", { value: this, configurable: true, writable: true, enumerable: false });
    } catch {
      /* ignore */
    }
    if (options.preview === true) {
      this.enterPreview();
    } else {
      void this.runSafely(() => this.bootstrap());
    }
  }

  // ---------- public API ----------

  reset(): Promise<void> {
    if (this.destroyed) return Promise.resolve();
    if (this.opts.preview === true) {
      this.enterPreview();
      return Promise.resolve();
    }
    return this.runSafely(() => {
      if (this.destroyed) return;
      this.clearToken();
      this.notifiedToken = null;
      this.expiredFired = false;
      if (this.resolved.verification === "inline") return this.loadChallenge({});
      this.enterIdle();
    });
  }

  execute(): Promise<void> {
    if (this.destroyed || this.opts.preview === true || this.token || this.challenge || this.inFlight) return Promise.resolve();
    this.expiredFired = false;
    if (this.state === "idle") {
      // Programmatic execute() starts the same flow as clicking the checkbox.
      return this.runSafely(() => this.loadChallenge({}));
    }
    return this.runSafely(() => this.loadChallenge({}));
  }

  getResponse(): string | null {
    return this.token;
  }

  destroy(): void {
    if (this.destroyed) return;
    this.destroyed = true;
    this.gen++;
    this.abort?.abort();
    this.abort = null;
    this.stopTick();
    this.clearSeqTimer();
    this.clearTokenTimer();
    this.terminateWorker();
    try {
      this.behavior?.destroy();
    } catch {
      /* ignore */
    }
    this.behavior = null;
    if (this.mq && this.mqHandler) {
      try {
        if (this.mq.removeEventListener) this.mq.removeEventListener("change", this.mqHandler);
        else if (typeof (this.mq as any).removeListener === "function") (this.mq as any).removeListener(this.mqHandler);
      } catch {
        /* ignore */
      }
    }
    this.mq = null;
    this.mqHandler = null;
    this.audioEl = null;
    this.challenge = null;
    this.token = null;
    this.session = null;
    try {
      this.shadow.innerHTML = "";
    } catch {
      /* ignore */
    }
    for (const c of this.addedClasses) this.el.classList.remove(c);
    this.addedClasses = [];
    for (const name of Object.keys(this.prevStyles)) {
      const prev = this.prevStyles[name];
      if (prev.value) this.el.style.setProperty(name, prev.value, prev.priority);
      else this.el.style.removeProperty(name);
    }
    this.prevStyles = {};
    if (!this.hadStyleAttr && this.el.getAttribute("style") === "") this.el.removeAttribute("style");
    try {
      delete (this.el as any).__verity;
    } catch {
      /* ignore */
    }
    if (instances.get(this.el) === this) instances.delete(this.el);
  }

  // ---------- config, theme, host styling ----------

  private t(key: StringKey, vars?: Record<string, string | number>): string {
    return translate(this.lang, key, vars);
  }

  private computeResolved(): Resolved {
    const w: Record<string, unknown> = this.serverConfig && this.serverConfig.widget && typeof this.serverConfig.widget === "object" ? this.serverConfig.widget : {};
    const ch: Record<string, unknown> = this.serverConfig && this.serverConfig.challenges && typeof this.serverConfig.challenges === "object" ? this.serverConfig.challenges : {};
    const o = this.opts;
    const theme = oneOf(o.theme, THEMES) ?? oneOf(w.theme, THEMES) ?? "auto";
    const size = oneOf(o.size, SIZES) ?? oneOf(w.size, SIZES) ?? "normal";
    const verification =
      oneOf(o.verificationMode, VERIFICATION_MODES) ?? oneOf(w.verification_mode, VERIFICATION_MODES) ?? "checkbox";
    const shape = oneOf(o.shape, SHAPES) ?? oneOf(w.shape, SHAPES) ?? "rounded";
    const density = oneOf(o.density, DENSITIES) ?? oneOf(w.density, DENSITIES) ?? "comfortable";
    const position = oneOf(o.position, POSITIONS) ?? oneOf(w.position, POSITIONS) ?? "bottom-right";
    const trigger = oneOf(o.trigger, TRIGGERS) ?? oneOf(w.trigger, TRIGGERS) ?? "inline";
    const branding = typeof o.branding === "boolean" ? o.branding : typeof w.branding === "boolean" ? w.branding : true;
    const localeRaw = typeof o.locale === "string" && o.locale ? o.locale : typeof w.locale === "string" && w.locale ? w.locale : "auto";
    const locale = resolveLocale(localeRaw);
    const logo = validLogo(o.logo !== undefined ? o.logo : w.logo);
    const font = validFont(o.font !== undefined ? o.font : w.font);
    const radius = normalizeRadius(o.radius !== undefined ? o.radius : w.radius);
    const background = validBackground(o.background !== undefined ? o.background : w.background);
    this.serverColors = sanitizeColors(w.colors);
    const serverAccent = validColor(w.accent);
    if (serverAccent && (!this.serverColors.primary || this.serverColors.primary.toLowerCase() === API_DEFAULT_COLORS.primary.toLowerCase())) {
      this.serverColors.primary = serverAccent;
    }
    const audioAvailable = typeof ch.audio_available === "boolean" ? ch.audio_available : true;
    const audioAlternative = typeof ch.audio_alternative === "boolean" ? ch.audio_alternative : true;
    this.lang = locale;
    return {
      theme,
      size,
      verification,
      shape,
      density,
      position,
      trigger,
      branding,
      locale,
      logo,
      font,
      radius,
      background,
      reducedMotion: o.reducedMotion === true,
      successAnimation: typeof o.successAnimation === "boolean" ? o.successAnimation : typeof w.success_animation === "boolean" ? w.success_animation : true,
      audioAvailable,
      audioAlternative,
    };
  }

  private effectiveTheme(): "light" | "dark" {
    if (this.resolved.theme === "dark") return "dark";
    if (this.resolved.theme === "light") return "light";
    return this.mq && this.mq.matches ? "dark" : "light";
  }

  /**
   * Server colors become a :host rule inside the shadow style, so a page CSS
   * custom property on the host element overrides them (outer context beats
   * :host), and explicit render() options applied inline on the host beat both.
   */
  private serverOverrideCss(): string {
    const cfg = this.serverConfig;
    const w = (cfg && cfg.widget && typeof cfg.widget === "object" ? cfg.widget : {}) as Record<string, unknown>;
    const sc = this.serverColors;
    const mode = this.effectiveTheme();
    const decls: string[] = [];
    const surfaceCustom = SURFACE_KEYS.some((k) => sc[k] && sc[k]!.toLowerCase() !== API_DEFAULT_COLORS[k].toLowerCase());
    if (sc.primary) {
      decls.push("--v-primary:" + sc.primary, "--v-on-primary:" + onPrimary(sc.primary), "--v-on-mark:" + onMark(sc.primary));
    }
    if (sc.success) decls.push("--v-success:" + sc.success);
    if (sc.error) decls.push("--v-error:" + sc.error);
    // Light palette from the server only applies in dark mode when the site customized it.
    if (mode === "light" || surfaceCustom) {
      for (const k of SURFACE_KEYS) if (sc[k]) decls.push("--v-" + k + ":" + sc[k]);
    }
    const bg = validBackground(w.background);
    if (bg) decls.push("--v-card-background:" + bg);
    const font = validFont(w.font);
    if (font) decls.push("--v-font:" + font);
    const radius = normalizeRadius(w.radius);
    // A non-rounded shape supplies its own radius preset unless render/page CSS sets --v-radius.
    if (radius && this.resolved.shape === "rounded") decls.push("--v-radius:" + radius);
    return decls.length ? ":host{" + decls.join(";") + "}" : "";
  }

  private addHostClass(c: string): void {
    if (!this.el.classList.contains(c)) {
      this.el.classList.add(c);
      this.addedClasses.push(c);
    }
  }

  private updateVisuals(): void {
    const r = this.resolved;
    for (const c of ["verity-size-compact", "verity-size-normal", "verity-size-expanded"]) {
      if (this.addedClasses.indexOf(c) >= 0) {
        this.el.classList.remove(c);
        this.addedClasses = this.addedClasses.filter((x) => x !== c);
      }
    }
    this.addHostClass("verity-size-" + r.size);
    this.root.dataset.size = r.size;
    this.root.dataset.theme = this.effectiveTheme();
    this.root.dataset.shape = r.shape;
    this.root.dataset.density = r.density;
    this.root.dataset.position = r.position;
    this.root.dataset.trigger = r.trigger;
    this.root.dataset.float = r.trigger === "floating" ? (this.floatOpen ? "open" : "closed") : "inline";
    this.root.dataset.successAnim = r.successAnimation ? "true" : "false";
    this.root.dataset.reduced = r.reducedMotion ? "true" : "false";
    this.root.lang = r.locale;
    this.root.setAttribute("aria-label", this.t("groupLabel"));
    this.styleEl.textContent = BASE_CSS + this.serverOverrideCss();
  }

  private setHostVar(name: string, value: string | null): void {
    if (!(name in this.prevStyles)) {
      this.prevStyles[name] = { value: this.el.style.getPropertyValue(name), priority: this.el.style.getPropertyPriority(name) };
    }
    if (value === null || value === "") this.el.style.removeProperty(name);
    else this.el.style.setProperty(name, value);
  }

  private applyExplicitHostVars(): void {
    const o = this.opts;
    const colors = o.colors && typeof o.colors === "object" ? sanitizeColors(o.colors) : {};
    if (!colors.primary && typeof o.accent === "string") {
      const accent = validColor(o.accent);
      if (accent) colors.primary = accent;
    }
    for (const k of COLOR_KEYS) if (colors[k]) this.setHostVar("--v-" + k, colors[k]!);
    if (colors.primary) {
      this.setHostVar("--v-on-primary", onPrimary(colors.primary));
      this.setHostVar("--v-on-mark", onMark(colors.primary));
    }
    if (o.radius !== undefined && o.radius !== null) {
      const r = normalizeRadius(o.radius);
      if (r) this.setHostVar("--v-radius", r);
    }
    if (typeof o.font === "string" && o.font.trim()) {
      const f = validFont(o.font);
      if (f) this.setHostVar("--v-font", f);
    }
    if (typeof o.background === "string" && o.background.trim()) {
      const b = validBackground(o.background);
      if (b) this.setHostVar("--v-card-background", b);
    }
  }

  private async ensureConfig(gen: number): Promise<void> {
    if (this.configLoaded) return;
    let cfg: ServerConfig | null = null;
    try {
      cfg = await getSiteConfig(this.apiRoot, this.sitekey);
    } catch {
      cfg = null;
    }
    if (this.destroyed) return;
    this.serverConfig = cfg || null;
    this.configLoaded = true;
    this.resolved = this.computeResolved();
    if (gen === this.gen && this.state === "loading") this.render();
  }

  private api(): string {
    return this.apiRoot + "/api/v1";
  }

  // ---------- client identity ----------

  private storageTag(): string {
    const cfg = this.serverConfig;
    const t = cfg && typeof cfg.storage_tag === "string" ? cfg.storage_tag.trim() : "";
    return /^[A-Za-z0-9_-]{1,64}$/.test(t) ? t : "";
  }

  private clientStorageKey(): string {
    return storageKey(this.sitekey, this.storageTag());
  }

  private readStoredClientId(): string {
    if (this.clientId) return this.clientId;
    try {
      const s = typeof localStorage !== "undefined" ? localStorage : null;
      const v = s ? s.getItem(this.clientStorageKey()) : null;
      if (typeof v === "string" && v) {
        this.clientId = v;
        return v;
      }
    } catch {
      /* storage unavailable */
    }
    return "";
  }

  private saveClientId(raw: unknown): void {
    const id = validClientId(raw);
    if (!id) return;
    this.clientId = id;
    try {
      const s = typeof localStorage !== "undefined" ? localStorage : null;
      if (s) s.setItem(this.clientStorageKey(), id);
    } catch {
      /* storage unavailable */
    }
  }

  // ---------- memory-bound proof of work (Argon2id wasm) ----------

  private wasmUrl(): string {
    return resolvePqWasmUrl(SCRIPT_URL, this.apiRoot);
  }

  /** Worker wrapper around widget-pq.wasm; returns null if a Worker cannot be created so the caller can use the main thread. */
  private solveInWorker(
    params: PqParams,
    wasmUrl: string,
    cancelled: () => boolean,
    signal: AbortSignal
  ): Promise<PqOutcome | null> {
    let worker: Worker | null = null;
    let url = "";
    try {
      if (typeof Worker === "undefined" || typeof Blob === "undefined" || typeof URL === "undefined" || typeof URL.createObjectURL !== "function") {
        return Promise.resolve(null);
      }
      const blob = new Blob([POW_WORKER_SRC], { type: "text/javascript" });
      url = URL.createObjectURL(blob);
      this.workerUrl = url;
      worker = new Worker(url);
      this.worker = worker;
    } catch {
      if (this.workerUrl === url) this.workerUrl = null;
      this.revokeWorkerUrl(url);
      return Promise.resolve(null);
    }
    const w = worker;
    return new Promise<PqOutcome | null>((resolve) => {
      let done = false;
      const finish = (val: PqOutcome | null) => {
        if (done) return;
        done = true;
        try {
          signal.removeEventListener("abort", onAbort);
        } catch {
          /* ignore */
        }
        try {
          w.onmessage = null;
          w.onerror = null;
          w.terminate();
        } catch {
          /* ignore */
        }
        if (this.worker === w) this.worker = null;
        if (this.workerUrl === url) {
          this.workerUrl = null;
          this.revokeWorkerUrl(url);
        }
        resolve(val);
      };
      const onAbort = () => finish({ ok: false, reason: "cancelled" });
      if (cancelled()) {
        finish({ ok: false, reason: "cancelled" });
        return;
      }
      try {
        signal.addEventListener("abort", onAbort);
      } catch {
        /* ignore */
      }
      w.onmessage = (ev: MessageEvent) => {
        try {
          if (cancelled()) {
            finish({ ok: false, reason: "cancelled" });
            return;
          }
          const d = ev.data || {};
          if (typeof d.answer === "string" && /^\d+$/.test(d.answer)) finish({ ok: true, answer: d.answer });
          else if (d.error === "unavailable") finish({ ok: false, reason: "unavailable" });
          else finish(null);
        } catch {
          finish(null);
        }
      };
      w.onerror = () => finish(null);
      try {
        w.postMessage({ wasmUrl, password: params.password, salt: params.salt, m_kib: params.m_kib, time: params.time, threads: params.threads });
      } catch {
        finish(null);
      }
    });
  }

  private async solvePQ(params: PqParams, gen: number, signal: AbortSignal): Promise<PqOutcome> {
    const cancelled = () => this.destroyed || gen !== this.gen || signal.aborted;
    if (typeof WebAssembly === "undefined" || typeof WebAssembly.compile !== "function") {
      return { ok: false, reason: "unavailable" };
    }
    const wasmUrl = this.wasmUrl();
    if (typeof Worker !== "undefined" && typeof Blob !== "undefined" && typeof URL !== "undefined" && typeof URL.createObjectURL === "function") {
      const outcome = await this.solveInWorker(params, wasmUrl, cancelled, signal);
      if (outcome !== null) return outcome;
      if (cancelled()) return { ok: false, reason: "cancelled" };
    }
    try {
      const answer = await solvePq(params, wasmUrl);
      if (cancelled()) return { ok: false, reason: "cancelled" };
      return { ok: true, answer };
    } catch (e) {
      if (e instanceof PqUnavailableError) return { ok: false, reason: "unavailable" };
      return { ok: false, reason: "failed" };
    }
  }

  // ---------- challenge lifecycle ----------

  /** Fetch site config first so the verification flow (checkbox vs inline) is known before any challenge request. */
  private async bootstrap(): Promise<void> {
    if (this.destroyed) return;
    const gen = this.gen;
    this.state = "loading";
    this.render();
    await this.ensureConfig(gen);
    if (this.destroyed || gen !== this.gen) return;
    this.resolved = this.computeResolved();
    if (this.resolved.verification === "inline") {
      await this.loadChallenge({});
      return;
    }
    this.enterIdle();
  }

  private enterIdle(focus = false): void {
    if (this.destroyed) return;
    const hadFocus = this.hasFocusWithin();
    this.gen++;
    this.abort?.abort();
    this.abort = null;
    this.stopTick();
    this.clearSeqTimer();
    this.terminateWorker();
    this.inFlight = false;
    this.verifying = false;
    this.closing = false;
    this.challenge = null;
    this.selected = [];
    this.lastAnswer = undefined;
    this.inlineError = "";
    this.errorInfo = null;
    this.retryUntil = 0;
    this.challengeExpiresAt = 0;
    this.audioPlaying = false;
    this.audioPlayed = false;
    this.audioFailed = false;
    this.state = "idle";
    this.render();
    if (focus || (hadFocus && this.state === "idle")) this.focusAction("[data-act=start]");
  }

  private async loadChallenge(opts: { preferredType?: string; resetSession?: boolean }): Promise<void> {
    if (this.destroyed) return;
    const gen = ++this.gen;
    this.abort?.abort();
    this.abort = null;
    this.stopTick();
    this.clearSeqTimer();
    this.terminateWorker();
    this.inFlight = true;
    this.verifying = false;
    this.challenge = null;
    this.lastAnswer = undefined;
    this.selected = [];
    this.inlineError = "";
    this.errorInfo = null;
    this.retryUntil = 0;
    this.challengeExpiresAt = 0;
    this.expiredFired = false;
    this.audioPlaying = false;
    this.audioPlayed = false;
    this.audioFailed = false;
    this.hadFocusForVerify = false;
    this.closing = false;
    if (opts.resetSession) this.session = null;
    this.state = "loading";
    this.render();
    try {
      await this.ensureConfig(gen);
      if (gen !== this.gen || this.destroyed) return;
      if (this.resolved.trigger === "floating") this.floatOpen = true;
      const ac = new AbortController();
      this.abort = ac;
      const pref = opts.preferredType !== undefined ? opts.preferredType : this.opts.preferredType;
      const body: Record<string, unknown> = {
        sitekey: this.sitekey,
        action: this.action,
        hostname: typeof location !== "undefined" ? location.hostname : "",
      };
      if (typeof pref === "string" && pref) body.preferred_type = pref;
      if (this.session) body.session = this.session;
      const initialClientId = this.readStoredClientId();
      if (initialClientId) body.client_id = initialClientId;
      try {
        body.fingerprint = collectFingerprint(this.behavior ? this.behavior.snapshot() : undefined);
      } catch {
        body.fingerprint = { v: 1 };
      }
      // Widget initialization time: from this script loading to the challenge
      // request (config fetch included), never the page's age. The server's
      // browser.init signal expects 1-5000 ms; 0 is treated as implausible.
      const initMs = WIDGET_LOADED_AT > 0 && typeof performance !== "undefined" && performance.now
        ? performance.now() - WIDGET_LOADED_AT
        : 1;
      body.browser = {
        js: true,
        webcrypto: !!(typeof crypto !== "undefined" && crypto && (crypto as any).subtle),
        worker: typeof Worker !== "undefined",
        init_ms: Math.min(5000, Math.max(1, Math.round(initMs))),
      };
      let res!: Response;
      let data: any = null;
      let errCode = "";
      let ticketAttempted = false;
      for (;;) {
        try {
          res = await fetch(this.api() + "/challenges", {
            method: "POST",
            headers: { "Content-Type": "application/json", Accept: "application/json" },
            body: JSON.stringify(body),
            credentials: "omit",
            signal: ac.signal,
          });
        } catch {
          if (gen !== this.gen || this.destroyed) return;
          this.inFlight = false;
          this.enterError("network_error", this.t("errNetwork"), "create", 0, true);
          return;
        }
        if (gen !== this.gen || this.destroyed) return;
        data = null;
        try {
          data = await res.json();
        } catch {
          data = null;
        }
        if (gen !== this.gen || this.destroyed) return;
        if (data && typeof data.session === "string" && data.session) {
          this.session = data.session;
          body.session = this.session;
        }
        errCode = data && data.error && typeof data.error.code === "string" ? data.error.code : "";
        if (res.status === 403 && errCode === "ticket_required" && !ticketAttempted) {
          ticketAttempted = true;
          this.saveClientId(data && data.client_id);
          const cid = this.readStoredClientId();
          if (cid) body.client_id = cid;
          const parsed = parseTicketPayload(data);
          if (!parsed) {
            this.inFlight = false;
            this.enterError("ticket_failed", this.t("errorGeneric"), "create", 0, true);
            return;
          }
          const outcome = await this.solvePQ(
            {
              password: "verity-ticket-v3:" + parsed.ticket,
              salt: parsed.salt,
              m_kib: parsed.m_kib,
              time: parsed.time,
              threads: parsed.threads,
            },
            gen,
            ac.signal
          );
          if (gen !== this.gen || this.destroyed || ac.signal.aborted) return;
          if (!outcome.ok) {
            if (outcome.reason === "cancelled") return;
            this.inFlight = false;
            if (outcome.reason === "unavailable") this.enterError("wasm_unavailable", this.t("errWasm"), "create", 0, true);
            else this.enterError("ticket_failed", this.t("errorGeneric"), "create", 0, true);
            return;
          }
          body.ticket = parsed.ticket;
          body.ticket_nonce = outcome.answer;
          const cid2 = this.readStoredClientId();
          if (cid2) body.client_id = cid2;
          continue;
        }
        break;
      }

      if (res.status === 429 || errCode === "rate_limited" || errCode === "risk_blocked") {
        const code = errCode || "rate_limited";
        const ra = parseRetryAfter(res.headers && res.headers.get ? res.headers.get("Retry-After") : null);
        this.inFlight = false;
        this.enterError(code, this.t(code === "risk_blocked" ? "errRisk" : "errRate"), "create", ra, true);
        return;
      }
      if (!res.ok || errCode) {
        const code = errCode || "http_" + res.status;
        const msg = code === "origin_not_allowed" ? this.t("errOrigin") : code === "invalid_sitekey" || code === "invalid_request" ? this.t("errInvalid") : this.t("errorGeneric");
        this.inFlight = false;
        this.enterError(code, msg, "create", 0, true);
        return;
      }
      if (data && data.status === "verified" && typeof data.token === "string") {
        this.inFlight = false;
        this.enterSuccess(data.token, Number(data.expires_at) || 0, Number(data.expires_in) || 0);
        return;
      }
      if (data && data.status === "challenge" && data.challenge && typeof data.challenge === "object") {
        this.inFlight = false;
        this.enterChallenge(data.challenge);
        return;
      }
      this.inFlight = false;
      this.enterError("invalid_response", this.t("errorGeneric"), "create", 0, true);
    } catch (e) {
      if (gen !== this.gen || this.destroyed) return;
      this.inFlight = false;
      this.enterError("internal_error", this.t("errorGeneric"), "create", 0, true);
    }
  }

  private normalizePayload(type: string, p: any): Record<string, any> | null {
    try {
      if (!p || typeof p !== "object") return null;
      if (type === "arithmetic") {
        if (typeof p.expression !== "string" && typeof p.expression !== "number") return null;
        const expression = String(p.expression);
        return expression ? { expression } : null;
      }
      if (type === "text") {
        const image = safeMediaUrl(p.image, "image", this.apiRoot);
        if (!image) return null;
        return { image, width: toPosInt(p.width), height: toPosInt(p.height), prompt: typeof p.prompt === "string" ? p.prompt : "" };
      }
      if (type === "audio") {
        const audio = safeMediaUrl(p.audio, "audio", this.apiRoot);
        if (!audio) return null;
        return { audio, prompt: typeof p.prompt === "string" ? p.prompt : "", language: typeof p.language === "string" ? p.language : "" };
      }
      if (type === "image") {
        if (!["select_category", "odd_one_out", "pairs"].includes(p.mode)) return null;
        if (!Array.isArray(p.tiles) || p.tiles.length === 0 || p.tiles.length > 36) return null;
        const tiles: { id: string; image: string }[] = [];
        for (const tl of p.tiles) {
          if (!tl || typeof tl !== "object") return null;
          const image = safeMediaUrl(tl.image, "image", this.apiRoot);
          if (typeof tl.id !== "string" || !tl.id || !image) return null;
          tiles.push({ id: tl.id, image });
        }
        const columns = Math.max(1, Math.min(6, Math.floor(Number(p.columns) || 3)));
        return {
          mode: p.mode,
          category: typeof p.category === "string" ? p.category : "",
          prompt: typeof p.prompt === "string" ? p.prompt : "",
          columns,
          tiles,
        };
      }
      if (type === "pow") {
        if (p.algorithm !== "argon2id-memory-bound-v1") return null;
        const challenge = typeof p.challenge === "string" ? p.challenge : "";
        const session = p.session !== undefined && p.session !== null ? String(p.session) : "";
        const expiresAt = Number(p.expires_at);
        const pq = normalizePqParams(p.salt, p.m_kib, p.time, p.threads);
        if (!challenge || !session || !isFinite(expiresAt) || !pq) return null;
        return {
          algorithm: "argon2id-memory-bound-v1",
          challenge,
          session,
          expires_at: expiresAt,
          difficulty: Number(p.difficulty) || 0,
          ...pq,
          password: "verity-pow-v3:" + challenge + ":" + session + ":" + expiresAt,
        };
      }
      if (type === "cognitive") {
        if (!Array.isArray(p.steps) || p.steps.length < 1 || p.steps.length > 3) return null;
        const steps: CogStep[] = [];
        for (const raw of p.steps) {
          if (!raw || typeof raw !== "object") return null;
          const s = raw as Record<string, any>;
          const family = s.family;
          if (
            family !== "hidden_clicks" &&
            family !== "path_trace" &&
            family !== "rotate_match" &&
            family !== "click_order" &&
            family !== "dot_count" &&
            family !== "block_fit" &&
            family !== "slider_fit" &&
            family !== "sequence_recall"
          ) {
            return null;
          }
          const kind: CogKind =
            family === "hidden_clicks"
              ? "points"
              : family === "path_trace"
              ? "point"
              : family === "rotate_match"
              ? "rotate"
              : family === "click_order"
              ? "order"
              : family === "dot_count"
              ? "count"
              : family === "slider_fit"
              ? "slider"
              : family === "sequence_recall"
              ? "sequence"
              : "choose";
          if (s.kind !== undefined && s.kind !== kind) return null;
          const image = safeMediaUrl(s.image, "image", this.apiRoot);
          if (!image) return null;
          const width = toPosInt(s.width);
          const height = toPosInt(s.height);
          if (!width || !height) return null;
          const prompt = typeof s.prompt === "string" ? s.prompt.slice(0, 300) : "";
          if (family === "rotate_match") {
            const reference = safeMediaUrl(s.reference, "image", this.apiRoot);
            if (!reference) return null;
            steps.push({ family, kind, prompt, image, reference, width, height });
          } else if (family === "block_fit") {
            if (!Array.isArray(s.options) || s.options.length < 1 || s.options.length > 6) return null;
            const options: string[] = [];
            for (const opt of s.options) {
              const url = safeMediaUrl(opt, "image", this.apiRoot);
              if (!url) return null;
              options.push(url);
            }
            steps.push({ family, kind, prompt, image, options, width, height });
          } else if (family === "slider_fit") {
            const piece = safeMediaUrl(s.piece, "image", this.apiRoot);
            if (!piece) return null;
            if (!Number.isInteger(Number(s.piece_width)) || !Number.isInteger(Number(s.piece_height))) return null;
            const pieceWidth = toPosInt(s.piece_width);
            const pieceHeight = toPosInt(s.piece_height);
            if (!pieceWidth || !pieceHeight || pieceWidth < 24 || pieceHeight < 24 || pieceWidth > width || pieceHeight > height) return null;
            steps.push({
              family,
              kind,
              prompt,
              image,
              piece,
              piece_width: pieceWidth,
              piece_height: pieceHeight,
              width,
              height,
            });
          } else if (family === "sequence_recall") {
            const rows = s.grid_rows;
            const cols = s.grid_cols;
            const seqLen = s.sequence_length;
            const dur = s.duration_ms;
            if (typeof rows !== "number" || !Number.isInteger(rows) || rows < 1 || rows > 8) return null;
            if (typeof cols !== "number" || !Number.isInteger(cols) || cols < 1 || cols > 8) return null;
            if (typeof seqLen !== "number" || !Number.isInteger(seqLen) || seqLen < 1 || seqLen > rows * cols) return null;
            if (typeof dur !== "number" || !Number.isInteger(dur) || dur < 0 || dur > 60000) return null;
            steps.push({
              family,
              kind,
              prompt,
              image,
              width,
              height,
              grid_rows: rows,
              grid_cols: cols,
              sequence_length: seqLen,
              duration_ms: dur,
            });
          } else {
            steps.push({ family, kind, prompt, image, width, height });
          }
        }
        return { steps };
      }
    } catch {
      return null;
    }
    return null;
  }

  private enterChallenge(raw: any): void {
    const type = typeof raw.type === "string" ? raw.type : "";
    const id = typeof raw.id === "string" ? raw.id : "";
    const known = ["arithmetic", "image", "text", "audio", "cognitive"];
    if (!id) {
      this.enterError("invalid_response", this.t("errorGeneric"), "create", 0, true);
      return;
    }
    if (type !== "pow" && !known.includes(type)) {
      this.enterError("unsupported_challenge", this.t("errorGeneric"), "create", 0, true);
      return;
    }
    const payload = this.normalizePayload(type, raw.payload);
    if (!payload) {
      this.enterError("invalid_challenge", this.t("errorGeneric"), "create", 0, true);
      return;
    }
    const maxAttempts = Math.max(1, Math.floor(Number(raw.max_attempts) || 3));
    this.challenge = { id, type, payload, max_attempts: maxAttempts, attempts_left: maxAttempts };
    this.inlineError = "";
    this.selected = [];
    this.cogIndex = 0;
    this.cogAnswers = [];
    this.cogPoints = [];
    this.cogAngle = 0;
    this.cogChoice = -1;
    this.cogSlider = 0;
    this.cogSeq = [];
    this.cogSeqUntil = 0;
    this.clearSeqTimer();
    this.verifying = false;
    this.hadFocusForVerify = false;
    this.audioPlaying = false;
    this.audioPlayed = false;
    this.audioFailed = false;
    this.expiredFired = false;
    const expSec = Number(raw.expires_at) || 0;
    const expIn = Number(raw.expires_in) || 0;
    this.challengeExpiresAt = expSec > 0 ? expSec * 1000 : Date.now() + (expIn > 0 ? expIn : 120) * 1000;
    this.state = "challenge";
    if (Date.now() >= this.challengeExpiresAt) {
      this.enterExpired();
      return;
    }
    const firstCog = this.cogStep();
    if (firstCog && firstCog.step.kind === "sequence") this.startSeqWatch(firstCog.step);
    this.render();
    this.startTick();
    if (type === "pow") {
      this.startPow();
    } else {
      this.focusChallenge();
    }
  }

  /** Shows the verified card without any network request (used by the dashboard live preview). */
  private enterPreview(): void {
    if (this.destroyed) return;
    this.token = null;
    this.state = "success";
    this.render();
  }

  private enterSuccess(token: string, expiresAtSec: number, expiresInSec?: number): void {
    if (this.destroyed) return;
    const hadFocus = this.hasFocusWithin() || this.hadFocusForVerify;
    this.hadFocusForVerify = false;
    this.gen++;
    this.abort?.abort();
    this.abort = null;
    this.stopTick();
    this.clearSeqTimer();
    this.terminateWorker();
    this.inFlight = false;
    this.verifying = false;
    this.challenge = null;
    this.lastAnswer = undefined;
    this.selected = [];
    this.errorInfo = null;
    this.retryUntil = 0;
    this.inlineError = "";
    this.token = token;
    this.tokenExpiresAt = expiresAtSec > 0 ? expiresAtSec * 1000 : expiresInSec && expiresInSec > 0 ? Date.now() + expiresInSec * 1000 : 0;
    this.state = "success";
    this.render();
    if (hadFocus) this.focusRoot();
    this.announce(this.t("success"));
    this.scheduleTokenExpiry();
    if (this.notifiedToken !== token) {
      this.notifiedToken = token;
      this.emit("callback", token);
    }
  }

  private enterExpired(): void {
    if (this.destroyed || this.state === "expired") return;
    const hadFocus = this.hasFocusWithin() || this.hadFocusForVerify;
    this.hadFocusForVerify = false;
    this.gen++;
    this.abort?.abort();
    this.abort = null;
    this.stopTick();
    this.clearSeqTimer();
    this.terminateWorker();
    this.challenge = null;
    this.verifying = false;
    this.inFlight = false;
    this.errorInfo = null;
    this.retryUntil = 0;
    this.selected = [];
    this.lastAnswer = undefined;
    const fire = !this.expiredFired;
    this.expiredFired = true;
    this.state = "expired";
    this.render();
    if (hadFocus) this.focusAction("[data-act=new]");
    this.announce(this.t("titleExpired"));
    if (fire) this.emit("expired");
  }

  private enterExhausted(): void {
    if (this.destroyed) return;
    const hadFocus = this.hasFocusWithin() || this.hadFocusForVerify;
    this.hadFocusForVerify = false;
    this.gen++;
    this.abort?.abort();
    this.abort = null;
    this.stopTick();
    this.clearSeqTimer();
    this.terminateWorker();
    this.challenge = null;
    this.verifying = false;
    this.inFlight = false;
    this.selected = [];
    this.lastAnswer = undefined;
    this.inlineError = "";
    this.state = "exhausted";
    this.render();
    if (hadFocus) this.focusAction("[data-act=new]");
    this.announce(this.t("tooMany"));
  }

  private enterError(code: string, message: string, retryAction: RetryAction, retryAfterSec: number, emitCb: boolean): void {
    if (this.destroyed) return;
    // Controls were disabled while verifying, which drops focus to <body>; remember it was inside.
    const hadFocus = this.hasFocusWithin() || (retryAction === "verify" && this.hadFocusForVerify);
    this.abort?.abort();
    this.abort = null;
    this.stopTick();
    this.clearSeqTimer();
    this.terminateWorker();
    this.verifying = false;
    this.closing = false;
    this.inFlight = false;
    this.errorInfo = { code, message, retryAction };
    this.retryUntil = retryAfterSec > 0 ? Date.now() + Math.min(60, retryAfterSec) * 1000 : 0;
    if (retryAction !== "verify") {
      this.challenge = null;
      this.selected = [];
      this.lastAnswer = undefined;
    }
    this.state = "error";
    this.render();
    if (this.retryUntil > Date.now() || this.challenge) this.startTick();
    this.announce(message);
    if (hadFocus) {
      const btn = this.root.querySelector<HTMLButtonElement>("[data-act=error-retry]");
      if (btn && !btn.disabled) this.focusEl(btn);
      else this.focusRoot();
    }
    if (emitCb) this.emit("error", { code, message });
  }

  // ---------- verification ----------

  private readAnswer(): unknown {
    const ch = this.challenge;
    if (!ch) return undefined;
    if (ch.type === "cognitive") {
      const info = this.cogStep();
      if (!info || info.index !== this.cogAnswers.length) return undefined;
      const last = this.cogStepAnswer(info.step);
      if (last === undefined) return undefined;
      return { steps: this.cogAnswers.concat([last]) };
    }
    if (ch.type === "image") {
      const mode = ch.payload.mode;
      const ok = mode === "odd_one_out" ? this.selected.length === 1 : mode === "pairs" ? this.selected.length === 2 : this.selected.length >= 1;
      return ok ? this.selected.slice() : undefined;
    }
    const inp = this.root.querySelector<HTMLInputElement>("input.v-input");
    const v = inp ? inp.value.trim() : "";
    return v ? v : undefined;
  }

  private onStartClick(): void {
    if (this.destroyed || this.inFlight || this.state !== "idle") return;
    this.expiredFired = false;
    void this.runSafely(() => this.loadChallenge({}));
  }

  private onFabClick(): void {
    if (this.destroyed || this.floatOpen || this.closing) return;
    this.floatOpen = true;
    this.render();
    const panel = this.root.querySelector<HTMLElement>(".v-float-panel");
    let target: HTMLElement | null = null;
    if (panel) {
      for (const sel of ['[data-act="start"]', "[data-act=cog-seq-replay]", ".v-cog-slider", "input.v-input", ".v-tile", ".v-cog-stage", ".v-cog-opt", '[data-act="error-retry"]']) {
        target = panel.querySelector<HTMLElement>(sel);
        if (target) break;
      }
    }
    if (target) this.focusEl(target);
    else this.focusRoot();
  }

  private animateClose(el: Element | null, done: () => void): void {
    const reduce =
      this.resolved.reducedMotion ||
      (typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
    const anyEl = el as any;
    if (reduce || !anyEl || typeof anyEl.animate !== "function") {
      done();
      return;
    }
    try {
      const anim = anyEl.animate(
        [
          { opacity: 1, transform: "scale(1)" },
          { opacity: 0, transform: "scale(0.96)" },
        ],
        { duration: 130, easing: "ease-in" }
      );
      let fired = false;
      const fin = () => {
        if (fired) return;
        fired = true;
        try {
          anim.onfinish = null;
          anim.oncancel = null;
        } catch {
          /* ignore */
        }
        done();
      };
      anim.onfinish = fin;
      anim.oncancel = fin;
      setTimeout(fin, 220);
    } catch {
      done();
    }
  }

  private onClosePopup(): void {
    if (this.state !== "challenge" || this.verifying || this.closing) return;
    const gen = this.gen;
    const dialog = this.root.querySelector(".v-dialog") || this.root.querySelector(".v-float-panel");
    this.closing = true;
    this.animateClose(dialog, () => {
      this.closing = false;
      if (this.destroyed || gen !== this.gen || this.state !== "challenge") return;
      this.enterIdle(true);
      this.announce(this.t("notRobot"));
    });
  }

  private onFloatClose(): void {
    if (this.verifying || this.closing) return;
    const gen = this.gen;
    const panel = this.root.querySelector(".v-float-panel");
    this.closing = true;
    this.animateClose(panel, () => {
      this.closing = false;
      if (this.destroyed) return;
      this.floatOpen = false;
      if (this.state === "challenge" && gen === this.gen) {
        this.enterIdle(false);
      } else {
        this.render();
      }
      this.focusAction("[data-act=fab]");
    });
  }

  private onVerifyClick(): void {
    if (this.verifying || !this.challenge || this.state !== "challenge") return;
    const ans = this.readAnswer();
    if (ans === undefined) return;
    this.startVerify(ans);
  }

  private startVerify(answer: unknown): void {
    if (!this.challenge || this.verifying) return;
    this.lastAnswer = answer;
    this.hadFocusForVerify = this.hasFocusWithin();
    this.verifying = true;
    this.clearInlineError();
    this.syncControls();
    this.announce(this.t("verifying"));
    void this.runSafely(() => this.postVerify(0));
  }

  private async postVerify(attempt: number): Promise<void> {
    const ch = this.challenge;
    if (!ch) return;
    const gen = this.gen;
    const session = this.session || "";
    const ac = new AbortController();
    this.abort?.abort();
    this.abort = ac;
    let res: Response;
    try {
      res = await fetch(this.api() + "/challenges/" + encodeURIComponent(ch.id) + "/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json", "X-Verity-Session": session },
        body: JSON.stringify({ answer: this.lastAnswer, session, client_id: this.readStoredClientId() || undefined }),
        credentials: "omit",
        signal: ac.signal,
      });
    } catch {
      if (gen !== this.gen || this.destroyed) return;
      this.enterError("network_error", this.t("errNetwork"), "verify", 0, true);
      return;
    }
    if (gen !== this.gen || this.destroyed) return;
    let data: any = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    if (gen !== this.gen || this.destroyed) return;
    const code: string = data && data.error && typeof data.error.code === "string" ? data.error.code : "";

    if (res.status === 200 && data && data.status === "verified" && typeof data.token === "string") {
      this.enterSuccess(data.token, Number(data.expires_at) || 0, Number(data.expires_in) || 0);
      return;
    }
    if (res.status === 200 && data && data.status === "failed") {
      this.verifying = false;
      const leftRaw = Number(data.attempts_left);
      const left = isFinite(leftRaw) ? Math.max(0, Math.floor(leftRaw)) : Math.max(0, ch.attempts_left - 1);
      ch.attempts_left = left;
      if (left <= 0) {
        this.enterExhausted();
        return;
      }
      this.syncControls();
      this.updateMeta();
      this.showInlineError(this.t("incorrect"), true);
      this.focusChallenge();
      return;
    }
    if (res.status === 410 && code === "challenge_expired") {
      this.enterExpired();
      return;
    }
    if (res.status === 410) {
      this.enterExhausted();
      return;
    }
    if (res.status === 409 && code === "already_verified") {
      void this.loadChallenge({});
      return;
    }
    if (res.status === 409 && code === "verification_in_progress") {
      if (attempt < 4) {
        await wait(500);
        if (gen !== this.gen || this.destroyed || !this.verifying) return;
        return this.postVerify(attempt + 1);
      }
      this.enterError("verification_in_progress", this.t("errorGeneric"), "verify", 0, true);
      return;
    }
    if (res.status === 403 && code === "session_mismatch") {
      this.session = null;
      void this.loadChallenge({ resetSession: true });
      return;
    }
    if (res.status === 429 || code === "rate_limited" || code === "risk_blocked") {
      const rl = code || "rate_limited";
      const ra = parseRetryAfter(res.headers && res.headers.get ? res.headers.get("Retry-After") : null);
      const keep = !!this.challenge && this.challengeExpiresAt > Date.now();
      this.enterError(rl, this.t(rl === "risk_blocked" ? "errRisk" : "errRate"), keep ? "verify" : "create", ra, true);
      return;
    }
    if (res.status === 404 || code === "not_found") {
      this.enterError("not_found", this.t("errInvalid"), "create", 0, true);
      return;
    }
    this.enterError(code || "http_" + res.status, this.t("errorGeneric"), "verify", 0, true);
  }

  private onErrorRetryClick(): void {
    if (this.state !== "error" || !this.errorInfo) return;
    if (Date.now() < this.retryUntil || this.inFlight) return;
    const info = this.errorInfo;
    void this.runSafely(async () => {
      if (info.retryAction === "verify" && this.challenge) {
        if (this.challengeExpiresAt && Date.now() >= this.challengeExpiresAt) {
          this.enterExpired();
          return;
        }
        this.errorInfo = null;
        this.retryUntil = 0;
        this.hadFocusForVerify = true;
        this.state = "challenge";
        this.verifying = true;
        this.render();
        this.startTick();
        this.syncControls();
        this.announce(this.t("verifying"));
        await this.postVerify(0);
      } else {
        await this.loadChallenge({ resetSession: info.code === "session_mismatch" });
      }
    });
  }

  private onRefreshClick(audio: boolean): void {
    if (this.verifying || !this.challenge || this.state !== "challenge") return;
    void this.runSafely(() => this.loadChallenge(audio ? { preferredType: "audio" } : {}));
  }

  private onNewChallengeClick(): void {
    if (this.inFlight) return;
    void this.runSafely(() => this.loadChallenge({}));
  }

  // ---------- proof of work ----------

  private startPow(): void {
    const ch = this.challenge;
    if (!ch) return;
    const p = ch.payload;
    const gen = this.gen;
    const ac = new AbortController();
    this.abort = ac;
    const params: PqParams = {
      password: String(p.password),
      salt: String(p.salt),
      m_kib: Number(p.m_kib),
      time: Number(p.time),
      threads: Number(p.threads),
    };
    void this.runSafely(async () => {
      const outcome = await this.solvePQ(params, gen, ac.signal);
      if (this.destroyed || gen !== this.gen) return;
      if (outcome.ok) {
        if (this.state !== "challenge" || !this.challenge || this.verifying) return;
        this.terminateWorker();
        this.startVerify(outcome.answer);
      } else if (outcome.reason === "unavailable") {
        this.challenge = null;
        this.enterError("wasm_unavailable", this.t("errWasm"), "create", 0, true);
      } else if (outcome.reason === "failed") {
        this.challenge = null;
        this.enterError("pow_failed", this.t("errorGeneric"), "create", 0, true);
      }
    });
  }

  private revokeWorkerUrl(url: string): void {
    if (!url) return;
    try {
      if (typeof URL !== "undefined" && typeof URL.revokeObjectURL === "function") URL.revokeObjectURL(url);
    } catch {
      /* ignore */
    }
  }

  private terminateWorker(): void {
    const w = this.worker;
    if (w) {
      try {
        w.onmessage = null;
        w.onerror = null;
        w.terminate();
      } catch {
        /* ignore */
      }
    }
    this.worker = null;
    const url = this.workerUrl;
    this.workerUrl = null;
    this.revokeWorkerUrl(url || "");
  }

  // ---------- rendering ----------

  private render(): void {
    if (this.destroyed) return;
    const r = this.resolved;
    const state = this.state;
    const ch = this.challenge;
    this.updateVisuals();
    let title = "";
    let body = "";

    const checkboxMode = r.verification === "checkbox";
    if (state === "idle") {
      title = this.t("titleIdle");
      body = this.checkboxRowHtml(false, this.t("notRobot"));
    } else if (state === "loading") {
      if (checkboxMode) {
        title = this.t("titleChecking");
        body = this.checkboxRowHtml(true, this.t("verifyingBrowser"));
      } else {
        title = this.t("titleLoading");
        if (r.size !== "compact") {
          body = '<div class="v-center"><span class="v-spin" aria-hidden="true"></span><span>' + esc(this.t("loading")) + "</span></div>";
        }
      }
    } else if (state === "success") {
      title = this.t("titleSuccess");
      if (r.size !== "compact") {
        body = '<div class="v-success">' + CHECK_BIG + '<span class="v-success-txt">' + esc(this.t("success")) + "</span></div>";
      }
    } else if (state === "expired") {
      title = this.t("titleExpired");
      body =
        '<div class="v-state"><p class="v-msg">' +
        esc(this.t("expiredBody")) +
        '</p><button type="button" class="v-btn v-primary" data-act="new">' +
        esc(this.t("tryAgain")) +
        "</button></div>";
    } else if (state === "exhausted") {
      title = this.t("titleExhausted");
      body =
        '<div class="v-state"><p class="v-msg" role="alert">' +
        esc(this.t("exhaustedBody")) +
        '</p><button type="button" class="v-btn v-primary" data-act="new">' +
        esc(this.t("tryAgain")) +
        "</button></div>";
    } else if (state === "error") {
      title = this.t("titleError");
      const info = this.errorInfo || { code: "error", message: this.t("errorGeneric"), retryAction: "create" as RetryAction };
      const remain = this.retryRemaining();
      const label = remain > 0 ? this.t("retryIn", { n: remain }) : this.t("retry");
      body =
        '<div class="v-state v-shake"><p class="v-msg" role="alert">' +
        esc(info.message) +
        '</p><button type="button" class="v-btn v-primary" data-act="error-retry"' +
        (remain > 0 ? " disabled" : "") +
        ">" +
        esc(label) +
        "</button></div>";
    } else if (state === "challenge" && ch) {
      if (checkboxMode) {
        // The challenge itself renders in a modal popup; the card shows progress.
        title = this.t("titleChecking");
        body = this.checkboxRowHtml(true, this.t("verifying"));
      } else if (ch.type === "pow") {
        title = this.t("titleChecking");
        body =
          '<div class="v-pow"><div class="v-center"><span class="v-spin" aria-hidden="true"></span><span>' +
          esc(this.t("verifyingBrowser")) +
          '</span></div><div class="v-bar" aria-hidden="true"><i></i></div></div>';
      } else {
        title = this.t("titleChallenge");
        body = this.challengeBody(ch);
      }
    } else {
      title = this.t("titleError");
      body = '<div class="v-state"><p class="v-msg" role="alert">' + esc(this.t("errorGeneric")) + "</p></div>";
    }

    const brand = r.logo
      ? '<img class="v-logo" src="' + esc(r.logo) + '" alt="Verity" draggable="false">'
      : MARK_SVG + '<span class="v-wordmark">Verity</span>';
    const titleCheck = state === "success" && r.size === "compact" ? CHECK_SMALL : "";
    const hint = r.size === "expanded" && (state === "challenge" || state === "loading") ? '<p class="v-hint">' + esc(this.t("expandedHint")) + "</p>" : "";
    const meta = this.metaHtml();
    const footHidden = !r.branding && !meta;
    const foot =
      '<div class="v-foot"' +
      (footHidden ? " hidden" : "") +
      ">" +
      (r.branding
        ? '<a class="v-branding" href="https://github.com/vaproh/verity" target="_blank" rel="noopener noreferrer" title="' + esc(this.t("brandingTitle")) + '">' + esc(this.t("protectedBy")) + "</a>"
        : "") +
      '<span class="v-meta">' +
      meta +
      "</span></div>";

    const modalOpen = checkboxMode && state === "challenge" && !!ch;
    let modal = "";
    if (modalOpen && ch) {
      const modalTitle = ch.type === "pow" ? this.t("titleChecking") : this.t("titleChallenge");
      const modalBody =
        ch.type === "pow"
          ? '<div class="v-pow"><div class="v-center"><span class="v-spin" aria-hidden="true"></span><span>' +
            esc(this.t("verifyingBrowser")) +
            '</span></div><div class="v-bar" aria-hidden="true"><i></i></div></div>'
          : this.challengeBody(ch);
      modal =
        '<div class="v-overlay" data-modal-overlay><div class="v-dialog" role="dialog" aria-modal="true" aria-labelledby="v-popup-title" aria-describedby="v-prompt"><div class="v-dialog__head"><h3 class="v-dialog__title" id="v-popup-title">' +
        esc(modalTitle) +
        '</h3><button type="button" class="v-close" data-act="close-popup" aria-label="' +
        esc(this.t("closeLabel")) +
        '"' +
        (this.verifying ? " disabled" : "") +
        ">\u00d7</button></div>" +
        modalBody +
        "</div></div>";
    }

    const card =
      '<div class="v-head"><div class="v-brand">' +
      brand +
      '</div><div class="v-headtext"><h2 class="v-title" id="v-title">' +
      titleCheck +
      "<span>" +
      esc(title) +
      "</span></h2>" +
      hint +
      '</div></div><div class="v-body">' +
      body +
      "</div>" +
      foot;

    this.root.dataset.state = state;
    this.root.dataset.modal = modalOpen ? "open" : "closed";
    if (r.trigger === "floating") {
      const fab =
        '<button type="button" class="v-fab" data-act="fab" aria-label="' +
        esc(state === "success" ? this.t("titleSuccess") : this.t("titleIdle")) +
        '" aria-expanded="' +
        (this.floatOpen ? "true" : "false") +
        '">' +
        MARK_SVG +
        "</button>";
      const panel = this.floatOpen
        ? '<div class="v-float-panel">' +
          card +
          '<button type="button" class="v-float-close" data-act="float-close" aria-label="' +
          esc(this.t("closeLabel")) +
          '"' +
          (this.verifying ? " disabled" : "") +
          ">\u00d7</button></div>"
        : "";
      this.root.innerHTML = (this.floatOpen ? panel : fab) + modal;
    } else {
      this.root.innerHTML = card + modal;
    }

    const logo = this.root.querySelector<HTMLImageElement>(".v-logo");
    if (logo) logo.addEventListener("error", () => (logo.style.display = "none"));

    if (state === "challenge" && ch && ch.type !== "pow") {
      this.bindChallengeDom(ch);
    }

  }

  private checkboxRowHtml(checked: boolean, label: string): string {
    return (
      '<button type="button" class="v-turnstile" data-act="start" role="checkbox" aria-checked="' +
      (checked ? "true" : "false") +
      '"' +
      (checked ? " disabled" : "") +
      '><span class="v-checkbox" aria-hidden="true">' +
      (checked ? '<span class="v-spin-sm"></span>' : "") +
      '</span><span class="v-turnstile-label">' +
      esc(label) +
      '</span><span class="v-turnstile-brand" aria-hidden="true">' +
      MARK_SVG +
      "</span></button>"
    );
  }

  private imagePrompt(p: Record<string, any>): string {
    if (p.mode === "odd_one_out") return this.t("imageOdd");
    if (p.mode === "pairs") return this.t("imagePairs");
    if (p.mode === "select_category") {
      const cat = typeof p.category === "string" ? p.category.trim() : "";
      if (cat) {
        const key = ("cat" + cat.charAt(0).toUpperCase() + cat.slice(1).toLowerCase()) as StringKey;
        const known = ["catAnimals", "catVehicles", "catFood", "catNature", "catObjects", "catArchitecture", "catHousehold"];
        if (known.indexOf(key) >= 0) return this.t("imageSelectCategory", { category: this.t(key) });
        return this.t("imageSelectCategory", { category: cat });
      }
      return typeof p.prompt === "string" && p.prompt ? p.prompt : this.t("imageSelectAll");
    }
    return this.t("imageSelectAll");
  }

  private challengeBody(ch: Challenge): string {
    if (ch.type === "cognitive") return this.cognitiveBody();
    const p = ch.payload;
    const dis = this.verifying ? " disabled" : "";
    let prompt = "";
    let content = "";
    if (ch.type === "arithmetic") {
      prompt = this.t("mathPrompt", { expr: prettyExpr(String(p.expression ?? "")) });
      content =
        '<input class="v-input" data-input="answer" type="text" inputmode="numeric" pattern="-?[0-9]*" autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="10" aria-label="' +
        esc(this.t("answerLabel")) +
        '" autofocus' +
        dis +
        ">";
    } else if (ch.type === "text") {
      prompt = this.t("textPrompt");
      const dims = (p.width ? ' width="' + p.width + '"' : "") + (p.height ? ' height="' + p.height + '"' : "");
      content =
        '<img class="v-textimg" src="' +
        esc(p.image) +
        '" alt="' +
        esc(this.t("textImageAlt")) +
        '"' +
        dims +
        ' draggable="false"><input class="v-input" data-input="answer" type="text" inputmode="text" autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="12" aria-label="' +
        esc(this.t("textInputLabel")) +
        '"' +
        dis +
        ">";
    } else if (ch.type === "audio") {
      prompt = this.t("audioPrompt");
      content =
        '<button type="button" class="v-audio" data-act="audio-play"' +
        dis +
        ">" +
        ICON_PLAY +
        '<span data-audio-label>' +
        esc(this.t("playAudio")) +
        '</span></button><audio preload="auto" src="' +
        esc(p.audio) +
        '" hidden></audio><input class="v-input" data-input="answer" type="text" inputmode="numeric" pattern="[0-9]*" autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="12" aria-label="' +
        esc(this.t("audioInputLabel")) +
        '"' +
        dis +
        ">";
    } else if (ch.type === "image") {
      prompt = this.imagePrompt(p);
      const tiles = (p.tiles as { id: string; image: string }[])
        .map(
          (tl, i) =>
            '<button type="button" class="v-tile" data-tile="' +
            esc(tl.id) +
            '" aria-pressed="false" aria-label="' +
            esc(this.t("option", { n: i + 1 })) +
            '"' +
            dis +
            '><img src="' +
            esc(tl.image) +
            '" alt="" draggable="false" loading="eager"><span class="v-tick" aria-hidden="true">' +
            TICK_SVG +
            "</span></button>"
        )
        .join("");
      content = '<div class="v-grid" style="--v-cols:' + p.columns + '">' + tiles + "</div>";
    }
    const err = this.inlineError ? '<p class="v-err" role="alert">' + esc(this.inlineError) + "</p>" : "";
    const verifyLabel = this.verifying ? SPIN_SMALL + "<span>" + esc(this.t("verifyingBtn")) + "</span>" : esc(this.t("verify"));
    const audioAltBtn =
      ch.type !== "audio" && this.resolved.audioAvailable && this.resolved.audioAlternative
        ? '<button type="button" class="v-btn v-secondary" data-act="audio" aria-label="' +
          esc(this.t("audioChallengeLabel")) +
          '"' +
          dis +
          ">" +
          ICON_SOUND +
          "<span>" +
          esc(this.t("audioChallenge")) +
          "</span></button>"
        : "";
    const audioFailBtn =
      ch.type === "audio"
        ? '<button type="button" class="v-btn v-secondary" data-act="audio-play2" aria-label="' +
          esc(this.t("playAudio")) +
          '"' +
          (this.audioFailed ? "" : " hidden") +
          dis +
          ">" +
          ICON_PLAY +
          "<span>" +
          esc(this.t("playAudio")) +
          "</span></button>"
        : "";
    return (
      '<p class="v-prompt" id="v-prompt">' +
      esc(prompt) +
      '</p><div class="v-challenge" role="group" aria-labelledby="v-prompt">' +
      content +
      err +
      '<div class="v-actions"><button type="button" class="v-btn v-primary' +
      (this.verifying ? " is-verifying" : "") +
      '" data-act="verify"' +
      dis +
      ">" +
      verifyLabel +
      '</button><div class="v-row"><button type="button" class="v-btn v-secondary" data-act="refresh" aria-label="' +
      esc(this.t("refreshLabel")) +
      '"' +
      dis +
      ">" +
      ICON_REFRESH +
      "<span>" +
      esc(this.t("refresh")) +
      "</span></button>" +
      audioAltBtn +
      audioFailBtn +
      "</div></div></div>"
    );
  }

  private cogStep(): { step: CogStep; index: number; total: number } | null {
    const ch = this.challenge;
    if (!ch || ch.type !== "cognitive") return null;
    const steps = ch.payload.steps as CogStep[];
    if (!Array.isArray(steps) || !steps.length) return null;
    const index = Math.max(0, Math.min(steps.length - 1, this.cogIndex));
    return { step: steps[index], index, total: steps.length };
  }

  private cogSliderFraction(step: CogStep): number {
    const w = step.width || 1;
    const pw = step.piece_width || 0;
    const raw = Math.round(Number(this.cogSlider));
    const t = Math.max(0, Math.min(1000, isFinite(raw) ? raw : 0)) / 1000;
    const x = (pw / 2 + t * (w - pw)) / w;
    return Math.max(0, Math.min(1, x));
  }

  private cogStepAnswer(step: CogStep): CogStepAnswer | undefined {
    if (step.kind === "slider") {
      return { x: this.cogSliderFraction(step) };
    }
    if (step.kind === "rotate") {
      const n = Math.round(Number(this.cogAngle));
      return { angle: isFinite(n) ? Math.max(0, Math.min(359, n)) : 0 };
    }
    if (step.kind === "count") {
      const inp = this.root.querySelector<HTMLInputElement>(".v-cog-count");
      const raw = inp ? inp.value.trim() : "";
      if (!/^\d{1,4}$/.test(raw)) return undefined;
      return { count: parseInt(raw, 10) };
    }
    if (step.kind === "sequence") {
      const need = step.sequence_length || 0;
      if (need < 1 || this.cogSeq.length !== need) return undefined;
      return { sequence: this.cogSeq.slice() };
    }
    if (step.kind === "choose") {
      const total = step.options ? step.options.length : 0;
      if (this.cogChoice < 0 || !Number.isInteger(this.cogChoice) || this.cogChoice >= total) return undefined;
      return { choice: this.cogChoice };
    }
    if (step.kind === "point") {
      if (this.cogPoints.length !== 1) return undefined;
    } else if (step.kind === "order") {
      if (this.cogPoints.length < 1 || this.cogPoints.length > 10) return undefined;
    } else if (this.cogPoints.length < 1 || this.cogPoints.length > 12) {
      return undefined;
    }
    return { points: this.cogPoints.map((p) => [p[0], p[1]] as CogPoint) };
  }

  private cogPinsHtml(fixed: boolean): string {
    const dis = this.verifying ? " disabled" : "";
    return this.cogPoints
      .map((p, i) => {
        const style = "left:" + (p[0] * 100).toFixed(2) + "%;top:" + (p[1] * 100).toFixed(2) + "%";
        if (fixed) {
          return '<span class="v-cog-pin v-cog-pin-fixed" style="' + style + '" aria-hidden="true">' + (i + 1) + "</span>";
        }
        return (
          '<button type="button" class="v-cog-pin" data-pin="' +
          i +
          '" style="' +
          style +
          '" aria-label="' +
          esc(this.t("cogRemovePoint", { n: i + 1 })) +
          '"' +
          dis +
          ">" +
          (i + 1) +
          "</button>"
        );
      })
      .join("");
  }

  private cogStepHtml(step: CogStep): string {
    const dis = this.verifying ? " disabled" : "";
    if (step.kind === "sequence") {
      const rows = step.grid_rows || 3;
      const cols = step.grid_cols || 3;
      const locked = this.cogSeqLocked();
      const cellDis = this.verifying || locked ? " disabled" : "";
      let cells = "";
      for (let i = 0; i < rows * cols; i++) {
        const pos = this.cogSeq.indexOf(i);
        const picked = pos >= 0;
        const label = picked ? this.t("cogSeqTilePicked", { n: i + 1, p: pos + 1 }) : this.t("cogSeqTile", { n: i + 1 });
        cells +=
          '<button type="button" class="v-cog-seq-cell" data-seq-cell="' +
          i +
          '" aria-pressed="' +
          (picked ? "true" : "false") +
          '" aria-label="' +
          esc(label) +
          '"' +
          cellDis +
          '><span class="v-cog-seq-pin" aria-hidden="true"' +
          (picked ? ">" + (pos + 1) : " hidden>") +
          "</span></button>";
      }
      return (
        '<div class="v-cog-seq"><div class="v-cog-seq-bar"><p class="v-cog-seq-status" data-seq-status>' +
        esc(locked ? this.t("cogSequenceWatch") : this.t("cogSequenceReady")) +
        '</p><button type="button" class="v-btn v-secondary v-cog-seq-replay" data-act="cog-seq-replay" aria-label="' +
        esc(this.t("cogSeqReplayLabel")) +
        '"' +
        dis +
        ">" +
        esc(this.t("replay")) +
        '</button></div><div class="v-cog-stage v-cog-seq-stage"><img class="v-cog-img" src="' +
        esc(step.image) +
        '" alt="' +
        esc(this.t("cogImageAlt")) +
        '" width="' +
        step.width +
        '" height="' +
        step.height +
        '" draggable="false"><div class="v-cog-seq-grid" role="group" aria-label="' +
        esc(this.t("cogSeqGrid")) +
        '" style="--v-seq-cols:' +
        cols +
        ";--v-seq-rows:" +
        rows +
        '">' +
        cells +
        '</div></div><div class="v-cog-tools"><button type="button" class="v-btn v-secondary v-cog-clear" data-act="cog-clear"' +
        (this.cogSeq.length ? "" : " hidden") +
        dis +
        ">" +
        esc(this.t("cogClear")) +
        "</button></div></div>"
      );
    }
    if (step.kind === "slider") {
      const t = Math.max(0, Math.min(1000, Math.round(Number(this.cogSlider)) || 0));
      const frac = this.cogSliderFraction(step);
      const pw = step.piece_width || 0;
      const style =
        "left:" +
        frac * 100 +
        "%;width:" +
        (pw / (step.width || 1)) * 100 +
        "%;transform:translate(-50%,-50%)";
      return (
        '<div class="v-cog-click"><div class="v-cog-stage v-cog-slider-stage" role="group" aria-label="' +
        esc(this.t("cogSliderGroup")) +
        '"><img class="v-cog-img" src="' +
        esc(step.image) +
        '" alt="' +
        esc(this.t("cogImageAlt")) +
        '" width="' +
        step.width +
        '" height="' +
        step.height +
        '" draggable="false"><img class="v-cog-piece" src="' +
        esc(step.piece || "") +
        '" alt="" width="' +
        pw +
        '" height="' +
        (step.piece_height || 0) +
        '" draggable="false" style="' +
        style +
        '"></div><div class="v-cog-slider-row"><input class="v-cog-slider" type="range" min="0" max="1000" step="1" value="' +
        t +
        '" aria-label="' +
        esc(this.t("cogSliderLabel")) +
        '"' +
        dis +
        "></div></div>"
      );
    }
    if (step.kind === "rotate") {
      const d = Math.hypot(step.width, step.height) || 1;
      const wp = ((step.width / d) * 100).toFixed(2) + "%";
      const hp = ((step.height / d) * 100).toFixed(2) + "%";
      const ang = Math.max(0, Math.min(359, Math.round(Number(this.cogAngle) || 0)));
      return (
        '<div class="v-cog-rotate"><div class="v-cog-pair"><img class="v-cog-ref" src="' +
        esc(step.reference || "") +
        '" alt="' +
        esc(this.t("cogReferenceAlt")) +
        '" width="' +
        step.width +
        '" height="' +
        step.height +
        '" draggable="false"><div class="v-cog-orbit"><img class="v-cog-subject" src="' +
        esc(step.image) +
        '" alt="' +
        esc(this.t("cogSubjectAlt")) +
        '" width="' +
        step.width +
        '" height="' +
        step.height +
        '" style="width:' +
        wp +
        ";height:" +
        hp +
        ";transform:rotate(" +
        ang +
        'deg)" draggable="false"></div></div><div class="v-cog-slider-row"><input class="v-cog-slider" type="range" min="0" max="359" step="1" value="' +
        ang +
        '" aria-label="' +
        esc(this.t("cogRotateLabel")) +
        '"' +
        dis +
        '><span class="v-cog-deg" aria-hidden="true" data-cog-deg>' +
        ang +
        "&deg;</span></div></div>"
      );
    }
    if (step.kind === "count") {
      return (
        '<div class="v-cog-click"><div class="v-cog-figure"><img class="v-cog-img" src="' +
        esc(step.image) +
        '" alt="' +
        esc(this.t("cogImageAlt")) +
        '" width="' +
        step.width +
        '" height="' +
        step.height +
        '" draggable="false"></div><input class="v-input v-cog-count" type="text" inputmode="numeric" pattern="[0-9]*" autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="4" aria-label="' +
        esc(this.t("cogCountLabel")) +
        '"' +
        dis +
        "></div>"
      );
    }
    if (step.kind === "choose") {
      const opts = (step.options || [])
        .map(
          (src, i) =>
            '<button type="button" class="v-cog-opt" data-cog-choice="' +
            i +
            '" aria-pressed="' +
            (this.cogChoice === i ? "true" : "false") +
            '" aria-label="' +
            esc(this.t("option", { n: i + 1 })) +
            '"' +
            dis +
            '><img src="' +
            esc(src) +
            '" alt="" draggable="false" loading="eager"></button>'
        )
        .join("");
      return (
        '<div class="v-cog-click"><div class="v-cog-figure"><img class="v-cog-img" src="' +
        esc(step.image) +
        '" alt="' +
        esc(this.t("cogImageAlt")) +
        '" width="' +
        step.width +
        '" height="' +
        step.height +
        '" draggable="false"></div><div class="v-cog-options">' +
        opts +
        "</div></div>"
      );
    }
    const fixed = step.kind === "order";
    return (
      '<div class="v-cog-click"><div class="v-cog-stage" role="group" tabindex="0" aria-label="' +
      esc(this.t("cogInstructions")) +
      '"><img class="v-cog-img" src="' +
      esc(step.image) +
      '" alt="' +
      esc(this.t("cogImageAlt")) +
      '" width="' +
      step.width +
      '" height="' +
      step.height +
      '" draggable="false"><div class="v-cog-pins">' +
      this.cogPinsHtml(fixed) +
      '</div></div><div class="v-cog-tools"><button type="button" class="v-btn v-secondary v-cog-clear" data-act="cog-clear"' +
      (this.cogPoints.length ? "" : " hidden") +
      dis +
      ">" +
      esc(this.t("cogClear")) +
      "</button></div></div>"
    );
  }

  private cognitiveBody(): string {
    const info = this.cogStep();
    if (!info) return "";
    const { step, index, total } = info;
    const fallback =
      step.family === "rotate_match"
        ? "cogRotatePrompt"
        : step.family === "hidden_clicks"
        ? "cogHiddenPrompt"
        : step.family === "path_trace"
        ? "cogPathPrompt"
        : step.family === "click_order"
        ? "cogOrderPrompt"
        : step.family === "dot_count"
        ? "cogCountPrompt"
        : step.family === "slider_fit"
        ? "cogSliderPrompt"
        : step.family === "sequence_recall"
        ? "cogSequencePrompt"
        : "cogChoosePrompt";
    const prompt = step.prompt.trim() ? step.prompt : this.t(fallback);
    const dis = this.verifying ? " disabled" : "";
    const stepLabel = total > 1 ? '<p class="v-cog-step">' + esc(this.t("cogStep", { n: index + 1, total })) + "</p>" : "";
    const err = this.inlineError ? '<p class="v-err" role="alert">' + esc(this.inlineError) + "</p>" : "";
    const final = index >= total - 1;
    const primary = final
      ? '<button type="button" class="v-btn v-primary' +
        (this.verifying ? " is-verifying" : "") +
        '" data-act="verify"' +
        dis +
        ">" +
        (this.verifying ? SPIN_SMALL + "<span>" + esc(this.t("verifyingBtn")) + "</span>" : esc(this.t("verify"))) +
        "</button>"
      : '<button type="button" class="v-btn v-primary" data-act="cog-next"' + dis + ">" + esc(this.t("cogNext")) + "</button>";
    const refreshBtn =
      '<button type="button" class="v-btn v-secondary" data-act="refresh" aria-label="' +
      esc(this.t("refreshLabel")) +
      '"' +
      dis +
      ">" +
      ICON_REFRESH +
      "<span>" +
      esc(this.t("refresh")) +
      "</span></button>";
    const audioAltBtn =
      this.resolved.audioAvailable && this.resolved.audioAlternative
        ? '<button type="button" class="v-btn v-secondary" data-act="audio" aria-label="' +
          esc(this.t("audioChallengeLabel")) +
          '"' +
          dis +
          ">" +
          ICON_SOUND +
          "<span>" +
          esc(this.t("audioChallenge")) +
          "</span></button>"
        : "";
    return (
      '<p class="v-prompt" id="v-prompt">' +
      esc(prompt) +
      '</p><div class="v-challenge" role="group" aria-labelledby="v-prompt">' +
      stepLabel +
      this.cogStepHtml(step) +
      err +
      '<div class="v-actions">' +
      primary +
      '<div class="v-row">' +
      refreshBtn +
      audioAltBtn +
      "</div></div></div>"
    );
  }

  private metaHtml(): string {
    const ch = this.challenge;
    let out = "";
    if (ch && (this.state === "challenge" || this.state === "error")) {
      if (typeof ch.attempts_left === "number" && ch.max_attempts > 0 && ch.attempts_left < ch.max_attempts) {
        const txt = ch.attempts_left === 1 ? this.t("attemptLeft") : this.t("attemptsLeft", { n: ch.attempts_left });
        out += '<span class="v-attempts">' + esc(txt) + "</span>";
      }
      const rem = this.challengeExpiresAt - Date.now();
      if (rem > 0 && rem <= 600000) out += '<span class="v-timer" aria-hidden="true">' + fmtTime(rem) + "</span>";
    }
    return out;
  }

  private bindChallengeDom(ch: Challenge): void {
    this.audioEl = this.root.querySelector<HTMLAudioElement>("audio");
    this.audioPlaying = false;
    this.audioPlayed = false;
    this.audioFailed = false;
    if (this.audioEl) {
      const audio = this.audioEl;
      audio.addEventListener("ended", () => {
        if (this.destroyed || this.audioEl !== audio) return;
        this.audioPlaying = false;
        this.audioPlayed = true;
        this.updateAudioButton();
        this.syncControls();
      });
    }
    this.syncControls();
  }

  private syncControls(): void {
    const ch = this.challenge;
    if (!ch) return;
    const verifying = this.verifying;
    this.root.querySelectorAll<HTMLInputElement>("input.v-input").forEach((i) => (i.disabled = verifying));
    this.root.querySelectorAll<HTMLButtonElement>(".v-tile").forEach((b) => (b.disabled = verifying));
    this.root.querySelectorAll<HTMLButtonElement>("[data-act=refresh],[data-act=audio],[data-act=close-popup]").forEach((b) => (b.disabled = verifying));
    this.root.querySelectorAll<HTMLButtonElement>("[data-act=audio-play],[data-act=audio-play2]").forEach((b) => (b.disabled = verifying || this.audioPlaying));
    this.root
      .querySelectorAll<HTMLButtonElement | HTMLInputElement>(".v-cog-pin,[data-act=cog-clear],[data-act=cog-next],.v-cog-slider,.v-cog-opt")
      .forEach((b) => (b.disabled = verifying));
    const seqLocked = this.cogSeqLocked();
    this.root
      .querySelectorAll<HTMLButtonElement>(".v-cog-seq-cell")
      .forEach((b) => (b.disabled = verifying || seqLocked));
    this.root
      .querySelectorAll<HTMLButtonElement>("[data-act=cog-seq-replay]")
      .forEach((b) => (b.disabled = verifying));
    const nextBtn = this.root.querySelector<HTMLButtonElement>("[data-act=cog-next]");
    if (nextBtn) {
      const info = this.cogStep();
      nextBtn.disabled = verifying || !info || this.cogStepAnswer(info.step) === undefined;
    }
    const verifyBtn = this.root.querySelector<HTMLButtonElement>("[data-act=verify]");
    if (verifyBtn) {
      let valid = false;
      if (ch.type === "cognitive") {
        const info = this.cogStep();
        valid = !!info && info.index === this.cogAnswers.length && this.cogStepAnswer(info.step) !== undefined;
      } else if (ch.type === "image") {
        const mode = ch.payload.mode;
        valid = mode === "odd_one_out" ? this.selected.length === 1 : mode === "pairs" ? this.selected.length === 2 : this.selected.length >= 1;
      } else {
        const inp = this.root.querySelector<HTMLInputElement>("input.v-input");
        valid = !!inp && inp.value.trim().length > 0;
      }
      verifyBtn.disabled = verifying || !valid;
      verifyBtn.classList.toggle("is-verifying", verifying);
      verifyBtn.innerHTML = verifying ? SPIN_SMALL + "<span>" + esc(this.t("verifyingBtn")) + "</span>" : esc(this.t("verify"));
    }
    if (verifying) this.root.setAttribute("aria-busy", "true");
    else this.root.removeAttribute("aria-busy");
  }

  private updateMeta(): void {
    const meta = this.metaHtml();
    const metaEl = this.root.querySelector(".v-meta");
    if (metaEl) metaEl.innerHTML = meta;
    const foot = this.root.querySelector<HTMLElement>(".v-foot");
    if (foot) foot.hidden = !this.resolved.branding && !meta;
  }

  private updateTimerLabel(): void {
    const timerEl = this.root.querySelector<HTMLElement>(".v-timer");
    if (!timerEl) return;
    const rem = this.challengeExpiresAt - Date.now();
    timerEl.textContent = fmtTime(rem);
  }

  private retryRemaining(): number {
    if (!this.retryUntil) return 0;
    const rem = this.retryUntil - Date.now();
    return rem > 0 ? Math.ceil(rem / 1000) : 0;
  }

  private updateRetryButton(): void {
    const btn = this.root.querySelector<HTMLButtonElement>("[data-act=error-retry]");
    if (!btn) return;
    const remain = this.retryRemaining();
    btn.disabled = remain > 0;
    btn.textContent = remain > 0 ? this.t("retryIn", { n: remain }) : this.t("retry");
  }

  private showInlineError(message: string, invalidate: boolean): void {
    this.inlineError = message;
    const box = this.root.querySelector(".v-challenge");
    if (!box) return;
    let el = box.querySelector<HTMLElement>(".v-err");
    if (!el) {
      el = document.createElement("p");
      el.className = "v-err v-shake";
      el.setAttribute("role", "alert");
      const actions = box.querySelector(".v-actions");
      box.insertBefore(el, actions);
    } else {
      el.classList.remove("v-shake");
      void (el as HTMLElement).offsetWidth;
      el.classList.add("v-shake");
    }
    el.textContent = message;
    if (invalidate) {
      const inp = this.root.querySelector<HTMLInputElement>("input.v-input");
      if (inp) inp.setAttribute("aria-invalid", "true");
    }
  }

  private clearInlineError(): void {
    if (!this.inlineError) return;
    this.inlineError = "";
    const el = this.root.querySelector(".v-err");
    if (el) el.remove();
    const inp = this.root.querySelector<HTMLInputElement>("input.v-input");
    if (inp) inp.removeAttribute("aria-invalid");
  }

  private announce(msg: string): void {
    if (!this.live) return;
    try {
      this.live.textContent = "";
      this.live.textContent = msg;
    } catch {
      /* ignore */
    }
  }

  // ---------- audio ----------

  private onAudioPlayClick(): void {
    if (this.verifying || !this.challenge || this.challenge.type !== "audio") return;
    const audio = this.audioEl;
    if (!audio || typeof (audio as any).play !== "function") {
      this.handleAudioReject();
      return;
    }
    try {
      if (audio.ended || audio.currentTime > 0) audio.currentTime = 0;
    } catch {
      /* ignore */
    }
    let p: Promise<void> | undefined;
    try {
      p = audio.play();
    } catch {
      this.handleAudioReject();
      return;
    }
    if (!p || typeof (p as Promise<void>).then !== "function") {
      this.handleAudioReject();
      return;
    }
    this.audioPlaying = true;
    this.audioFailed = false;
    this.updateAudioButton();
    this.syncControls();
    (p as Promise<void>).then(
      () => {
        if (this.destroyed || this.audioEl !== audio) return;
        this.audioPlayed = true;
        this.audioPlaying = true;
        this.audioFailed = false;
        const fb = this.root.querySelector<HTMLElement>("[data-act=audio-play2]");
        if (fb) fb.hidden = true;
        this.clearInlineError();
        this.updateAudioButton();
        this.syncControls();
      },
      () => {
        if (this.destroyed || this.audioEl !== audio) return;
        this.handleAudioReject();
      }
    );
  }

  private handleAudioReject(): void {
    this.audioPlaying = false;
    this.audioFailed = true;
    this.updateAudioButton();
    this.showInlineError(this.t("errAudio"), false);
    const fb = this.root.querySelector<HTMLElement>("[data-act=audio-play2]");
    if (fb) fb.hidden = false;
    this.syncControls();
  }

  private updateAudioButton(): void {
    const btn = this.root.querySelector<HTMLButtonElement>("[data-act=audio-play]");
    if (!btn) return;
    const label = btn.querySelector<HTMLElement>("[data-audio-label]");
    const text = this.audioPlaying ? this.t("playing") : this.audioPlayed ? this.t("replay") : this.t("playAudio");
    if (label) label.textContent = text;
    else btn.textContent = text;
    btn.classList.toggle("is-playing", this.audioPlaying);
  }

  // ---------- events ----------

  private guard(fn: (ev: Event) => void): (ev: Event) => void {
    return (ev: Event) => {
      try {
        fn(ev);
      } catch (e) {
        this.unexpected(e);
      }
    };
  }

  private onClick(ev: Event): void {
    const target = ev.target as Element | null;
    if (!target || typeof target.closest !== "function") return;
    const tile = target.closest(".v-tile") as HTMLButtonElement | null;
    if (tile && this.root.contains(tile)) {
      if (!tile.disabled) this.onTileClick(tile);
      return;
    }
    const pin = target.closest(".v-cog-pin");
    if (pin && this.root.contains(pin)) {
      this.onCogPin(pin);
      return;
    }
    const seqCell = target.closest(".v-cog-seq-cell") as HTMLButtonElement | null;
    if (seqCell && this.root.contains(seqCell)) {
      if (!seqCell.disabled) this.onCogSeqCellClick(seqCell);
      return;
    }
    const opt = target.closest(".v-cog-opt") as HTMLButtonElement | null;
    if (opt && this.root.contains(opt)) {
      if (!opt.disabled) this.onCogChoiceClick(opt);
      return;
    }
    const stage = target.closest(".v-cog-stage");
    if (stage && this.root.contains(stage)) {
      this.onCogStageClick(ev, stage);
      return;
    }
    const el = target.closest("[data-act]") as HTMLButtonElement | null;
    if (!el || el.disabled) return;
    const act = el.getAttribute("data-act");
    if (act === "start") this.onStartClick();
    else if (act === "fab") this.onFabClick();
    else if (act === "verify") this.onVerifyClick();
    else if (act === "close-popup") this.onClosePopup();
    else if (act === "float-close") this.onFloatClose();
    else if (act === "refresh") this.onRefreshClick(false);
    else if (act === "audio") this.onRefreshClick(true);
    else if (act === "audio-play" || act === "audio-play2") this.onAudioPlayClick();
    else if (act === "cog-next") this.onCogNextClick();
    else if (act === "cog-clear") this.onCogClearClick();
    else if (act === "cog-seq-replay") this.onCogSeqReplayClick();
    else if (act === "new") this.onNewChallengeClick();
    else if (act === "error-retry") this.onErrorRetryClick();
  }

  private onKeyDown(ev: Event): void {
    const ke = ev as KeyboardEvent;
    const target = ev.target as HTMLElement | null;
    if (ke.key === "Escape" && this.root.dataset.modal === "open" && !this.verifying) {
      ke.preventDefault();
      this.onClosePopup();
      return;
    }
    if (ke.key === "Enter" && target && target.classList && target.classList.contains("v-input")) {
      ke.preventDefault();
      if (this.challenge && this.challenge.type === "cognitive") {
        const info = this.cogStep();
        if (info && info.index < info.total - 1) {
          this.onCogNextClick();
          return;
        }
      }
      this.onVerifyClick();
    }
  }

  private onInput(ev: Event): void {
    const target = ev.target as HTMLInputElement | null;
    if (!target || !target.classList) return;
    if (target.classList.contains("v-cog-slider")) {
      this.onCogSliderInput(target);
      return;
    }
    if (!target.classList.contains("v-input")) return;
    if (this.inlineError) this.clearInlineError();
    this.syncControls();
  }

  private onCogStageClick(ev: Event, stage: Element): void {
    const ch = this.challenge;
    if (this.verifying || !ch || ch.type !== "cognitive" || this.state !== "challenge") return;
    const info = this.cogStep();
    if (!info) return;
    const kind = info.step.kind;
    if (kind !== "point" && kind !== "points" && kind !== "order") return;
    const img = stage.querySelector<HTMLImageElement>(".v-cog-img");
    if (!img) return;
    const rect = img.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    const me = ev as MouseEvent;
    const x = Math.max(0, Math.min(1, (me.clientX - rect.left) / rect.width));
    const y = Math.max(0, Math.min(1, (me.clientY - rect.top) / rect.height));
    if (kind === "point") {
      this.cogPoints = [[x, y]];
    } else if (kind === "order") {
      if (this.cogPoints.length >= 10) return;
      this.cogPoints.push([x, y]);
    } else {
      if (this.cogPoints.length >= 12) return;
      this.cogPoints.push([x, y]);
    }
    this.cogUpdatePins();
    if (this.inlineError) this.clearInlineError();
    this.syncControls();
  }

  private onCogPin(pin: Element): void {
    const ch = this.challenge;
    if (this.verifying || !ch || ch.type !== "cognitive" || this.state !== "challenge") return;
    const info = this.cogStep();
    if (!info || info.step.kind === "order") return;
    const i = Number(pin.getAttribute("data-pin"));
    if (!Number.isInteger(i) || i < 0 || i >= this.cogPoints.length) return;
    this.cogPoints.splice(i, 1);
    this.cogUpdatePins();
    if (this.inlineError) this.clearInlineError();
    this.syncControls();
    const stage = this.root.querySelector<HTMLElement>(".v-cog-stage");
    if (stage) this.focusEl(stage);
  }

  private onCogClearClick(): void {
    const ch = this.challenge;
    if (this.verifying || !ch || ch.type !== "cognitive" || this.state !== "challenge") return;
    const info = this.cogStep();
    if (info && info.step.kind === "sequence") {
      this.cogSeq = [];
      if (this.inlineError) this.clearInlineError();
      this.cogSeqSync();
      this.focusAction(".v-cog-seq-cell:not(:disabled)");
      return;
    }
    this.cogPoints = [];
    this.cogUpdatePins();
    if (this.inlineError) this.clearInlineError();
    this.syncControls();
    const stage = this.root.querySelector<HTMLElement>(".v-cog-stage");
    if (stage) this.focusEl(stage);
  }

  private onCogNextClick(): void {
    const ch = this.challenge;
    if (this.verifying || !ch || ch.type !== "cognitive" || this.state !== "challenge") return;
    const info = this.cogStep();
    if (!info || info.index >= info.total - 1) return;
    const ans = this.cogStepAnswer(info.step);
    if (ans === undefined) return;
    this.cogAnswers = this.cogAnswers.slice(0, info.index).concat([ans]);
    this.cogIndex = info.index + 1;
    this.cogPoints = [];
    this.cogAngle = 0;
    this.cogChoice = -1;
    this.cogSlider = 0;
    this.cogSeq = [];
    this.cogSeqUntil = 0;
    this.clearSeqTimer();
    const nextCog = this.cogStep();
    if (nextCog && nextCog.step.kind === "sequence") this.startSeqWatch(nextCog.step);
    if (this.inlineError) this.clearInlineError();
    this.render();
    this.focusChallenge();
    this.announce(this.t("cogStep", { n: this.cogIndex + 1, total: info.total }));
  }

  private onCogSliderInput(input: HTMLInputElement): void {
    const ch = this.challenge;
    if (this.verifying || !ch || ch.type !== "cognitive" || this.state !== "challenge") return;
    const info = this.cogStep();
    if (!info) return;
    if (info.step.kind === "slider") {
      const raw = Math.round(Number(input.value));
      const n = isFinite(raw) ? Math.max(0, Math.min(1000, raw)) : 0;
      this.cogSlider = n;
      if (input.value !== String(n)) input.value = String(n);
      const piece = this.root.querySelector<HTMLImageElement>(".v-cog-piece");
      if (piece) {
        piece.style.left = this.cogSliderFraction(info.step) * 100 + "%";
        piece.style.transform = "translate(-50%,-50%)";
      }
      if (this.inlineError) this.clearInlineError();
      this.syncControls();
      return;
    }
    if (info.step.kind !== "rotate") return;
    const raw = Math.round(Number(input.value));
    const n = isFinite(raw) ? Math.max(0, Math.min(359, raw)) : 0;
    this.cogAngle = n;
    if (input.value !== String(n)) input.value = String(n);
    const subject = this.root.querySelector<HTMLImageElement>(".v-cog-subject");
    if (subject) subject.style.transform = "rotate(" + n + "deg)";
    const deg = this.root.querySelector<HTMLElement>("[data-cog-deg]");
    if (deg) deg.textContent = n + "\u00b0";
    if (this.inlineError) this.clearInlineError();
    this.syncControls();
  }

  private cogUpdatePins(): void {
    const info = this.cogStep();
    const pins = this.root.querySelector<HTMLElement>(".v-cog-pins");
    if (pins) pins.innerHTML = this.cogPinsHtml(!!info && info.step.kind === "order");
    const clear = this.root.querySelector<HTMLButtonElement>("[data-act=cog-clear]");
    if (clear) {
      clear.hidden = this.cogPoints.length === 0;
      clear.disabled = this.verifying;
    }
  }

  private onCogChoiceClick(btn: HTMLButtonElement): void {
    const ch = this.challenge;
    if (this.verifying || !ch || ch.type !== "cognitive" || this.state !== "challenge") return;
    const info = this.cogStep();
    if (!info || info.step.kind !== "choose") return;
    const idx = Number(btn.getAttribute("data-cog-choice"));
    const total = info.step.options ? info.step.options.length : 0;
    if (!Number.isInteger(idx) || idx < 0 || idx >= total) return;
    this.cogChoice = idx;
    this.root.querySelectorAll<HTMLButtonElement>(".v-cog-opt").forEach((b) => {
      b.setAttribute("aria-pressed", b === btn ? "true" : "false");
    });
    if (this.inlineError) this.clearInlineError();
    this.syncControls();
  }

  private clearSeqTimer(): void {
    if (this.seqTimer !== null) {
      clearTimeout(this.seqTimer);
      this.seqTimer = null;
    }
  }

  private cogSeqLocked(): boolean {
    return this.cogSeqUntil > Date.now();
  }

  private scheduleSeqTimer(ms: number): void {
    this.clearSeqTimer();
    this.seqTimer = setTimeout(() => this.onSeqTimer(), Math.max(0, ms)) as unknown as number;
  }

  private startSeqWatch(step: CogStep): void {
    const dur = Math.max(0, Math.floor(Number(step.duration_ms) || 0));
    this.clearSeqTimer();
    this.cogSeqUntil = dur > 0 ? Date.now() + dur : 0;
    if (dur > 0) this.scheduleSeqTimer(dur);
  }

  private onSeqTimer(): void {
    this.seqTimer = null;
    if (this.destroyed) return;
    const info = this.cogStep();
    if (!info || info.step.kind !== "sequence") return;
    const remain = this.cogSeqUntil - Date.now();
    if (remain > 0) {
      this.scheduleSeqTimer(remain);
      return;
    }
    this.cogSeqUntil = 0;
    const status = this.root.querySelector<HTMLElement>("[data-seq-status]");
    if (status) status.textContent = this.t("cogSequenceReady");
    this.syncControls();
    this.announce(this.t("cogSequenceReady"));
  }

  private cogSeqSync(): void {
    const info = this.cogStep();
    if (!info || info.step.kind !== "sequence") return;
    const locked = this.cogSeqLocked();
    this.root.querySelectorAll<HTMLButtonElement>(".v-cog-seq-cell").forEach((b) => {
      const idx = Number(b.getAttribute("data-seq-cell"));
      const pos = this.cogSeq.indexOf(idx);
      const picked = pos >= 0;
      b.setAttribute("aria-pressed", picked ? "true" : "false");
      b.setAttribute("aria-label", picked ? this.t("cogSeqTilePicked", { n: idx + 1, p: pos + 1 }) : this.t("cogSeqTile", { n: idx + 1 }));
      const pin = b.querySelector<HTMLElement>(".v-cog-seq-pin");
      if (pin) {
        pin.textContent = picked ? String(pos + 1) : "";
        pin.hidden = !picked;
      }
    });
    const status = this.root.querySelector<HTMLElement>("[data-seq-status]");
    if (status) status.textContent = locked ? this.t("cogSequenceWatch") : this.t("cogSequenceReady");
    const clear = this.root.querySelector<HTMLButtonElement>("[data-act=cog-clear]");
    if (clear) {
      clear.hidden = this.cogSeq.length === 0;
      clear.disabled = this.verifying;
    }
    this.syncControls();
  }

  private onCogSeqCellClick(btn: HTMLButtonElement): void {
    const ch = this.challenge;
    if (this.verifying || !ch || ch.type !== "cognitive" || this.state !== "challenge") return;
    const info = this.cogStep();
    if (!info || info.step.kind !== "sequence" || this.cogSeqLocked()) return;
    const idx = Number(btn.getAttribute("data-seq-cell"));
    const total = (info.step.grid_rows || 0) * (info.step.grid_cols || 0);
    if (!Number.isInteger(idx) || idx < 0 || idx >= total) return;
    const need = info.step.sequence_length || 0;
    if (this.cogSeq.length >= need || this.cogSeq.indexOf(idx) >= 0) return;
    this.cogSeq.push(idx);
    if (this.inlineError) this.clearInlineError();
    this.cogSeqSync();
  }

  private onCogSeqReplayClick(): void {
    const ch = this.challenge;
    if (this.verifying || !ch || ch.type !== "cognitive" || this.state !== "challenge") return;
    const info = this.cogStep();
    if (!info || info.step.kind !== "sequence") return;
    this.cogSeq = [];
    if (this.inlineError) this.clearInlineError();
    this.startSeqWatch(info.step);
    this.render();
    this.focusAction("[data-act=cog-seq-replay]");
    this.announce(this.t("cogSequenceWatch"));
  }

  private onTileClick(tile: HTMLButtonElement): void {
    if (this.verifying || !this.challenge || this.challenge.type !== "image" || this.state !== "challenge") return;
    const id = tile.getAttribute("data-tile") || "";
    const mode = this.challenge.payload.mode;
    const idx = this.selected.indexOf(id);
    if (idx >= 0) this.selected.splice(idx, 1);
    else if (mode === "pairs") {
      if (this.selected.length < 2) this.selected.push(id);
    } else if (mode === "odd_one_out") {
      this.selected = [id];
    } else {
      this.selected.push(id);
    }
    this.root.querySelectorAll<HTMLButtonElement>(".v-tile").forEach((b) => {
      const tid = b.getAttribute("data-tile") || "";
      b.setAttribute("aria-pressed", this.selected.indexOf(tid) >= 0 ? "true" : "false");
    });
    if (this.inlineError) this.clearInlineError();
    this.syncControls();
  }

  // ---------- focus, timers, callbacks ----------

  private focusEl(el: HTMLElement): void {
    try {
      el.focus({ preventScroll: true });
    } catch {
      try {
        el.focus();
      } catch {
        /* ignore */
      }
    }
  }

  private focusChallenge(): void {
    const info = this.cogStep();
    if (info && info.step.kind === "sequence") {
      const sel = this.cogSeqLocked() ? "[data-act=cog-seq-replay]" : ".v-cog-seq-cell:not(:disabled)";
      const seqEl = this.root.querySelector<HTMLElement>(sel);
      if (seqEl) {
        this.focusEl(seqEl);
        return;
      }
    }
    for (const sel of [".v-cog-slider", "input.v-input", ".v-tile", ".v-cog-stage", ".v-cog-opt"]) {
      const el = this.root.querySelector<HTMLElement>(sel);
      if (el) {
        this.focusEl(el);
        return;
      }
    }
  }

  private focusAction(sel: string): void {
    const el = this.root.querySelector<HTMLElement>(sel);
    if (el) this.focusEl(el);
  }

  private focusRoot(): void {
    this.focusEl(this.root);
  }

  private hasFocusWithin(): boolean {
    try {
      return this.shadow.activeElement != null || document.activeElement === this.el;
    } catch {
      return false;
    }
  }

  private startTick(): void {
    this.stopTick();
    this.tickId = setInterval(() => {
      try {
        this.tick();
      } catch (e) {
        console.debug("[verity] tick error", e);
      }
    }, 200) as unknown as number;
  }

  private stopTick(): void {
    if (this.tickId !== null) {
      clearInterval(this.tickId);
      this.tickId = null;
    }
  }

  private tick(): void {
    if (this.destroyed) return;
    if (this.challenge && this.challengeExpiresAt && Date.now() >= this.challengeExpiresAt) {
      if (this.state === "challenge" || this.state === "error") {
        this.enterExpired();
        return;
      }
    }
    if (this.state === "challenge") this.updateTimerLabel();
    if (this.state === "error" && this.retryUntil) {
      this.updateRetryButton();
      if (Date.now() >= this.retryUntil && !this.challenge) this.stopTick();
    }
  }

  private clearTokenTimer(): void {
    if (this.tokenTimer !== null) {
      clearTimeout(this.tokenTimer);
      this.tokenTimer = null;
    }
  }

  private clearToken(): void {
    this.token = null;
    this.tokenExpiresAt = 0;
    this.clearTokenTimer();
  }

  /** Token expiry fires expired() once but keeps the token until reset() is called. */
  private scheduleTokenExpiry(): void {
    this.clearTokenTimer();
    if (!this.tokenExpiresAt) return;
    const delay = this.tokenExpiresAt - Date.now();
    if (delay > 2147483647) return;
    this.tokenTimer = setTimeout(
      () => {
        this.tokenTimer = null;
        if (this.destroyed || !this.token) return;
        this.emit("expired");
      },
      Math.max(0, delay)
    ) as unknown as number;
  }

  private emit(name: "callback" | "expired" | "error", arg?: unknown): void {
    const cb = (this.opts as any)[name];
    if (typeof cb !== "function") return;
    try {
      cb(arg);
    } catch (e) {
      console.debug("[verity] " + name + " callback error", e);
    }
  }

  private async runSafely(fn: () => Promise<void> | void): Promise<void> {
    try {
      await fn();
    } catch (e) {
      this.unexpected(e);
    }
  }

  private unexpected(e: unknown): void {
    console.debug("[verity] unexpected error", e);
    if (this.destroyed) return;
    try {
      this.enterError("internal_error", this.t("errorGeneric"), this.challenge ? "verify" : "create", 0, true);
    } catch {
      /* ignore */
    }
  }
}

function resolveTarget(target: string | Element): HTMLElement | null {
  if (typeof target === "string") {
    try {
      return document.querySelector(target) as HTMLElement | null;
    } catch {
      return null;
    }
  }
  if (target && typeof target === "object" && (target as Node).nodeType === 1) return target as HTMLElement;
  return null;
}

function getInstance(target: string | Element): Widget | null {
  const el = resolveTarget(target);
  return el ? instances.get(el) || null : null;
}

export function renderWidget(target: string | Element, options: VerityOptions): VerityInstance {
  const el = resolveTarget(target);
  if (!el) throw new Error("Verity: target element not found");
  if (!options || typeof options !== "object" || !options.sitekey || typeof options.sitekey !== "string") {
    throw new Error("Verity: sitekey is required");
  }
  const prev = instances.get(el);
  if (prev) prev.destroy();
  const w = new Widget(el, { ...options });
  instances.set(el, w);
  return w;
}

export function resetWidget(target: string | Element): Promise<void> {
  const w = getInstance(target);
  return w ? w.reset() : Promise.resolve();
}

export function destroyWidget(target: string | Element): void {
  const w = getInstance(target);
  if (w) w.destroy();
}

export function getWidgetResponse(target: string | Element): string | null {
  const w = getInstance(target);
  return w ? w.getResponse() : null;
}

export { isLocaleCode, DEFAULT_RADIUS };
