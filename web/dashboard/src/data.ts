// Shared data model, defaults and tolerant response normalizers.
// Pure module: no DOM or network access, so it can be unit-tested directly.

import type { Thresholds } from "./format";

export type Obj = Record<string, unknown>;

export function asObj(v: unknown): Obj {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : {};
}
export function asArr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}
export function pickStr(o: Obj, key: string, fallback = ""): string {
  const v = o[key];
  return typeof v === "string" ? v : fallback;
}
export function pickNum(o: Obj, key: string, fallback = 0): number {
  const v = o[key];
  return typeof v === "number" && Number.isFinite(v) ? v : fallback;
}
export function pickBool(o: Obj, key: string, fallback = false): boolean {
  const v = o[key];
  return typeof v === "boolean" ? v : fallback;
}
export function pickStrArr(o: Obj, key: string, fallback: string[] = []): string[] {
  const v = o[key];
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : fallback;
}
export function pickNullableNum(o: Obj, key: string): number | null {
  const v = o[key];
  return typeof v === "number" && Number.isFinite(v) ? v : null;
}

export function clone<T>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T;
}

// ---------------------------------------------------------------------------
// Site config
// ---------------------------------------------------------------------------

export interface ColorConfig {
  primary: string;
  background: string;
  text: string;
  border: string;
  muted: string;
  success: string;
  error: string;
}
export type ColorKey = keyof ColorConfig;
export const COLOR_KEYS: ColorKey[] = ["primary", "background", "text", "border", "muted", "success", "error"];
export const COLOR_LABELS: Record<ColorKey, string> = {
  primary: "Primary",
  background: "Background",
  text: "Text",
  border: "Border",
  muted: "Muted text",
  success: "Success",
  error: "Error",
};

export interface WidgetConfig {
  theme: string;
  size: string;
  verification_mode: string;
  branding: boolean;
  locale: string;
  colors: ColorConfig;
  font: string;
  radius: number;
  logo: string;
  background: string;
}

export interface PoWConfig {
  difficulty: number;
}
export interface ArithmeticConfig {
  operations: string[];
  difficulty: string;
}
export interface ImageConfig {
  mode: string;
  categories: string[];
  packs: string[];
  grid_size: number;
  max_attempts: number;
}
export interface TextConfig {
  length: number;
  font: string;
  background: string;
  max_attempts: number;
}
export interface AudioConfig {
  language: string;
  length: number;
  max_attempts: number;
}
export interface ChallengeConfig {
  passive_approval: boolean;
  /** "" = adaptive; "auto" = any interactive challenge; or a provider type. */
  force_challenge: string;
  interactive_order: string[];
  strong_order: string[];
  audio_alternative: boolean;
  pow: PoWConfig;
  arithmetic: ArithmeticConfig;
  image: ImageConfig;
  text: TextConfig;
  audio: AudioConfig;
}

export interface RiskCollectors {
  useragent: boolean;
  headers: boolean;
  browser: boolean;
  session: boolean;
  behavior: boolean;
  network: boolean;
}
export type CollectorKey = keyof RiskCollectors;

export interface RiskConfig {
  thresholds: Thresholds;
  collectors: RiskCollectors;
  weight_overrides: Record<string, number>;
}

export interface SiteConfig {
  widget: WidgetConfig;
  challenge: ChallengeConfig;
  risk: RiskConfig;
  origins: string[];
  hostnames: string[];
}

export const IMAGE_CATEGORIES = ["animals", "vehicles", "food", "nature", "objects", "architecture", "household"] as const;
export const AUDIO_LANGUAGES = [
  { value: "en", label: "English" },
  { value: "hi", label: "Hindi" },
  { value: "es", label: "Spanish" },
  { value: "fr", label: "French" },
  { value: "de", label: "German" },
  { value: "pt", label: "Portuguese" },
] as const;
export const INTERACTIVE_TYPES = ["arithmetic", "image", "text", "audio"] as const;
export const ARITHMETIC_OPS = [
  { value: "add", label: "Addition" },
  { value: "sub", label: "Subtraction" },
  { value: "mul", label: "Multiplication" },
] as const;
export const TEXT_FONTS = [
  { value: "sans", label: "Sans" },
  { value: "mono", label: "Mono" },
  { value: "bold", label: "Bold" },
  { value: "mono-bold", label: "Mono bold" },
] as const;

export const COLLECTOR_META: { key: CollectorKey; name: string; signals: string[]; description: string }[] = [
  {
    key: "useragent",
    name: "User-Agent",
    signals: ["ua.present", "ua.automation", "ua.http_library", "ua.crawler", "ua.browser", "ua.os", "ua.consistency"],
    description: "Reads the User-Agent header for automation markers, HTTP-library signatures, crawler fingerprints and browser/OS consistency.",
  },
  {
    key: "headers",
    name: "HTTP headers",
    signals: ["headers.accept", "headers.accept_language", "headers.accept_encoding", "headers.sec_fetch", "headers.sec_ch_ua", "headers.consistency"],
    description: "Checks that browser-like requests carry the Accept, language, encoding, Fetch Metadata and client-hint headers a real browser sends.",
  },
  {
    key: "browser",
    name: "Browser capabilities",
    signals: ["browser.report", "browser.capabilities", "browser.init"],
    description: "Evaluates the widget's tiny telemetry claim: JavaScript, WebCrypto, Web Worker and initialization time. Treated as an unverified claim.",
  },
  {
    key: "session",
    name: "Session",
    signals: ["session.token", "session.cookie", "session.ua", "session.history"],
    description: "Looks at whether the session token is valid, whether the cookie matches, whether the User-Agent changed and whether the session has verified before.",
  },
  {
    key: "behavior",
    name: "Behavior",
    signals: [
      "behavior.challenge_rate",
      "behavior.request_rate",
      "behavior.failure_rate",
      "behavior.token_reuse",
      "behavior.fast_completion",
      "behavior.session_mismatch",
      "behavior.endpoint_abuse",
    ],
    description: "Recent per-session and per-IP counters: challenge velocity, failed attempts, implausibly fast solves, token reuse and mismatched sessions.",
  },
  {
    key: "network",
    name: "Network reputation",
    signals: ["network.reputation", "network.hosting", "network.vpn_proxy"],
    description: "Optional static reputation feeds for blocklists, hosting ranges and VPN/proxy exits. Requires a server-side feed; unavailable feeds never raise risk.",
  },
];

export function defaultWidgetConfig(): WidgetConfig {
  return {
    theme: "auto",
    size: "normal",
    verification_mode: "checkbox",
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
  };
}

export function defaultChallengeConfig(): ChallengeConfig {
  return {
    passive_approval: true,
    force_challenge: "",
    interactive_order: ["arithmetic", "image", "text"],
    strong_order: ["image", "text"],
    audio_alternative: true,
    pow: { difficulty: 18 },
    arithmetic: { operations: ["add", "sub", "mul"], difficulty: "easy" },
    image: { mode: "mixed", categories: [...IMAGE_CATEGORIES], packs: [], grid_size: 9, max_attempts: 3 },
    text: { length: 5, font: "sans", background: "light", max_attempts: 3 },
    audio: { language: "en", length: 5, max_attempts: 3 },
  };
}

export function defaultRiskConfig(): RiskConfig {
  return {
    thresholds: { passive_approve: 20, monitor: 40, challenge: 70, strong: 90 },
    collectors: { useragent: true, headers: true, browser: true, session: true, behavior: true, network: false },
    weight_overrides: {},
  };
}

export function defaultSiteConfig(): SiteConfig {
  return {
    widget: defaultWidgetConfig(),
    challenge: defaultChallengeConfig(),
    risk: defaultRiskConfig(),
    origins: [],
    hostnames: [],
  };
}

export function normalizeWidgetConfig(raw: unknown): WidgetConfig {
  const o = asObj(raw);
  const d = defaultWidgetConfig();
  const colors = asObj(o.colors);
  const out: WidgetConfig = {
    theme: pickStr(o, "theme", d.theme),
    size: pickStr(o, "size", d.size),
    verification_mode: pickStr(o, "verification_mode", d.verification_mode),
    branding: pickBool(o, "branding", d.branding),
    locale: pickStr(o, "locale", d.locale),
    colors: { ...d.colors },
    font: pickStr(o, "font", d.font),
    radius: pickNum(o, "radius", d.radius),
    logo: pickStr(o, "logo", d.logo),
    background: pickStr(o, "background", d.background),
  };
  for (const k of COLOR_KEYS) out.colors[k] = pickStr(colors, k, d.colors[k]);
  return out;
}

export function normalizeChallengeConfig(raw: unknown): ChallengeConfig {
  const o = asObj(raw);
  const d = defaultChallengeConfig();
  const pow = asObj(o.pow);
  const arith = asObj(o.arithmetic);
  const image = asObj(o.image);
  const text = asObj(o.text);
  const audio = asObj(o.audio);
  return {
    passive_approval: pickBool(o, "passive_approval", d.passive_approval),
    force_challenge: pickStr(o, "force_challenge", d.force_challenge),
    interactive_order: pickStrArr(o, "interactive_order", d.interactive_order),
    strong_order: pickStrArr(o, "strong_order", d.strong_order),
    audio_alternative: pickBool(o, "audio_alternative", d.audio_alternative),
    pow: { difficulty: pickNum(pow, "difficulty", d.pow.difficulty) },
    arithmetic: {
      operations: pickStrArr(arith, "operations", d.arithmetic.operations),
      difficulty: pickStr(arith, "difficulty", d.arithmetic.difficulty),
    },
    image: {
      mode: pickStr(image, "mode", d.image.mode),
      categories: pickStrArr(image, "categories", d.image.categories),
      packs: pickStrArr(image, "packs", d.image.packs),
      grid_size: pickNum(image, "grid_size", d.image.grid_size),
      max_attempts: pickNum(image, "max_attempts", d.image.max_attempts),
    },
    text: {
      length: pickNum(text, "length", d.text.length),
      font: pickStr(text, "font", d.text.font),
      background: pickStr(text, "background", d.text.background),
      max_attempts: pickNum(text, "max_attempts", d.text.max_attempts),
    },
    audio: {
      language: pickStr(audio, "language", d.audio.language),
      length: pickNum(audio, "length", d.audio.length),
      max_attempts: pickNum(audio, "max_attempts", d.audio.max_attempts),
    },
  };
}

export function normalizeRiskConfig(raw: unknown): RiskConfig {
  const o = asObj(raw);
  const d = defaultRiskConfig();
  const th = asObj(o.thresholds);
  const col = asObj(o.collectors);
  const weights: Record<string, number> = {};
  const rawWeights = asObj(o.weight_overrides);
  for (const [k, v] of Object.entries(rawWeights)) {
    if (typeof v === "number" && Number.isFinite(v)) weights[k] = v;
  }
  return {
    thresholds: {
      passive_approve: pickNum(th, "passive_approve", d.thresholds.passive_approve),
      monitor: pickNum(th, "monitor", d.thresholds.monitor),
      challenge: pickNum(th, "challenge", d.thresholds.challenge),
      strong: pickNum(th, "strong", d.thresholds.strong),
    },
    collectors: {
      useragent: pickBool(col, "useragent", d.collectors.useragent),
      headers: pickBool(col, "headers", d.collectors.headers),
      browser: pickBool(col, "browser", d.collectors.browser),
      session: pickBool(col, "session", d.collectors.session),
      behavior: pickBool(col, "behavior", d.collectors.behavior),
      network: pickBool(col, "network", d.collectors.network),
    },
    weight_overrides: weights,
  };
}

export function normalizeConfig(raw: unknown): SiteConfig {
  const o = asObj(raw);
  const d = defaultSiteConfig();
  return {
    widget: normalizeWidgetConfig(o.widget),
    challenge: normalizeChallengeConfig(o.challenge),
    risk: normalizeRiskConfig(o.risk),
    origins: pickStrArr(o, "origins", d.origins),
    hostnames: pickStrArr(o, "hostnames", d.hostnames),
  };
}

// ---------------------------------------------------------------------------
// Sites, keys, session
// ---------------------------------------------------------------------------

export interface Stats24h {
  requests_24h: number;
  verified_24h: number;
  passive_24h: number;
}

export interface SiteItem {
  id: string;
  name: string;
  created_at: string;
  updated_at: string;
  public_key: string;
  stats: Stats24h;
  /** True when the response actually carried 24h counters. */
  stats_known: boolean;
}

export interface KeyItem {
  id: string;
  public_key: string;
  created_at: string;
  revoked_at: string | null;
  active: boolean;
}

export interface SiteDetail extends SiteItem {
  keys: KeyItem[];
  config: SiteConfig;
  /** Asset pack names available to this site (built-in packs plus its uploads). */
  packs: string[];
}

export interface KeyPair {
  public_key: string;
  secret_key: string;
}

export interface Me {
  username: string;
  csrf_token: string;
  environment: string;
  version: string;
  base_url: string;
}

export interface LoginConfig {
  challenge_required: boolean;
  sitekey: string;
}

function normalizeStats(raw: unknown): Stats24h {
  const o = asObj(raw);
  return {
    requests_24h: pickNum(o, "requests_24h", 0),
    verified_24h: pickNum(o, "verified_24h", 0),
    passive_24h: pickNum(o, "passive_24h", 0),
  };
}

function extractKeys(raw: Obj): KeyItem[] {
  const list = asArr(raw.keys ?? raw.site_keys ?? (Array.isArray(raw) ? raw : []));
  return list.map((k) => {
    const o = asObj(k);
    const revoked = o.revoked_at;
    const revokedAt = typeof revoked === "string" && revoked ? revoked : null;
    return {
      id: pickStr(o, "id"),
      public_key: pickStr(o, "public_key"),
      created_at: pickStr(o, "created_at"),
      revoked_at: revokedAt,
      active: pickBool(o, "active", revokedAt === null),
    };
  });
}

function pickPublicKey(raw: Obj, base: Obj, keys: KeyItem[]): string {
  const candidates = [raw.public_key, raw.active_public_key, base.public_key, asObj(raw.key).public_key, asObj(raw.active_key).public_key];
  for (const c of candidates) if (typeof c === "string" && c) return c;
  const active = keys.find((k) => k.active);
  return active?.public_key ?? "";
}

export function normalizeSiteItem(raw: unknown, keys: KeyItem[] = []): SiteItem {
  const outer = asObj(raw);
  const base = asObj(outer.site ?? outer);
  const merged = { ...outer, ...base };
  const statsRaw = merged.stats_24h ?? merged.stats ?? merged.stats24h ?? null;
  const flatStats = "requests_24h" in merged || "verified_24h" in merged || "passive_24h" in merged;
  const stats = statsRaw
    ? normalizeStats(statsRaw)
    : {
        requests_24h: pickNum(merged, "requests_24h", 0),
        verified_24h: pickNum(merged, "verified_24h", 0),
        passive_24h: pickNum(merged, "passive_24h", 0),
      };
  return {
    id: pickStr(merged, "id"),
    name: pickStr(merged, "name"),
    created_at: pickStr(merged, "created_at"),
    updated_at: pickStr(merged, "updated_at", pickStr(merged, "created_at")),
    public_key: pickPublicKey(outer, base, keys),
    stats,
    stats_known: statsRaw !== null || flatStats,
  };
}

export function normalizeSiteList(raw: unknown): SiteItem[] {
  const o = asObj(raw);
  const list = Array.isArray(raw) ? raw : asArr(o.sites ?? o.items ?? o.data);
  return list.map((s) => normalizeSiteItem(s)).filter((s) => s.id !== "");
}

export function normalizeKeys(raw: unknown): KeyItem[] {
  if (Array.isArray(raw)) return extractKeys({ keys: raw });
  const o = asObj(raw);
  if (Array.isArray(o.keys)) return extractKeys(o);
  return extractKeys(asObj(o.site ?? o));
}

export function normalizeSiteDetail(raw: unknown): SiteDetail {
  const outer = asObj(raw);
  const base = asObj(outer.site ?? outer);
  const merged = { ...outer, ...base };
  const keys = normalizeKeys(outer.keys ? outer : base.keys ? base : { keys: [] });
  const item = normalizeSiteItem(merged, keys);
  const cfgRaw = outer.config ?? base.config ?? outer.site_config ?? null;
  const rawPacks = Array.isArray(outer.packs) ? outer.packs : Array.isArray(base.packs) ? base.packs : [];
  return {
    ...item,
    keys,
    packs: rawPacks.filter((p): p is string => typeof p === "string" && p.length > 0),
    config: normalizeConfig(cfgRaw && Object.keys(asObj(cfgRaw)).length > 0 ? cfgRaw : defaultSiteConfig()),
  };
}

export function normalizeKeyPair(raw: unknown): KeyPair {
  const outer = asObj(raw);
  // Real admin responses wrap the new pair as { keys: { key_id, public_key, secret_key } };
  // older/flat shapes ({ key }, { public_key }) are still accepted.
  const keys = asObj(outer.keys);
  const key = asObj(outer.key);
  const activeKey = asObj(outer.active_key);
  const public_key = pickStr(keys, "public_key") || pickStr(key, "public_key") || pickStr(outer, "public_key") || pickStr(activeKey, "public_key");
  const secret_key = pickStr(keys, "secret_key") || pickStr(key, "secret_key") || pickStr(outer, "secret_key") || pickStr(outer, "secret") || pickStr(activeKey, "secret_key");
  return { public_key, secret_key };
}

export function normalizeMe(raw: unknown): Me {
  const o = asObj(raw);
  return {
    username: pickStr(o, "username", "admin"),
    csrf_token: pickStr(o, "csrf_token"),
    environment: pickStr(o, "environment") || pickStr(o, "env") || pickStr(asObj(o.posture), "environment"),
    version: pickStr(o, "version") || pickStr(asObj(o.server), "version"),
    base_url: pickStr(o, "base_url"),
  };
}

export function normalizeCsrf(raw: unknown): { username: string; csrf_token: string } {
  const o = asObj(raw);
  return { username: pickStr(o, "username", "admin"), csrf_token: pickStr(o, "csrf_token") };
}

export function normalizeLoginConfig(raw: unknown): LoginConfig {
  const o = asObj(raw);
  return { challenge_required: pickBool(o, "challenge_required", false), sitekey: pickStr(o, "sitekey") };
}

// ---------------------------------------------------------------------------
// Analytics
// ---------------------------------------------------------------------------

export interface AnalyticsTotals {
  requests: number;
  challenges_issued: number;
  passive_approved: number;
  verified: number;
  failed: number;
  success_rate: number;
  blocked: number;
  rate_limited: number;
}
export interface SeriesPoint {
  t: number;
  requests: number;
  verified: number;
  failed: number;
  blocked: number;
  rate_limited: number;
}
export interface ChallengeTypeStat {
  type: string;
  issued: number;
  verified: number;
  failed: number;
  avg_verify_ms: number;
  p50_completion_ms: number | null;
  p95_completion_ms: number | null;
}
export interface RiskBandStat {
  band: string;
  count: number;
}
export interface ActionStat {
  action: string;
  count: number;
}
export interface Analytics {
  range: string;
  from: number;
  to: number;
  interval: string;
  totals: AnalyticsTotals;
  series: SeriesPoint[];
  challenge_types: ChallengeTypeStat[];
  risk_bands: RiskBandStat[];
  latency: { verify_p50_ms: number | null; verify_p95_ms: number | null };
  completion: { p50_ms: number | null; p95_ms: number | null };
  rate_limit_events: number;
  top_actions: ActionStat[];
}

export function normalizeAnalytics(raw: unknown): Analytics {
  const outer = asObj(raw);
  const o = asObj(outer.analytics ?? outer);
  const t = asObj(o.totals);
  const lat = asObj(o.latency);
  const comp = asObj(o.completion);
  return {
    range: pickStr(o, "range", "24h"),
    from: pickNum(o, "from", 0),
    to: pickNum(o, "to", 0),
    interval: pickStr(o, "interval", "hour"),
    totals: {
      requests: pickNum(t, "requests", 0),
      challenges_issued: pickNum(t, "challenges_issued", 0),
      passive_approved: pickNum(t, "passive_approved", 0),
      verified: pickNum(t, "verified", 0),
      failed: pickNum(t, "failed", 0),
      success_rate: pickNum(t, "success_rate", 0),
      blocked: pickNum(t, "blocked", 0),
      rate_limited: pickNum(t, "rate_limited", 0),
    },
    series: asArr(o.series).map((p) => {
      const s = asObj(p);
      return {
        t: pickNum(s, "t", 0),
        requests: pickNum(s, "requests", 0),
        verified: pickNum(s, "verified", 0),
        failed: pickNum(s, "failed", 0),
        blocked: pickNum(s, "blocked", 0),
        rate_limited: pickNum(s, "rate_limited", 0),
      };
    }),
    challenge_types: asArr(o.challenge_types).map((c) => {
      const s = asObj(c);
      return {
        type: pickStr(s, "type"),
        issued: pickNum(s, "issued", 0),
        verified: pickNum(s, "verified", 0),
        failed: pickNum(s, "failed", 0),
        avg_verify_ms: pickNum(s, "avg_verify_ms", 0),
        p50_completion_ms: pickNullableNum(s, "p50_completion_ms"),
        p95_completion_ms: pickNullableNum(s, "p95_completion_ms"),
      };
    }),
    risk_bands: asArr(o.risk_bands).map((b) => {
      const s = asObj(b);
      return { band: pickStr(s, "band"), count: pickNum(s, "count", 0) };
    }),
    latency: { verify_p50_ms: pickNullableNum(lat, "verify_p50_ms"), verify_p95_ms: pickNullableNum(lat, "verify_p95_ms") },
    completion: { p50_ms: pickNullableNum(comp, "p50_ms"), p95_ms: pickNullableNum(comp, "p95_ms") },
    rate_limit_events: pickNum(o, "rate_limit_events", 0),
    top_actions: asArr(o.top_actions).map((a) => {
      const s = asObj(a);
      return { action: pickStr(s, "action"), count: pickNum(s, "count", 0) };
    }),
  };
}

export function emptyAnalytics(range = "24h"): Analytics {
  return normalizeAnalytics({ range });
}

// ---------------------------------------------------------------------------
// Risk decisions
// ---------------------------------------------------------------------------

export interface Signal {
  name: string;
  category: string;
  value: unknown;
  confidence: number;
  available: boolean;
  explanation: string;
  disposition: string;
  points: number;
}

export interface RiskDecision {
  ts: string;
  site_id: string;
  session_id: string;
  challenge_id: string;
  action: string;
  score: number;
  band: string;
  signals: Signal[];
  summary: string;
}

export function normalizeSignal(raw: unknown): Signal {
  const o = asObj(raw);
  return {
    name: pickStr(o, "name"),
    category: pickStr(o, "category"),
    value: o.value,
    confidence: pickNum(o, "confidence", 0),
    available: pickBool(o, "available", true),
    explanation: pickStr(o, "explanation"),
    disposition: pickStr(o, "disposition", "unknown"),
    points: pickNum(o, "points", 0),
  };
}

export function normalizeDecisions(raw: unknown): RiskDecision[] {
  const o = asObj(raw);
  const list = Array.isArray(raw) ? raw : asArr(o.decisions ?? o.items ?? o.data);
  return list.map((d) => {
    const s = asObj(d);
    return {
      ts: pickStr(s, "ts", typeof s.ts === "number" ? String(s.ts) : ""),
      site_id: pickStr(s, "site_id"),
      session_id: pickStr(s, "session_id"),
      challenge_id: pickStr(s, "challenge_id"),
      action: pickStr(s, "action"),
      score: pickNum(s, "score", 0),
      band: pickStr(s, "band"),
      signals: asArr(s.signals).map(normalizeSignal),
      summary: pickStr(s, "summary"),
    };
  });
}

// ---------------------------------------------------------------------------
// Assets
// ---------------------------------------------------------------------------

export interface Asset {
  id: string;
  site_id: string | null;
  pack: string;
  category: string;
  label: string;
  mime: string;
  width: number;
  height: number;
  size_bytes: number;
  builtin: boolean;
  created_at: string;
}

export interface Quota {
  used: number;
  limit: number;
}

export interface AssetList {
  assets: Asset[];
  total: number;
  quota: Quota | null;
}

export interface UploadResult {
  imported: number;
  skipped: number;
  errors: string[];
}

export function normalizeAsset(raw: unknown): Asset {
  const o = asObj(raw);
  const siteId = typeof o.site_id === "string" && o.site_id ? o.site_id : null;
  return {
    id: pickStr(o, "id"),
    site_id: siteId,
    pack: pickStr(o, "pack"),
    category: pickStr(o, "category"),
    label: pickStr(o, "label"),
    mime: pickStr(o, "mime"),
    width: pickNum(o, "width", 0),
    height: pickNum(o, "height", 0),
    size_bytes: pickNum(o, "size_bytes", 0),
    builtin: pickBool(o, "builtin", siteId === null),
    created_at: pickStr(o, "created_at"),
  };
}

function normalizeQuota(raw: unknown): Quota | null {
  if (!raw || typeof raw !== "object") return null;
  const o = asObj(raw);
  const used = typeof o.used === "number" ? o.used : typeof o.count === "number" ? o.count : typeof o.used_count === "number" ? o.used_count : null;
  const limit = typeof o.limit === "number" ? o.limit : typeof o.max === "number" ? o.max : typeof o.cap === "number" ? o.cap : null;
  return used !== null && limit !== null ? { used, limit } : null;
}

export function normalizeAssetList(raw: unknown): AssetList {
  const o = asObj(raw);
  const list = Array.isArray(raw) ? raw : asArr(o.assets ?? o.items ?? o.data);
  const assets = list.map(normalizeAsset);
  const total = pickNum(o, "total", pickNum(o, "count", assets.length));
  let quota = normalizeQuota(o.quota);
  if (!quota && (typeof o.quota_used === "number" || typeof o.quota_limit === "number")) {
    quota = { used: pickNum(o, "quota_used", assets.length), limit: pickNum(o, "quota_limit", 500) };
  }
  return { assets, total: Math.max(total, assets.length), quota };
}

export function normalizeUploadResult(raw: unknown): UploadResult {
  const o = asObj(raw);
  const rawErrors = asArr(o.errors);
  const errors = rawErrors
    .map((e) => (typeof e === "string" ? e : pickStr(asObj(e), "message") || pickStr(asObj(e), "error")))
    .filter((e) => e !== "");
  if (typeof o.imported === "number" || typeof o.skipped === "number") {
    return { imported: pickNum(o, "imported", 0), skipped: pickNum(o, "skipped", 0), errors };
  }
  if (o.asset && typeof o.asset === "object") {
    return { imported: pickNum(o, "imported", rawErrors.length ? 0 : 1), skipped: pickNum(o, "skipped", 0), errors };
  }
  return { imported: pickNum(o, "imported", pickNum(o, "imported_count", 0)), skipped: pickNum(o, "skipped", pickNum(o, "skipped_count", 0)), errors };
}

// ---------------------------------------------------------------------------
// Security
// ---------------------------------------------------------------------------

export interface AuditEntry {
  id: string;
  ts: string;
  site_id: string;
  actor: string;
  event: string;
  level: string;
  message: string;
  data: unknown;
}

export interface SecurityPosture {
  environment: string;
  base_url: string;
  tls_mode: string;
  https: boolean | null;
  admin_username: string;
  admin_password_source: string;
  token_ttl_seconds: number | null;
  session_ttl_seconds: number | null;
  trusted_proxies: number | null;
  cookie_secure: boolean | null;
  cookie_samesite: string;
  rate_limits: { key: string; value: number }[];
  audit_retention_days: number | null;
  version: string;
  network_feeds: number | null;
  login_challenge_enabled: boolean;
}

export interface SecurityInfo {
  posture: SecurityPosture;
  audit: AuditEntry[];
}

function optNum(o: Obj, key: string): number | null {
  const v = o[key];
  if (typeof v === "number" && Number.isFinite(v)) return v;
  return null;
}
function optBool(o: Obj, key: string): boolean | null {
  const v = o[key];
  return typeof v === "boolean" ? v : null;
}

export function normalizeAuditEntry(raw: unknown): AuditEntry {
  const o = asObj(raw);
  const id = typeof o.id === "number" ? String(o.id) : pickStr(o, "id");
  return {
    id,
    ts: pickStr(o, "ts", typeof o.ts === "number" ? String(o.ts) : ""),
    site_id: pickStr(o, "site_id"),
    actor: pickStr(o, "actor"),
    event: pickStr(o, "event"),
    level: pickStr(o, "level", "info").toLowerCase(),
    message: pickStr(o, "message"),
    data: o.data ?? null,
  };
}

export function normalizeSecurity(raw: unknown): SecurityInfo {
  const outer = asObj(raw);
  const p = asObj(outer.posture);
  const rl = asObj(p.rate_limits);
  const rate_limits = Object.entries(rl)
    .filter((entry): entry is [string, number] => typeof entry[1] === "number" && Number.isFinite(entry[1]))
    .map(([key, value]) => ({ key, value }));
  const trustedRaw = p.trusted_proxies;
  const trusted_proxies = typeof trustedRaw === "number" ? trustedRaw : Array.isArray(trustedRaw) ? trustedRaw.length : null;
  const feedsRaw = p.network_feeds;
  const network_feeds = typeof feedsRaw === "number" ? feedsRaw : Array.isArray(feedsRaw) ? feedsRaw.length : null;
  const auditRaw = outer.audit ?? outer.audit_logs ?? outer.audit_log ?? [];
  const auditList = Array.isArray(auditRaw) ? auditRaw : asArr(asObj(auditRaw).entries ?? asObj(auditRaw).items);
  return {
    posture: {
      environment: pickStr(p, "environment"),
      base_url: pickStr(p, "base_url"),
      tls_mode: pickStr(p, "tls_mode"),
      https: optBool(p, "https"),
      admin_username: pickStr(p, "admin_username"),
      admin_password_source: pickStr(p, "admin_password_source"),
      token_ttl_seconds: optNum(p, "token_ttl_seconds"),
      session_ttl_seconds: optNum(p, "session_ttl_seconds"),
      trusted_proxies,
      cookie_secure: optBool(p, "cookie_secure"),
      cookie_samesite: pickStr(p, "cookie_samesite"),
      rate_limits,
      audit_retention_days: optNum(p, "audit_retention_days"),
      version: pickStr(p, "version"),
      network_feeds,
      login_challenge_enabled: pickBool(p, "login_challenge_enabled", false),
    },
    audit: auditList.map(normalizeAuditEntry),
  };
}

export const RATE_LIMIT_LABELS: Record<string, { label: string; unit: string }> = {
  challenge_per_minute_ip: { label: "Challenge creation", unit: "per IP" },
  challenge_per_minute_session: { label: "Challenge creation", unit: "per session" },
  verify_per_minute_session: { label: "Challenge verification", unit: "per session" },
  verify_per_minute_ip: { label: "Challenge verification", unit: "per IP" },
  siteverify_per_minute: { label: "Server-side token redemption", unit: "per site" },
  admin_login_per_minute: { label: "Admin sign-in attempts", unit: "per IP" },
};
