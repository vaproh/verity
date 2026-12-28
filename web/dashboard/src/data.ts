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

export type WidgetTrigger = "inline" | "floating";
export type WidgetDensity = "compact" | "comfortable" | "spacious";
export type WidgetShape = "rounded" | "square" | "pill";
export type WidgetPosition = "bottom-right" | "bottom-left" | "top-right" | "top-left";
export const WIDGET_TRIGGERS: { value: WidgetTrigger; label: string }[] = [
  { value: "inline", label: "Inline box" },
  { value: "floating", label: "Floating button" },
];
export const WIDGET_DENSITIES: { value: WidgetDensity; label: string }[] = [
  { value: "compact", label: "Compact" },
  { value: "comfortable", label: "Comfortable" },
  { value: "spacious", label: "Spacious" },
];
export const WIDGET_SHAPES: { value: WidgetShape; label: string }[] = [
  { value: "rounded", label: "Rounded" },
  { value: "square", label: "Square" },
  { value: "pill", label: "Pill" },
];
export const WIDGET_POSITIONS: { value: WidgetPosition; label: string }[] = [
  { value: "bottom-right", label: "Bottom right" },
  { value: "bottom-left", label: "Bottom left" },
  { value: "top-right", label: "Top right" },
  { value: "top-left", label: "Top left" },
];

export interface WidgetConfig {
  theme: string;
  size: string;
  verification_mode: string;
  trigger: WidgetTrigger;
  density: WidgetDensity;
  shape: WidgetShape;
  position: WidgetPosition;
  accent: string;
  success_animation: boolean;
  branding: boolean;
  locale: string;
  colors: ColorConfig;
  font: string;
  radius: number;
  logo: string;
  background: string;
}

// ---------------------------------------------------------------------------
// v3 policy rules (expression-based access policies)
// ---------------------------------------------------------------------------

export type PolicyAction = "allow" | "challenge" | "block" | "flag" | "harder" | "limited" | "maze" | "weigh";
export const POLICY_ACTIONS: { value: PolicyAction; label: string; description: string }[] = [
  { value: "allow", label: "Allow", description: "Let the request through without a challenge." },
  { value: "challenge", label: "Challenge", description: "Ask for a standard interactive or silent challenge." },
  { value: "block", label: "Block", description: "Reject the request immediately (429)." },
  { value: "flag", label: "Flag", description: "Allow the request but mark it and record an audit signal." },
  { value: "harder", label: "Harder", description: "Raise the verification difficulty for this request." },
  { value: "limited", label: "Limited", description: "Allow with a stricter rate limit." },
  { value: "maze", label: "Maze", description: "Serve a slow, tar-pit challenge to waste automation time." },
  { value: "weigh", label: "Weigh", description: "Defer the outcome to the adaptive risk score." },
];
export const POLICY_PROVIDERS: { value: string; label: string }[] = [
  { value: "", label: "Default" },
  { value: "pow", label: "Proof of work" },
  { value: "auto", label: "Auto" },
  { value: "image", label: "Image" },
  { value: "text", label: "Text" },
  { value: "arithmetic", label: "Arithmetic" },
  { value: "audio", label: "Audio" },
];
export const POLICY_DEFAULT_ACTIONS: { value: PolicyAction; label: string }[] = POLICY_ACTIONS.filter((a) =>
  ["allow", "challenge", "block", "flag", "maze"].includes(a.value),
);

export interface PolicyLimits {
  per_minute: number;
  per_hour: number;
  per_day: number;
}

export interface PolicyRule {
  id: string;
  description: string;
  priority: number;
  enabled: boolean;
  expression: string;
  action: PolicyAction;
  weight: number;
  challenge_provider: string;
  harder: number;
  limits: PolicyLimits;
  reason: string;
}

export interface PolicyConfig {
  version: number;
  default_action: PolicyAction;
  rules: PolicyRule[];
  shared_lists: Record<string, string[]>;
  weights: Record<string, number>;
}

export interface FormProxyConfig {
  enabled: boolean;
  destination: string;
  forward_ip: boolean;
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
export type CognitiveChain = 1 | 2;
export const COGNITIVE_FAMILIES = [
  { value: "hidden_clicks", label: "Hidden object count", description: "Count how many hidden objects appear in the scene." },
  { value: "path_trace", label: "Trace the line", description: "Follow a tangled line to find where it ends." },
  { value: "rotate_match", label: "Match rotation", description: "Pick the shape that matches after it is rotated." },
  { value: "click_order", label: "Order by size", description: "Click the shapes in order from smallest to largest." },
  { value: "dot_count", label: "Count the shapes", description: "Count the shapes shown and choose the right number." },
  { value: "block_fit", label: "Complete the pattern", description: "Choose the block that completes the pattern." },
  { value: "slider_fit", label: "Slide to fit", description: "Slide the puzzle piece into the matching gap." },
  { value: "sequence_recall", label: "Sequence recall", description: "Tiles light in order; click them in the same order." },
] as const;
export function validCognitiveFamilies(families: readonly string[]): boolean {
  return (
    families.length <= COGNITIVE_FAMILIES.length &&
    new Set(families).size === families.length &&
    families.every((f) => COGNITIVE_FAMILIES.some((x) => x.value === f))
  );
}
export const COGNITIVE_CHAINS: { value: CognitiveChain; label: string }[] = [
  { value: 1, label: "Single puzzle" },
  { value: 2, label: "Two-puzzle chain" },
];
export interface CognitiveConfig {
  families: string[];
  chain: CognitiveChain;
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
  cognitive: CognitiveConfig;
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

export type MinAssurance = "any" | "pow" | "interactive" | "strong";
export type BindRemoteIp = "off" | "exact" | "subnet";

export interface ActionPolicy {
  min_assurance: MinAssurance;
  token_ttl_seconds: number;
  bind_remoteip: BindRemoteIp;
  max_per_minute: number;
  max_per_hour: number;
  max_per_day: number;
}

export interface ActionPolicies {
  default: ActionPolicy;
  actions: Record<string, ActionPolicy>;
}

export type AgentAction = "allow" | "limited" | "challenge" | "block";
export type ChallengeProvider = "pow" | "auto";

export interface AgentRule {
  match: { category?: string; crawler?: string; verified?: boolean | null };
  action: AgentAction;
  limits?: { per_minute?: number; per_day?: number };
  challenge_provider?: ChallengeProvider;
}

export interface AgentPolicy {
  enabled: boolean;
  default_action: AgentAction;
  default_challenge_provider: ChallengeProvider;
  rules: AgentRule[];
}

export const MIN_ASSURANCE_OPTIONS: { value: MinAssurance; label: string }[] = [
  { value: "any", label: "Any" },
  { value: "pow", label: "Proof of work" },
  { value: "interactive", label: "Interactive" },
  { value: "strong", label: "Strong" },
];
export const BIND_REMOTEIP_OPTIONS: { value: BindRemoteIp; label: string }[] = [
  { value: "off", label: "Off" },
  { value: "exact", label: "Exact" },
  { value: "subnet", label: "Subnet" },
];
export const AGENT_CATEGORIES = [
  "ai_search",
  "ai_training",
  "ai_crawler_other",
  "search_engine",
  "browser_automation",
  "scanner",
  "http_library",
  "unknown_agent",
] as const;
export const AGENT_ACTIONS: { value: AgentAction; label: string }[] = [
  { value: "allow", label: "Allow" },
  { value: "limited", label: "Limited" },
  { value: "challenge", label: "Challenge" },
  { value: "block", label: "Block" },
];
export const CHALLENGE_PROVIDERS: { value: ChallengeProvider; label: string }[] = [
  { value: "pow", label: "Proof of work" },
  { value: "auto", label: "Auto" },
];

export type TrafficMode = "normal" | "guarded" | "under_attack" | "block_new";
export const TRAFFIC_MODES: { value: TrafficMode; label: string }[] = [
  { value: "normal", label: "Normal" },
  { value: "guarded", label: "Guarded" },
  { value: "under_attack", label: "Under attack" },
  { value: "block_new", label: "Block new" },
];

export interface TrafficState {
  mode: TrafficMode;
  auto: boolean;
}

export type IntegrityKind = "field" | "link" | "marker";
export const INTEGRITY_KINDS: { value: IntegrityKind; label: string }[] = [
  { value: "field", label: "Field" },
  { value: "link", label: "Link" },
  { value: "marker", label: "Marker" },
];

export interface IntegrityItem {
  id: string;
  label: string;
  kind: IntegrityKind;
  token: string;
  url: string;
  hits: number;
  created_at: string;
  expires_at: string | null;
}

export interface SiteConfig {
  widget: WidgetConfig;
  challenge: ChallengeConfig;
  risk: RiskConfig;
  action_policy: ActionPolicies;
  agent_policy: AgentPolicy;
  policies: PolicyConfig;
  form_proxy: FormProxyConfig;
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
export const INTERACTIVE_TYPES = ["arithmetic", "image", "text", "audio", "cognitive"] as const;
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
    trigger: "inline",
    density: "comfortable",
    shape: "rounded",
    position: "bottom-right",
    accent: "",
    success_animation: true,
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
    strong_order: ["cognitive", "image", "text"],
    audio_alternative: true,
    pow: { difficulty: 8 },
    arithmetic: { operations: ["add", "sub", "mul"], difficulty: "easy" },
    image: { mode: "mixed", categories: [...IMAGE_CATEGORIES], packs: [], grid_size: 9, max_attempts: 3 },
    text: { length: 5, font: "sans", background: "light", max_attempts: 3 },
    audio: { language: "en", length: 5, max_attempts: 3 },
    cognitive: { families: [], chain: 1, max_attempts: 3 },
  };
}

export function defaultRiskConfig(): RiskConfig {
  return {
    thresholds: { passive_approve: 20, monitor: 40, challenge: 70, strong: 90 },
    collectors: { useragent: true, headers: true, browser: true, session: true, behavior: true, network: false },
    weight_overrides: {},
  };
}

export function defaultActionPolicy(): ActionPolicy {
  return { min_assurance: "pow", token_ttl_seconds: 120, bind_remoteip: "off", max_per_minute: 60, max_per_hour: 1000, max_per_day: 10000 };
}

export function defaultActionPolicies(): ActionPolicies {
  return { default: defaultActionPolicy(), actions: {} };
}

export function defaultAgentPolicy(): AgentPolicy {
  return {
    enabled: true,
    default_action: "challenge",
    default_challenge_provider: "pow",
    rules: [
      { match: { category: "ai_training" }, action: "block" },
      { match: { category: "ai_search", verified: false }, action: "challenge", challenge_provider: "pow" },
      { match: { category: "search_engine", verified: false }, action: "challenge", challenge_provider: "pow" },
      { match: { category: "ai_search", verified: true }, action: "limited", limits: { per_minute: 60, per_day: 10000 } },
      { match: { category: "search_engine", verified: true }, action: "limited", limits: { per_minute: 60, per_day: 10000 } },
    ],
  };
}

export function defaultPolicyConfig(): PolicyConfig {
  return { version: 0, default_action: "allow", rules: [], shared_lists: {}, weights: {} };
}

export function defaultFormProxyConfig(): FormProxyConfig {
  return { enabled: false, destination: "", forward_ip: false };
}

export function defaultSiteConfig(): SiteConfig {
  return {
    widget: defaultWidgetConfig(),
    challenge: defaultChallengeConfig(),
    risk: defaultRiskConfig(),
    action_policy: defaultActionPolicies(),
    agent_policy: defaultAgentPolicy(),
    policies: defaultPolicyConfig(),
    form_proxy: defaultFormProxyConfig(),
    origins: [],
    hostnames: [],
  };
}

function pickOne<T extends string>(o: Obj, key: string, allowed: readonly string[], fallback: T): T {
  const v = o[key];
  return typeof v === "string" && allowed.includes(v) ? (v as T) : fallback;
}

export function normalizePolicyRule(raw: unknown, index = 0): PolicyRule {
  const o = asObj(raw);
  const action = pickOne<PolicyAction>(
    o,
    "action",
    POLICY_ACTIONS.map((a) => a.value),
    "challenge",
  );
  const harderRaw = pickNum(o, "harder", 1);
  const lim = asObj(o.limits);
  const weightRaw = pickNum(o, "weight", 1);
  return {
    id: pickStr(o, "id") || `rule_${index + 1}`,
    description: pickStr(o, "description"),
    priority: Math.max(0, Math.floor(pickNum(o, "priority", index + 1))),
    enabled: pickBool(o, "enabled", true),
    expression: pickStr(o, "expression"),
    action,
    weight: Number.isFinite(weightRaw) ? Math.min(10, Math.max(0, weightRaw)) : 1,
    challenge_provider: pickStr(o, "challenge_provider"),
    harder: Number.isFinite(harderRaw) ? Math.min(5, Math.max(0, Math.floor(harderRaw))) : 1,
    limits: {
      per_minute: Math.max(0, Math.floor(pickNum(lim, "per_minute", 60))),
      per_hour: Math.max(0, Math.floor(pickNum(lim, "per_hour", 1000))),
      per_day: Math.max(0, Math.floor(pickNum(lim, "per_day", 10000))),
    },
    reason: pickStr(o, "reason"),
  };
}

export function normalizePolicyConfig(raw: unknown): PolicyConfig {
  const o = asObj(raw);
  const d = defaultPolicyConfig();
  const shared: Record<string, string[]> = {};
  for (const [name, list] of Object.entries(asObj(o.shared_lists))) {
    if (!name) continue;
    if (Array.isArray(list)) shared[name] = list.filter((x): x is string => typeof x === "string");
  }
  const weights: Record<string, number> = {};
  for (const [name, val] of Object.entries(asObj(o.weights))) {
    if (name && typeof val === "number" && Number.isFinite(val)) weights[name] = val;
  }
  const versionRaw = pickNum(o, "version", d.version);
  return {
    version: Number.isInteger(versionRaw) && versionRaw >= 0 ? versionRaw : d.version,
    default_action: pickOne<PolicyAction>(
      o,
      "default_action",
      POLICY_DEFAULT_ACTIONS.map((a) => a.value),
      d.default_action,
    ),
    rules: Array.isArray(o.rules) ? o.rules.map(normalizePolicyRule) : [],
    shared_lists: shared,
    weights,
  };
}

export function normalizeFormProxyConfig(raw: unknown): FormProxyConfig {
  const o = asObj(raw);
  const d = defaultFormProxyConfig();
  return {
    enabled: pickBool(o, "enabled", d.enabled),
    destination: pickStr(o, "destination", d.destination).slice(0, 512),
    forward_ip: pickBool(o, "forward_ip", d.forward_ip),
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
    trigger: pickOne<WidgetTrigger>(o, "trigger", ["inline", "floating", "default"], d.trigger) === "floating" ? "floating" : "inline",
    density: pickOne<WidgetDensity>(o, "density", ["compact", "comfortable", "spacious"], d.density),
    shape: pickOne<WidgetShape>(o, "shape", ["rounded", "square", "pill"], d.shape),
    position: pickOne<WidgetPosition>(o, "position", ["bottom-right", "bottom-left", "top-right", "top-left"], d.position),
    accent: /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/.test(pickStr(o, "accent")) ? pickStr(o, "accent") : "",
    success_animation: pickBool(o, "success_animation", d.success_animation),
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
  const cognitive = asObj(o.cognitive);
  const seenFamilies = new Set<string>();
  const families = pickStrArr(cognitive, "families", d.cognitive.families).filter((f) => {
    if (seenFamilies.has(f) || !COGNITIVE_FAMILIES.some((x) => x.value === f)) return false;
    seenFamilies.add(f);
    return true;
  });
  const chain = pickNum(cognitive, "chain", d.cognitive.chain) === 2 ? 2 : 1;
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
    cognitive: {
      families,
      chain,
      max_attempts: pickNum(cognitive, "max_attempts", d.cognitive.max_attempts),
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

function pickEnum<T extends string>(o: Obj, key: string, allowed: readonly { value: T }[], fallback: T): T {
  const v = o[key];
  return typeof v === "string" && allowed.some((x) => x.value === v) ? (v as T) : fallback;
}

export function normalizeActionPolicy(raw: unknown, fallback: ActionPolicy = defaultActionPolicy()): ActionPolicy {
  const o = asObj(raw);
  return {
    min_assurance: pickEnum(o, "min_assurance", MIN_ASSURANCE_OPTIONS, fallback.min_assurance),
    token_ttl_seconds: pickNum(o, "token_ttl_seconds", fallback.token_ttl_seconds),
    bind_remoteip: pickEnum(o, "bind_remoteip", BIND_REMOTEIP_OPTIONS, fallback.bind_remoteip),
    max_per_minute: pickNum(o, "max_per_minute", fallback.max_per_minute),
    max_per_hour: pickNum(o, "max_per_hour", fallback.max_per_hour),
    max_per_day: pickNum(o, "max_per_day", fallback.max_per_day),
  };
}

export function normalizeActionPolicies(raw: unknown): ActionPolicies {
  const o = asObj(raw);
  const d = defaultActionPolicies();
  const actions: Record<string, ActionPolicy> = {};
  for (const [name, p] of Object.entries(asObj(o.actions))) {
    if (name) actions[name] = normalizeActionPolicy(p, d.default);
  }
  return { default: normalizeActionPolicy(o.default, d.default), actions };
}

export function normalizeAgentRule(raw: unknown): AgentRule {
  const o = asObj(raw);
  const m = asObj(o.match);
  const match: AgentRule["match"] = {};
  if (typeof m.category === "string" && m.category) match.category = m.category;
  if (typeof m.crawler === "string" && m.crawler) match.crawler = m.crawler;
  if (typeof m.verified === "boolean") match.verified = m.verified;
  const action = pickEnum<AgentAction>(o, "action", AGENT_ACTIONS, "challenge");
  const rule: AgentRule = { match, action };
  const lim = asObj(o.limits);
  const limits: { per_minute?: number; per_day?: number } = {};
  if (typeof lim.per_minute === "number" && Number.isFinite(lim.per_minute)) limits.per_minute = lim.per_minute;
  if (typeof lim.per_day === "number" && Number.isFinite(lim.per_day)) limits.per_day = lim.per_day;
  if (Object.keys(limits).length > 0) rule.limits = limits;
  if (o.challenge_provider !== undefined) {
    rule.challenge_provider = pickEnum<ChallengeProvider>(o, "challenge_provider", CHALLENGE_PROVIDERS, "pow");
  }
  return rule;
}

export function normalizeAgentPolicy(raw: unknown): AgentPolicy {
  const o = asObj(raw);
  const d = defaultAgentPolicy();
  return {
    enabled: pickBool(o, "enabled", d.enabled),
    default_action: pickEnum<AgentAction>(o, "default_action", AGENT_ACTIONS, d.default_action),
    default_challenge_provider: pickEnum<ChallengeProvider>(o, "default_challenge_provider", CHALLENGE_PROVIDERS, d.default_challenge_provider),
    rules: Array.isArray(o.rules) ? o.rules.map(normalizeAgentRule) : d.rules.map(normalizeAgentRule),
  };
}

export function normalizeTraffic(raw: unknown): TrafficState {
  const o = asObj(raw);
  const mode = pickEnum<TrafficMode>(o, "mode", TRAFFIC_MODES, "normal");
  return { mode, auto: pickBool(o, "auto", true) };
}

export interface AgentSummary {
  blocked: number;
  limited: number;
  challenged: number;
  allowed: number;
}

export interface AgentClassification {
  class: string;
  crawler: string;
  verified: boolean;
  hosting: boolean;
  proxy: boolean;
}

export interface AgentDecision {
  action: AgentAction;
  challenge_provider: string;
  matched_rule_index: number;
  limits?: { per_minute?: number; per_day?: number };
}

export interface AgentSimulation {
  classification: AgentClassification;
  decision: AgentDecision;
  traffic: TrafficState;
}

export function normalizeAgentSummary(raw: unknown): AgentSummary {
  const o = asObj(raw);
  const count = (key: string): number => Math.max(0, Math.floor(pickNum(o, key, 0)));
  return { blocked: count("blocked"), limited: count("limited"), challenged: count("challenged"), allowed: count("allowed") };
}

export function normalizeAgentSimulation(raw: unknown): AgentSimulation {
  const o = asObj(raw);
  const c = asObj(o.classification);
  const d = asObj(o.decision);
  const decision: AgentDecision = {
    action: pickEnum<AgentAction>(d, "action", AGENT_ACTIONS, "allow"),
    challenge_provider: pickStr(d, "challenge_provider"),
    matched_rule_index: Math.floor(pickNum(d, "matched_rule_index", -1)),
  };
  const lim = asObj(d.limits);
  const limits: { per_minute?: number; per_day?: number } = {};
  if (typeof lim.per_minute === "number" && Number.isFinite(lim.per_minute)) limits.per_minute = lim.per_minute;
  if (typeof lim.per_day === "number" && Number.isFinite(lim.per_day)) limits.per_day = lim.per_day;
  if (Object.keys(limits).length > 0) decision.limits = limits;
  return {
    classification: {
      class: pickStr(c, "class"),
      crawler: pickStr(c, "crawler"),
      verified: pickBool(c, "verified", false),
      hosting: pickBool(c, "hosting", false),
      proxy: pickBool(c, "proxy", false),
    },
    decision,
    traffic: normalizeTraffic(o.traffic),
  };
}

export function normalizeIntegrityItem(raw: unknown): IntegrityItem {
  const o = asObj(raw);
  const expires = o.expires_at;
  return {
    id: pickStr(o, "id"),
    label: pickStr(o, "label"),
    kind: pickEnum<IntegrityKind>(o, "kind", INTEGRITY_KINDS, "field"),
    token: pickStr(o, "token"),
    url: pickStr(o, "url"),
    hits: pickNum(o, "hits", 0),
    created_at: pickStr(o, "created_at"),
    expires_at: typeof expires === "string" && expires ? expires : null,
  };
}

export function normalizeIntegrityList(raw: unknown): IntegrityItem[] {
  const o = asObj(raw);
  const list = Array.isArray(raw) ? raw : asArr(o.items ?? o.data);
  return list.map(normalizeIntegrityItem).filter((item) => item.id !== "");
}

export function normalizeConfig(raw: unknown): SiteConfig {
  const o = asObj(raw);
  const d = defaultSiteConfig();
  return {
    widget: normalizeWidgetConfig(o.widget),
    challenge: normalizeChallengeConfig(o.challenge),
    risk: normalizeRiskConfig(o.risk),
    action_policy: normalizeActionPolicies(o.action_policy ?? d.action_policy),
    agent_policy: normalizeAgentPolicy(o.agent_policy ?? d.agent_policy),
    policies: normalizePolicyConfig(o.policies ?? o.policy ?? d.policies),
    form_proxy: normalizeFormProxyConfig(o.form_proxy ?? d.form_proxy),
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
  traffic: TrafficState;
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
  const trafficRaw = outer.traffic ?? base.traffic ?? null;
  const rawPacks = Array.isArray(outer.packs) ? outer.packs : Array.isArray(base.packs) ? base.packs : [];
  const cfgObj = asObj(cfgRaw);
  const hasCfg = Object.keys(cfgObj).length > 0;
  return {
    ...item,
    keys,
    packs: rawPacks.filter((p): p is string => typeof p === "string" && p.length > 0),
    config: normalizeConfig(hasCfg ? cfgRaw : defaultSiteConfig()),
    traffic: normalizeTraffic(trafficRaw ?? undefined),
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
export interface BreakdownRow {
  key: string;
  count: number;
}
export interface AnalyticsBreakdowns {
  countries: BreakdownRow[];
  networks: BreakdownRow[];
  risk_flags: BreakdownRow[];
  agents: BreakdownRow[];
  failure_reasons: BreakdownRow[];
  browsers: BreakdownRow[];
  os: BreakdownRow[];
  devices: BreakdownRow[];
}
export interface AnalyticsComparison {
  requests: number;
  verified: number;
  success_rate: number;
  blocked: number;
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
  breakdowns: AnalyticsBreakdowns;
  comparison: AnalyticsComparison | null;
}

export function emptyBreakdowns(): AnalyticsBreakdowns {
  return { countries: [], networks: [], risk_flags: [], agents: [], failure_reasons: [], browsers: [], os: [], devices: [] };
}

function normalizeBreakdown(raw: unknown): BreakdownRow[] {
  return asArr(raw)
    .map((r) => {
      const o = asObj(r);
      return { key: pickStr(o, "key") || pickStr(o, "name") || pickStr(o, "band"), count: pickNum(o, "count", 0) };
    })
    .filter((r) => r.key !== "")
    .sort((a, b) => b.count - a.count);
}

function normalizeAnalyticsBreakdowns(raw: unknown): AnalyticsBreakdowns {
  const o = asObj(raw);
  return {
    countries: normalizeBreakdown(o.countries),
    networks: normalizeBreakdown(o.networks),
    risk_flags: normalizeBreakdown(o.risk_flags),
    agents: normalizeBreakdown(o.agents),
    failure_reasons: normalizeBreakdown(o.failure_reasons),
    browsers: normalizeBreakdown(o.browsers),
    os: normalizeBreakdown(o.os),
    devices: normalizeBreakdown(o.devices),
  };
}

export function normalizeAnalytics(raw: unknown): Analytics {
  const outer = asObj(raw);
  const o = asObj(outer.analytics ?? outer);
  const t = asObj(o.totals);
  const lat = asObj(o.latency);
  const comp = asObj(o.completion);
  const cmpRaw = o.comparison ?? o.previous;
  const cmpObj = asObj(cmpRaw);
  const comparison: AnalyticsComparison | null =
    Array.isArray(cmpRaw) || Object.keys(cmpObj).length === 0
      ? null
      : {
          requests: pickNum(cmpObj, "requests", 0),
          verified: pickNum(cmpObj, "verified", 0),
          success_rate: pickNum(cmpObj, "success_rate", 0),
          blocked: pickNum(cmpObj, "blocked", 0),
        };
  return {
    breakdowns: normalizeAnalyticsBreakdowns(o.breakdowns),
    comparison,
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
  digest: string;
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
    digest: pickStr(o, "digest") || pickStr(o, "sha3_512"),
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
  ip_anonymization: boolean;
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
      ip_anonymization: pickBool(p, "ip_anonymization", true),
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

// ---------------------------------------------------------------------------
// Integrations, scoped API keys, webhooks, share links, edge, accounts
// ---------------------------------------------------------------------------

export type ApiKeyScope = "read" | "site" | "full";
export const API_KEY_SCOPES: { value: ApiKeyScope; label: string; description: string }[] = [
  { value: "read", label: "Read", description: "Read analytics, decisions and configuration. No mutations." },
  { value: "site", label: "Site", description: "Rotate keys, update config and manage assets for permitted sites." },
  { value: "full", label: "Full", description: "Everything the console can do, including site and security changes." },
];

export interface ApiKeyItem {
  id: string;
  name: string;
  prefix: string;
  scope: ApiKeyScope;
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
  active: boolean;
}

export interface ApiKeyCreated {
  key: ApiKeyItem;
  token: string;
}

export function normalizeApiKeyItem(raw: unknown): ApiKeyItem {
  const o = asObj(raw);
  const revoked = typeof o.revoked_at === "string" && o.revoked_at ? o.revoked_at : null;
  return {
    id: pickStr(o, "id"),
    name: pickStr(o, "name", "Untitled key"),
    prefix: pickStr(o, "prefix"),
    scope: pickOne<ApiKeyScope>(
      o,
      "scope",
      API_KEY_SCOPES.map((s) => s.value),
      "read",
    ),
    created_at: pickStr(o, "created_at"),
    last_used_at: typeof o.last_used_at === "string" && o.last_used_at ? o.last_used_at : null,
    revoked_at: revoked,
    active: pickBool(o, "active", revoked === null),
  };
}

export function normalizeApiKeyList(raw: unknown): ApiKeyItem[] {
  const o = asObj(raw);
  const list = Array.isArray(raw) ? raw : asArr(o.api_keys ?? o.keys ?? o.items ?? o.data);
  return list.map(normalizeApiKeyItem).filter((k) => k.id !== "");
}

export function normalizeApiKeyCreated(raw: unknown): ApiKeyCreated {
  const o = asObj(raw);
  const src = o.key && typeof o.key === "object" ? asObj(o.key) : o;
  return {
    key: normalizeApiKeyItem(src),
    token: pickStr(o, "token") || pickStr(src, "token") || pickStr(o, "api_key"),
  };
}

export const WEBHOOK_EVENTS: { value: string; label: string }[] = [
  { value: "verification.completed", label: "Verification completed" },
  { value: "verification.failed", label: "Verification failed" },
  { value: "risk.blocked", label: "Risk blocked" },
  { value: "policy.triggered", label: "Policy rule triggered" },
  { value: "site.config_updated", label: "Site config updated" },
];

export interface WebhookItem {
  id: string;
  url: string;
  description: string;
  events: string[];
  enabled: boolean;
  created_at: string;
  secret_prefix: string;
  last_delivery_at: string | null;
  last_status: number | null;
}

export interface WebhookCreated {
  webhook: WebhookItem;
  secret: string;
}

export function normalizeWebhookItem(raw: unknown): WebhookItem {
  const o = asObj(raw);
  const statusRaw = o.last_status;
  return {
    id: pickStr(o, "id"),
    url: pickStr(o, "url"),
    description: pickStr(o, "description"),
    events: pickStrArr(o, "events", []).filter((e) => WEBHOOK_EVENTS.some((w) => w.value === e)),
    enabled: pickBool(o, "enabled", true),
    created_at: pickStr(o, "created_at"),
    secret_prefix: pickStr(o, "secret_prefix"),
    last_delivery_at: typeof o.last_delivery_at === "string" && o.last_delivery_at ? o.last_delivery_at : null,
    last_status: typeof statusRaw === "number" && Number.isFinite(statusRaw) ? statusRaw : null,
  };
}

export function normalizeWebhookList(raw: unknown): WebhookItem[] {
  const o = asObj(raw);
  const list = Array.isArray(raw) ? raw : asArr(o.webhooks ?? o.items ?? o.data);
  return list.map(normalizeWebhookItem).filter((w) => w.id !== "");
}

export function normalizeWebhookCreated(raw: unknown): WebhookCreated {
  const o = asObj(raw);
  const src = o.webhook && typeof o.webhook === "object" ? asObj(o.webhook) : o;
  return { webhook: normalizeWebhookItem(src), secret: pickStr(o, "secret") };
}

export interface ShareLinkItem {
  id: string;
  label: string;
  token: string;
  url: string;
  created_at: string;
  expires_at: string | null;
  views: number;
  active: boolean;
}

export function normalizeShareLinkItem(raw: unknown): ShareLinkItem {
  const o = asObj(raw);
  const expires = o.expires_at;
  return {
    id: pickStr(o, "id"),
    label: pickStr(o, "label"),
    token: pickStr(o, "token"),
    url: pickStr(o, "url"),
    created_at: pickStr(o, "created_at"),
    expires_at: typeof expires === "string" && expires ? expires : null,
    views: pickNum(o, "views", 0),
    active: pickBool(o, "active", true),
  };
}

export function normalizeShareLinkList(raw: unknown): ShareLinkItem[] {
  const o = asObj(raw);
  const list = Array.isArray(raw) ? raw : asArr(o.share_links ?? o.links ?? o.items ?? o.data);
  return list.map(normalizeShareLinkItem).filter((l) => l.id !== "");
}

export function normalizeShareLinkCreated(raw: unknown): ShareLinkItem {
  const o = asObj(raw);
  const src = o.link && typeof o.link === "object" ? asObj(o.link) : o;
  return normalizeShareLinkItem(src);
}

export interface EdgeInfo {
  algorithm: string;
  key_id: string;
  public_key: string;
  verify_url: string;
  header: string;
  clock_skew_seconds: number;
}

export function normalizeEdgeInfo(raw: unknown): EdgeInfo | null {
  const o = asObj(raw);
  const info = asObj(o.edge ?? o);
  const key_id = pickStr(info, "key_id");
  const public_key = pickStr(info, "public_key");
  if (!key_id && !public_key) return null;
  return {
    algorithm: pickStr(info, "algorithm", "ML-DSA-65"),
    key_id,
    public_key,
    verify_url: pickStr(info, "verify_url"),
    header: pickStr(info, "header"),
    clock_skew_seconds: pickNum(info, "clock_skew_seconds", 60),
  };
}

export type AccountStatus = "active" | "restricted" | "blocked" | "watch";
export const ACCOUNT_STATUSES: { value: AccountStatus; label: string }[] = [
  { value: "active", label: "Active" },
  { value: "watch", label: "Watch" },
  { value: "restricted", label: "Restricted" },
  { value: "blocked", label: "Blocked" },
];

export interface AccountItem {
  id: string;
  site_id: string;
  external_id: string;
  email: string;
  status: AccountStatus;
  risk_score: number;
  events_count: number;
  last_seen_at: string;
  country: string;
}

export interface AccountList {
  accounts: AccountItem[];
  total: number;
}

export function normalizeAccountItem(raw: unknown): AccountItem {
  const o = asObj(raw);
  return {
    id: pickStr(o, "id"),
    site_id: pickStr(o, "site_id"),
    external_id: pickStr(o, "external_id") || pickStr(o, "account_id"),
    email: pickStr(o, "email"),
    status: pickOne<AccountStatus>(
      o,
      "status",
      ACCOUNT_STATUSES.map((s) => s.value),
      "active",
    ),
    risk_score: clampScore(pickNum(o, "risk_score", 0)),
    events_count: Math.max(0, Math.floor(pickNum(o, "events_count", 0))),
    last_seen_at: pickStr(o, "last_seen_at"),
    country: pickStr(o, "country"),
  };
}

function clampScore(n: number): number {
  return Math.min(100, Math.max(0, Math.round(n)));
}

export function normalizeAccountList(raw: unknown): AccountList {
  const o = asObj(raw);
  const list = Array.isArray(raw) ? raw : asArr(o.accounts ?? o.items ?? o.data);
  const accounts = list.map(normalizeAccountItem).filter((a) => a.id !== "");
  return { accounts, total: Math.max(accounts.length, pickNum(o, "total", accounts.length)) };
}

export type AccountVerdictKind = "allow" | "challenge" | "block";
export interface AccountVerdict {
  verdict: AccountVerdictKind;
  score: number;
  reasons: string[];
  account: AccountItem | null;
  matched_rule_index: number;
}

export function normalizeAccountVerdict(raw: unknown): AccountVerdict {
  const o = asObj(raw);
  const accountRaw = o.account;
  return {
    verdict: pickOne<AccountVerdictKind>(o, "verdict", ["allow", "challenge", "block"], "challenge"),
    score: clampScore(pickNum(o, "score", 0)),
    reasons: pickStrArr(o, "reasons", []),
    account: accountRaw && typeof accountRaw === "object" && !Array.isArray(accountRaw) ? normalizeAccountItem(accountRaw) : null,
    matched_rule_index: Math.floor(pickNum(o, "matched_rule_index", -1)),
  };
}

export interface PolicyRuleTrace {
  index: number;
  id: string;
  description: string;
  enabled: boolean;
  expression: string;
  matched: boolean;
  action: string;
  reason: string;
  error: string;
}

export interface PolicyEvaluation {
  action: PolicyAction;
  matched: boolean;
  rule_id: string;
  reason: string;
  challenge_provider: string;
  harder: number;
  score: number;
  trace: PolicyRuleTrace[];
  default_action: PolicyAction;
}

export function normalizePolicyEvaluation(raw: unknown): PolicyEvaluation {
  const o = asObj(raw);
  const decision = asObj(o.decision);
  const src = Object.keys(decision).length > 0 ? decision : o;
  const trace = asArr(o.trace ?? src.trace).map((t, i) => {
    const s = asObj(t);
    return {
      index: Math.floor(pickNum(s, "index", i)),
      id: pickStr(s, "id") || pickStr(s, "rule_id"),
      description: pickStr(s, "description"),
      enabled: pickBool(s, "enabled", true),
      expression: pickStr(s, "expression"),
      matched: pickBool(s, "matched", false),
      action: pickStr(s, "action"),
      reason: pickStr(s, "reason"),
      error: pickStr(s, "error") || pickStr(s, "expression_error"),
    };
  });
  const matchedTrace = trace.find((t) => t.matched);
  const ruleId = pickStr(src, "rule_id") || pickStr(src, "rule") || matchedTrace?.id || "";
  const matched = pickBool(src, "matched", ruleId !== "");
  return {
    action: pickOne<PolicyAction>(
      src,
      "action",
      POLICY_ACTIONS.map((a) => a.value),
      "allow",
    ),
    matched,
    rule_id: matched ? ruleId : "",
    reason: pickStr(src, "reason") || matchedTrace?.reason || matchedTrace?.description || "",
    challenge_provider: pickStr(src, "challenge_provider"),
    harder: Math.max(0, Math.floor(pickNum(src, "harder", 0))),
    score: clampScore(pickNum(src, "score", 0)),
    trace,
    default_action: pickOne<PolicyAction>(
      src,
      "default_action",
      POLICY_DEFAULT_ACTIONS.map((a) => a.value),
      "allow",
    ),
  };
}

export interface LiveEvent {
  id: string;
  ts: string;
  site_id: string;
  action: string;
  outcome: string;
  challenge: string;
  risk: number;
  band: string;
  country: string;
  agent: string;
}

export function normalizeLiveEvent(raw: unknown): LiveEvent {
  const o = asObj(raw);
  return {
    id: pickStr(o, "id"),
    ts: pickStr(o, "ts"),
    site_id: pickStr(o, "site_id"),
    action: pickStr(o, "action"),
    outcome: pickStr(o, "outcome"),
    challenge: pickStr(o, "challenge"),
    risk: pickNum(o, "risk", 0),
    band: pickStr(o, "band"),
    country: pickStr(o, "country"),
    agent: pickStr(o, "agent"),
  };
}

export function normalizeLiveEvents(raw: unknown): LiveEvent[] {
  const o = asObj(raw);
  const list = Array.isArray(raw) ? raw : asArr(o.events ?? o.items ?? o.data);
  return list.map(normalizeLiveEvent).filter((e) => e.id !== "");
}

// ---------------------------------------------------------------------------
// Devices (manually enrolled native/mobile/TV/app clients)
// ---------------------------------------------------------------------------

export type DeviceMode = "url" | "header";
export const DEVICE_MODES: { value: DeviceMode; label: string }[] = [
  { value: "url", label: "Device URL" },
  { value: "header", label: "Device header" },
];
export type DeviceStatus = "active" | "revoked" | "expired";
export interface DeviceItem {
  id: string;
  label: string;
  host: string;
  mode: DeviceMode;
  credential: string;
  created_at: string;
  expires_at: string | null;
  revoked_at: string | null;
  last_seen_at: string | null;
}
export const DEVICE_LABEL_MAX = 64;
export const DEVICE_DEFAULT_EXPIRES_DAYS = 90;
export const DEVICE_EXPIRES_DAYS_MIN = 1;
export const DEVICE_EXPIRES_DAYS_MAX = 3650;

function optRfc3339(o: Obj, key: string): string | null {
  const v = o[key];
  return typeof v === "string" && v ? v : null;
}

export function normalizeDevice(raw: unknown): DeviceItem {
  const o = asObj(raw);
  return {
    id: pickStr(o, "id"),
    label: pickStr(o, "label"),
    host: pickStr(o, "host"),
    mode: pickOne<DeviceMode>(o, "mode", ["url", "header"], "url"),
    credential: pickStr(o, "credential"),
    created_at: pickStr(o, "created_at"),
    expires_at: optRfc3339(o, "expires_at"),
    revoked_at: optRfc3339(o, "revoked_at"),
    last_seen_at: optRfc3339(o, "last_seen_at"),
  };
}

export function normalizeDeviceList(raw: unknown): DeviceItem[] {
  const o = asObj(raw);
  const list = Array.isArray(raw) ? raw : asArr(o.devices ?? o.items ?? o.data);
  return list.map(normalizeDevice).filter((d) => d.id !== "");
}

export function normalizeDeviceEnvelope(raw: unknown): DeviceItem {
  const o = asObj(raw);
  const src = o.device && typeof o.device === "object" ? asObj(o.device) : o;
  return normalizeDevice(src);
}

export function deviceStatus(d: Pick<DeviceItem, "revoked_at" | "expires_at">, now = Date.now()): DeviceStatus {
  if (d.revoked_at) return "revoked";
  if (d.expires_at) {
    const expires = Date.parse(d.expires_at);
    if (Number.isFinite(expires) && expires <= now) return "expired";
  }
  return "active";
}

export interface DeviceInput {
  label: string;
  host: string;
  mode: DeviceMode;
  expires_days: number;
}
export interface DeviceInputCheck {
  ok: boolean;
  value: DeviceInput;
  errors: Partial<Record<keyof DeviceInput, string>>;
}

const DEVICE_HOST_RE = /^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$/;

export function checkDeviceInput(raw: { label: string; host: string; mode: string; expires_days: number }): DeviceInputCheck {
  const errors: Partial<Record<keyof DeviceInput, string>> = {};
  const label = raw.label.trim();
  if (!label) errors.label = "Enter a device label.";
  else if (label.length > DEVICE_LABEL_MAX) errors.label = `Use at most ${DEVICE_LABEL_MAX} characters.`;

  const host = raw.host.trim().toLowerCase();
  if (!host) {
    errors.host = "Enter the app host.";
  } else if (/^https?:\/\//i.test(host)) {
    errors.host = "Enter a hostname only (for example media.example.com), without the scheme.";
  } else if (host.length > 253 || !DEVICE_HOST_RE.test(host) || host.includes("..")) {
    errors.host = "Enter a valid hostname like media.example.com.";
  }

  const mode: DeviceMode = raw.mode === "header" ? "header" : "url";
  if (raw.mode !== "url" && raw.mode !== "header") errors.mode = "Choose Device URL or Device header.";

  const days = raw.expires_days;
  if (!Number.isInteger(days) || days < DEVICE_EXPIRES_DAYS_MIN || days > DEVICE_EXPIRES_DAYS_MAX) {
    errors.expires_days = `Lifetime must be between ${DEVICE_EXPIRES_DAYS_MIN} and ${DEVICE_EXPIRES_DAYS_MAX} days.`;
  }

  return {
    ok: Object.keys(errors).length === 0,
    value: { label, host, mode, expires_days: days },
    errors,
  };
}

export function deviceModeLabel(mode: DeviceMode): string {
  return DEVICE_MODES.find((m) => m.value === mode)?.label ?? mode;
}

export function deviceStatusLabel(status: DeviceStatus): string {
  return status === "active" ? "Active" : status === "revoked" ? "Revoked" : "Expired";
}
