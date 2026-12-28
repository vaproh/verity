// Pure formatting, parsing and validation helpers. No DOM access in this module.

export type DateInput = number | string | Date | null | undefined;

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"] as const;

/** Accepts Date, ISO/RFC3339 strings, Unix seconds or Unix milliseconds. */
export function toDate(v: DateInput): Date | null {
  if (v == null || v === "") return null;
  if (v instanceof Date) return Number.isNaN(v.getTime()) ? null : v;
  if (typeof v === "number") {
    if (!Number.isFinite(v)) return null;
    const ms = Math.abs(v) < 1e12 ? v * 1000 : v;
    return new Date(ms);
  }
  const s = String(v).trim();
  if (!s) return null;
  // Numeric strings are treated like numbers (Unix seconds / ms).
  if (/^-?\d+(\.\d+)?$/.test(s)) return toDate(Number(s));
  const d = new Date(s);
  return Number.isNaN(d.getTime()) ? null : d;
}

const pad2 = (n: number): string => String(n).padStart(2, "0");

function isValidDate(d: Date | null): d is Date {
  return d !== null && !Number.isNaN(d.getTime());
}

/** "26 Dec 2026, 14:05" in local time. */
export function fmtDate(v: DateInput): string {
  const d = toDate(v);
  if (!isValidDate(d)) return "—";
  return `${pad2(d.getDate())} ${MONTHS[d.getMonth()]} ${d.getFullYear()}, ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
}

/** "26 Dec 2026" in local time. */
export function fmtDateShort(v: DateInput): string {
  const d = toDate(v);
  if (!isValidDate(d)) return "—";
  return `${pad2(d.getDate())} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`;
}

/** "26 Dec" — compact day/month label. */
export function fmtDayMonth(v: DateInput): string {
  const d = toDate(v);
  if (!isValidDate(d)) return "—";
  return `${pad2(d.getDate())} ${MONTHS[d.getMonth()]}`;
}

/** "14:05" in local time. */
export function fmtTime(v: DateInput): string {
  const d = toDate(v);
  if (!isValidDate(d)) return "—";
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
}

/** Relative label for recent timestamps, absolute date for older ones. */
export function fmtRelative(v: DateInput, now: number = Date.now()): string {
  const d = toDate(v);
  if (!isValidDate(d)) return "—";
  const diff = now - d.getTime();
  if (diff < 0) {
    const ahead = -diff;
    if (ahead < 45_000) return "just now";
    if (ahead < 3_600_000) return `in ${Math.round(ahead / 60_000)} min`;
    if (ahead < 86_400_000) return `in ${Math.round(ahead / 3_600_000)} h`;
    return fmtDateShort(d);
  }
  if (diff < 45_000) return "just now";
  if (diff < 3_600_000) return `${Math.max(1, Math.round(diff / 60_000))} min ago`;
  if (diff < 86_400_000) return `${Math.round(diff / 3_600_000)} h ago`;
  if (diff < 7 * 86_400_000) return `${Math.floor(diff / 86_400_000)} d ago`;
  return fmtDateShort(d);
}

/** Thousands separators; "—" for missing or non-finite values. */
export function fmtNumber(n: number | null | undefined): string {
  if (n == null || !Number.isFinite(n)) return "—";
  return new Intl.NumberFormat("en-US", { maximumFractionDigits: 2 }).format(n);
}

/** Fraction (0..1) → "93.2%". Null → "—". */
export function fmtPercent(fraction: number | null | undefined, digits = 1): string {
  if (fraction == null || !Number.isFinite(fraction)) return "—";
  return `${(fraction * 100).toFixed(digits)}%`;
}

function trim1(x: number): string {
  return (Math.round(x * 10) / 10).toFixed(1);
}

/** Duration in ms → "0.42 ms", "1.8 ms", "188 ms", "4.2 s", "1m 05s". */
export function fmtMs(ms: number | null | undefined): string {
  if (ms == null || !Number.isFinite(ms) || ms < 0) return "—";
  if (ms === 0) return "0 ms";
  if (ms < 1) return `${ms.toFixed(2)} ms`;
  if (ms < 10) return `${trim1(ms)} ms`;
  if (ms < 1000) return `${Math.round(ms)} ms`;
  const s = ms / 1000;
  if (s < 10) return `${trim1(s)} s`;
  if (s < 60) return `${s.toFixed(1)} s`;
  let m = Math.floor(s / 60);
  let rem = Math.round(s - m * 60);
  if (rem === 60) {
    m += 1;
    rem = 0;
  }
  return `${m}m ${pad2(rem)}s`;
}

/** Seconds → compact TTL ("45 s", "2 min", "12 h", "30 d"). */
export function fmtTtl(seconds: number | null | undefined): string {
  if (seconds == null || !Number.isFinite(seconds) || seconds < 0) return "—";
  if (seconds < 60) return `${Math.round(seconds)} s`;
  if (seconds < 3600) {
    const m = seconds / 60;
    return `${Number.isInteger(m) ? m : m.toFixed(1)} min`;
  }
  if (seconds < 86400) {
    const h = seconds / 3600;
    return `${Number.isInteger(h) ? h : h.toFixed(1)} h`;
  }
  const d = seconds / 86400;
  return `${Number.isInteger(d) ? d : d.toFixed(1)} d`;
}

/** Bytes → "820 B", "4.2 KB", "18.6 MB". */
export function fmtBytes(n: number | null | undefined): string {
  if (n == null || !Number.isFinite(n) || n < 0) return "—";
  if (n < 1024) return `${Math.round(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

/** Compact axis numbers: 950, 1.2k, 3.4M. */
export function fmtCompact(n: number): string {
  if (!Number.isFinite(n)) return "—";
  if (Math.abs(n) < 1000) return String(Math.round(n));
  if (Math.abs(n) < 1_000_000) return `${trim1(n / 1000)}k`;
  return `${trim1(n / 1_000_000)}M`;
}

/** "lower_snake" / "kebab" / "camelCase" → "Sentence case". */
export function humanize(s: string): string {
  if (!s) return "";
  const spaced = s
    .replace(/[_-]+/g, " ")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .trim()
    .toLowerCase();
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

export function fmtBand(band: string | null | undefined): string {
  if (!band) return "—";
  const map: Record<string, string> = { passive: "Passive", monitor: "Monitor", challenge: "Challenge", strong: "Strong", block: "Block" };
  return map[band.toLowerCase()] ?? humanize(band);
}

export type Tone = "neutral" | "accent" | "ok" | "teal" | "warn" | "danger";

export function bandTone(band: string | null | undefined): Tone {
  switch ((band ?? "").toLowerCase()) {
    case "passive":
      return "ok";
    case "monitor":
      return "teal";
    case "challenge":
      return "accent";
    case "strong":
      return "warn";
    case "block":
      return "danger";
    default:
      return "neutral";
  }
}

export function actionLabel(action: string | null | undefined): string {
  switch ((action ?? "").toLowerCase()) {
    case "allow":
      return "Passive allow";
    case "monitor":
      return "Silent proof of work";
    case "challenge":
      return "Interactive challenge";
    case "strong_challenge":
      return "Strong challenge";
    case "block":
      return "Blocked";
    default:
      return action ? humanize(action) : "—";
  }
}

export function challengeTypeLabel(type: string | null | undefined): string {
  switch ((type ?? "").toLowerCase()) {
    case "pow":
      return "Proof of work";
    case "arithmetic":
      return "Arithmetic";
    case "image":
      return "Image selection";
    case "text":
      return "Text recognition";
    case "audio":
      return "Audio";
    case "cognitive":
      return "Cognitive puzzle";
    default:
      return type ? humanize(type) : "—";
  }
}

export function dispositionLabel(d: string | null | undefined): string {
  switch ((d ?? "").toLowerCase()) {
    case "normal":
      return "Normal";
    case "unknown":
      return "Unknown";
    case "suspicious":
      return "Suspicious";
    case "confirmed_abuse":
      return "Confirmed abuse";
    default:
      return d ? humanize(d) : "—";
  }
}

export function dispositionTone(d: string | null | undefined): Tone {
  switch ((d ?? "").toLowerCase()) {
    case "normal":
      return "ok";
    case "unknown":
      return "neutral";
    case "suspicious":
      return "warn";
    case "confirmed_abuse":
      return "danger";
    default:
      return "neutral";
  }
}

/** Middle-truncate long identifiers, keeping a recognizable head and tail. */
export function truncateMiddle(s: string | null | undefined, head = 12, tail = 4): string {
  if (!s) return "—";
  if (s.length <= head + tail + 1) return s;
  return `${s.slice(0, head)}…${s.slice(-tail)}`;
}

/** First chars of an opaque id, with an ellipsis when truncated. */
export function shortId(id: string | null | undefined, len = 10): string {
  if (!id) return "—";
  return id.length <= len ? id : `${id.slice(0, len)}…`;
}

/** Render any signal value as compact display text. */
export function displayValue(v: unknown): string {
  if (v == null) return "—";
  if (typeof v === "string") return v === "" ? "(empty)" : v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  try {
    return JSON.stringify(v);
  } catch {
    return String(v);
  }
}

/** Signed number for signal contributions: "+27", "−8", "0". */
export function fmtSigned(n: number | null | undefined): string {
  if (n == null || !Number.isFinite(n)) return "—";
  const v = Math.round(n * 100) / 100;
  if (v > 0) return `+${v}`;
  if (v < 0) return `−${Math.abs(v)}`;
  return "0";
}

export function clamp(n: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, n));
}

export function classNames(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(" ");
}

export function pluralize(n: number, one: string, many = `${one}s`): string {
  return `${fmtNumber(n)} ${n === 1 ? one : many}`;
}

/** Segment labels for the 0–100 risk meter. */
export const RISK_BANDS = ["passive", "monitor", "challenge", "strong", "block"] as const;

export const RISK_BAND_COLORS: Record<(typeof RISK_BANDS)[number], string> = {
  passive: "var(--band-passive)",
  monitor: "var(--band-monitor)",
  challenge: "var(--band-challenge)",
  strong: "var(--band-strong)",
  block: "var(--band-block)",
};

// ---------------------------------------------------------------------------
// Validation & parsing
// ---------------------------------------------------------------------------

export type HexResult = { ok: true; value: string } | { ok: false; message: string };

/** Accepts #rgb or #rrggbb (case-insensitive) and normalizes to lowercase. */
export function validateHexColor(input: string): HexResult {
  const v = input.trim();
  if (/^#[0-9a-fA-F]{6}$/.test(v)) return { ok: true, value: v.toLowerCase() };
  if (/^#[0-9a-fA-F]{3}$/.test(v)) {
    const [, r, g, b] = v.toLowerCase();
    return { ok: true, value: `#${r}${r}${g}${g}${b}${b}` };
  }
  return { ok: false, message: "Use a hex color like #4f46e5" };
}

export interface LineError {
  line: number;
  value: string;
  message: string;
}

export interface ParsedLines {
  values: string[];
  errors: LineError[];
}

const ORIGIN_RE = /^https?:\/\/[^/?#\s@]+(\/)?$/;

/** One origin per line: scheme://host[:port] with an optional trailing slash. */
export function parseOrigins(text: string): ParsedLines {
  const values: string[] = [];
  const errors: LineError[] = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    const v = raw.trim();
    if (!v) return;
    const normalized = v.endsWith("/") ? v.slice(0, -1) : v;
    if (!ORIGIN_RE.test(v) || normalized.length > 300) {
      errors.push({ line: i + 1, value: v, message: `Line ${i + 1}: “${v}” is not an origin like https://app.example.com` });
      return;
    }
    if (!values.includes(normalized)) values.push(normalized);
  });
  return { values, errors };
}

const HOSTNAME_RE = /^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$/;

/** Optional hostnames, one per line. */
export function parseHostnames(text: string): ParsedLines {
  const values: string[] = [];
  const errors: LineError[] = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    let v = raw.trim();
    if (!v) return;
    if (/^https?:\/\//i.test(v)) {
      errors.push({ line: i + 1, value: v, message: `Line ${i + 1}: enter a hostname only (for example app.example.com), without the scheme` });
      return;
    }
    v = v.replace(/\/+$/, "").toLowerCase();
    if (v.length === 0 || v.length > 253 || !HOSTNAME_RE.test(v) || v.includes("..")) {
      errors.push({ line: i + 1, value: raw.trim(), message: `Line ${i + 1}: “${raw.trim()}” is not a valid hostname` });
      return;
    }
    if (!values.includes(v)) values.push(v);
  });
  return { values, errors };
}

export interface Thresholds {
  passive_approve: number;
  monitor: number;
  challenge: number;
  strong: number;
}

export type ThresholdKey = keyof Thresholds;
export const THRESHOLD_KEYS: ThresholdKey[] = ["passive_approve", "monitor", "challenge", "strong"];

export interface ThresholdValidation {
  ok: boolean;
  fields: Partial<Record<ThresholdKey, string>>;
  message: string;
}

/**
 * Thresholds are exclusive upper bounds and must be strictly ascending,
 * each an integer between 1 and 100.
 */
export function validateThresholds(t: Thresholds): ThresholdValidation {
  const fields: Partial<Record<ThresholdKey, string>> = {};
  const labels: Record<ThresholdKey, string> = {
    passive_approve: "Passive approval",
    monitor: "Monitor",
    challenge: "Challenge",
    strong: "Strong",
  };
  THRESHOLD_KEYS.forEach((k, i) => {
    const v = t[k];
    if (!Number.isInteger(v) || v < 1 || v > 100) fields[k] = "Enter a whole number from 1 to 100";
    else if (i === 0 && v < 1) fields[k] = "Must be at least 1";
  });
  if (!fields.monitor && t.monitor <= t.passive_approve) fields.monitor = `Must be above ${labels.passive_approve} (${t.passive_approve})`;
  if (!fields.challenge && t.challenge <= t.monitor) fields.challenge = `Must be above ${labels.monitor} (${t.monitor})`;
  if (!fields.strong && t.strong <= t.challenge) fields.strong = `Must be above ${labels.challenge} (${t.challenge})`;
  const firstBad = THRESHOLD_KEYS.find((k) => fields[k]);
  return {
    ok: !firstBad,
    fields,
    message: firstBad ? fields[firstBad] ?? "Thresholds must be strictly ascending" : "",
  };
}

const IPV4_RE = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6_CHARS_RE = /^[0-9a-fA-F:.]+$/;

/** Accepts a literal IPv4 or IPv6 address (client-side check; the server is authoritative). */
export function isValidIp(raw: string): boolean {
  const s = raw.trim();
  if (!s) return false;
  if (IPV4_RE.test(s)) return true;
  if (!s.includes(":") || !IPV6_CHARS_RE.test(s)) return false;
  try {
    new URL(`http://[${s}]/`);
    return true;
  } catch {
    return false;
  }
}

/** Parse an integer input, returning NaN for blanks/invalid text. */
export function parseIntStrict(raw: string): number {
  const s = raw.trim();
  if (!/^-?\d+$/.test(s)) return NaN;
  return Number.parseInt(s, 10);
}

/** Parse a float input, returning NaN for blanks/invalid text. */
export function parseFloatStrict(raw: string): number {
  const s = raw.trim();
  if (!/^-?\d+(\.\d+)?$/.test(s)) return NaN;
  return Number.parseFloat(s);
}

// ---------------------------------------------------------------------------
// Admin password policy (mirrors internal/token/password_policy.go)
// ---------------------------------------------------------------------------

export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 200;

const COMMON_PASSWORDS = new Set([
  "change_this",
  "changeme",
  "change-me",
  "changethis",
  "change-this",
  "password",
  "password123",
  "password1234",
  "admin",
  "admin123",
  "admin1234",
  "administrator",
  "verity",
  "verity123",
  "secret",
  "letmein",
  "qwerty",
  "qwerty123",
  "123456",
  "12345678",
  "123456789",
  "1234567890",
  "111111",
  "abc123",
  "your-password",
  "replace-me",
  "welcome",
  "welcome123",
  "iloveyou",
  "default",
  "root",
  "test",
  "pass",
]);

const COMMON_FRAGMENTS = [
  "changeme",
  "changethis",
  "changeit",
  "usealong",
  "longrandom",
  "replacewith",
  "replaceme",
  "yourpassword",
  "yourown",
  "placeholder",
  "examplepassword",
  "adminpassword",
  "admin123",
  "veritypassword",
  "password123",
  "letmein",
  "qwerty",
];

export function isCommonPassword(password: string): boolean {
  const lowered = password.trim().toLowerCase();
  if (COMMON_PASSWORDS.has(lowered)) return true;
  const normalized = lowered.replace(/[^a-z0-9]/g, "");
  return COMMON_FRAGMENTS.some((frag) => normalized.includes(frag));
}

/** Returns the first password policy violation, or null when acceptable. */
export function validateAdminPassword(password: string, username: string): string | null {
  const length = Array.from(password).length;
  if (length < PASSWORD_MIN_LENGTH || length > PASSWORD_MAX_LENGTH) return "Use 12–200 characters.";
  let classes = 0;
  if (/\p{Ll}/u.test(password)) classes += 1;
  if (/\p{Lu}/u.test(password)) classes += 1;
  if (/\p{Nd}/u.test(password)) classes += 1;
  if (/[^\p{Ll}\p{Lu}\p{Nd}]/u.test(password)) classes += 1;
  if (classes < 2) return "Mix at least two of: lower case, upper case, digits, symbols.";
  const uname = username.trim();
  if (Array.from(uname).length >= 3 && password.toLowerCase().includes(uname.toLowerCase())) {
    return "Don’t include your username in the password.";
  }
  if (isCommonPassword(password)) return "Choose a less common password — avoid placeholders like “password” or “changeme”.";
  return null;
}
