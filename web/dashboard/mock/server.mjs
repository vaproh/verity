#!/usr/bin/env node
// Verity dashboard mock server — plain Node http, no dependencies.
// Implements the admin API from docs/API.md with in-memory state, serves the
// built dashboard at /admin/ and the widget at /widget.js (or a preview stub).
//
//   node web/dashboard/mock/server.mjs        → http://localhost:4173/admin/
//   Login: admin / verity-admin-123

import http from "node:http";
import crypto from "node:crypto";
import { isIP } from "node:net";
import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, extname, join, normalize, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const DASHBOARD_DIR = resolve(__dirname, "..");
const DIST_DIR = join(DASHBOARD_DIR, "dist");
const WIDGET_DIST = resolve(DASHBOARD_DIR, "..", "widget", "dist", "widget.js");
const PORT = Number(process.env.PORT || 4173);
const HOST = process.env.HOST || "127.0.0.1";
const ADMIN_USERNAME = "admin";
const ADMIN_PASSWORD = "verity-admin-123";
const COOKIE_NAME = "verity_admin";
const SESSION_TTL_MS = 12 * 3600 * 1000;
const ASSET_QUOTA = 500;

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

const json = (res, status, body, headers = {}) => {
  const payload = body === undefined ? "" : JSON.stringify(body);
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers });
  res.end(payload);
};
const apiError = (res, status, code, message, headers = {}) => json(res, status, { error: { code, message } }, headers);
const nowIso = () => new Date().toISOString();
const randHex = (bytes) => crypto.randomBytes(bytes).toString("hex");
const randB64u = (bytes) => crypto.randomBytes(bytes).toString("base64url");
const rng = (seed) => {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
};
const hashSeed = (s) => {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
};
const between = (r, min, max) => min + (max - min) * r();
const iso = (ms) => new Date(ms).toISOString();

function readBody(req, maxBytes = 1 << 20) {
  return new Promise((resolvePromise, reject) => {
    const chunks = [];
    let size = 0;
    let tooLarge = false;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        tooLarge = true;
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolvePromise({ buffer: Buffer.concat(chunks), size, tooLarge }));
    req.on("error", reject);
  });
}

async function readJson(req, maxBytes = 1 << 20) {
  const { buffer, tooLarge } = await readBody(req, maxBytes);
  if (tooLarge) return { tooLarge: true, body: null };
  if (buffer.length === 0) return { tooLarge: false, body: {} };
  try {
    return { tooLarge: false, body: JSON.parse(buffer.toString("utf8")) };
  } catch {
    return { tooLarge: false, body: null, invalid: true };
  }
}

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || "";
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
  }
  return out;
}

function parseMultipart(buffer, boundary) {
  const delimiter = Buffer.from(`--${boundary}`);
  const parts = [];
  let start = buffer.indexOf(delimiter);
  while (start !== -1) {
    const nextFound = buffer.indexOf(delimiter, start + delimiter.length);
    const isLast = nextFound === -1;
    const next = isLast ? buffer.length : nextFound;
    let part = buffer.subarray(start + delimiter.length, next);
    if (part.subarray(0, 2).toString() === "\r\n") part = part.subarray(2);
    if (part.subarray(part.length - 2).toString() === "\r\n") part = part.subarray(0, part.length - 2);
    if (part.length > 0) {
      const headerEnd = part.indexOf("\r\n\r\n");
      if (headerEnd !== -1) {
        const headers = part.subarray(0, headerEnd).toString("utf8");
        const data = part.subarray(headerEnd + 4);
        const nameM = /name="([^"]*)"/.exec(headers);
        const fileM = /filename="([^"]*)"/.exec(headers);
        const ctM = /content-type:\s*([^\r\n]+)/i.exec(headers);
        parts.push({ name: nameM ? nameM[1] : "", filename: fileM ? fileM[1] : undefined, contentType: ctM ? ctM[1].trim() : "", data });
      }
    }
    if (isLast) break;
    start = nextFound;
  }
  return parts;
}

function sniffImage(buf) {
  if (buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47 && buf[4] === 0x0d && buf[5] === 0x0a && buf[6] === 0x1a && buf[7] === 0x0a) return "image/png";
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return "image/jpeg";
  if (buf.length >= 12 && buf.subarray(0, 4).toString() === "RIFF" && buf.subarray(8, 12).toString() === "WEBP") return "image/webp";
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && (buf[2] === 0x03 || buf[2] === 0x05 || buf[2] === 0x07)) return "application/zip";
  return null;
}

function imageSize(buf, mime) {
  try {
    if (mime === "image/png" && buf.length >= 24) return { width: buf.readUInt32BE(16), height: buf.readUInt32BE(20) };
    if (mime === "image/jpeg") {
      let i = 2;
      while (i + 9 < buf.length) {
        if (buf[i] !== 0xff) {
          i += 1;
          continue;
        }
        const marker = buf[i + 1];
        const len = buf.readUInt16BE(i + 2);
        if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc) {
          return { width: buf.readUInt16BE(i + 7), height: buf.readUInt16BE(i + 5) };
        }
        i += 2 + len;
      }
    }
    if (mime === "image/webp" && buf.length >= 30) {
      const chunk = buf.subarray(12, 16).toString();
      if (chunk === "VP8X") return { width: 1 + buf.readUIntLE(24, 3), height: 1 + buf.readUIntLE(27, 3) };
      if (chunk === "VP8 ") return { width: buf.readUInt16LE(26) & 0x3fff, height: buf.readUInt16LE(28) & 0x3fff };
      if (chunk === "VP8L") {
        const bits = buf.readUInt32LE(21);
        return { width: (bits & 0x3fff) + 1, height: ((bits >> 14) & 0x3fff) + 1 };
      }
    }
  } catch {
    // fall through
  }
  return { width: 512, height: 512 };
}

// ---------------------------------------------------------------------------
// Site config (defaults, merge patch, validation) — mirrors internal/domain
// ---------------------------------------------------------------------------

const IMAGE_CATEGORIES = ["animals", "vehicles", "food", "nature", "objects", "architecture", "household"];
const PROVIDERS = ["arithmetic", "image", "text", "audio"];

function defaultConfig() {
  return {
    widget: {
      theme: "auto",
      size: "normal",
      verification_mode: "checkbox",
      branding: true,
      locale: "auto",
      colors: { primary: "#6366f1", background: "#ffffff", text: "#18181b", border: "#e4e4e7", muted: "#71717a", success: "#16a34a", error: "#dc2626" },
      font: "",
      radius: 12,
      logo: "",
      background: "",
    },
    challenge: {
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
    },
    risk: {
      thresholds: { passive_approve: 20, monitor: 40, challenge: 70, strong: 90 },
      collectors: { useragent: true, headers: true, browser: true, session: true, behavior: true, network: false },
      weight_overrides: {},
    },
    action_policy: {
      default: { min_assurance: "pow", token_ttl_seconds: 120, bind_remoteip: "off", max_per_minute: 60, max_per_hour: 1000, max_per_day: 10000 },
      actions: {},
    },
    agent_policy: {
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
    },
    origins: [],
    hostnames: [],
  };
}

const ACTION_MIN_ASSURANCE = ["any", "pow", "interactive", "strong"];
const BIND_REMOTEIP = ["off", "exact", "subnet"];
const AGENT_ACTIONS = ["allow", "limited", "challenge", "block"];
const AGENT_CATEGORIES = ["ai_search", "ai_training", "ai_crawler_other", "search_engine", "browser_automation", "scanner", "http_library", "unknown_agent"];
const CHALLENGE_PROVIDERS = ["pow", "auto"];
const TRAFFIC_MODES = ["normal", "guarded", "under_attack", "block_new"];
const INTEGRITY_KINDS = ["field", "link", "marker"];
const ACTION_POLICY_KEYS = ["min_assurance", "token_ttl_seconds", "bind_remoteip", "max_per_minute", "max_per_hour", "max_per_day"];

function validateActionPolicy(p, path) {
  if (!isPlainObject(p)) return `${path} must be an object`;
  for (const k of Object.keys(p)) if (!ACTION_POLICY_KEYS.includes(k)) return `invalid config: unknown field ${path}.${k}`;
  for (const k of ACTION_POLICY_KEYS) if (p[k] === undefined) return `${path}.${k} is required`;
  if (!ACTION_MIN_ASSURANCE.includes(p.min_assurance)) return `${path}.min_assurance must be any, pow, interactive or strong`;
  if (!Number.isInteger(p.token_ttl_seconds) || p.token_ttl_seconds < 5 || p.token_ttl_seconds > 900) return `${path}.token_ttl_seconds must be between 5 and 900`;
  if (!BIND_REMOTEIP.includes(p.bind_remoteip)) return `${path}.bind_remoteip must be off, exact or subnet`;
  for (const k of ["max_per_minute", "max_per_hour", "max_per_day"]) {
    if (!Number.isInteger(p[k]) || p[k] < 0 || p[k] > 1000000) return `${path}.${k} must be between 0 and 1000000`;
  }
  return null;
}

function validateActionPolicies(ap) {
  if (!isPlainObject(ap)) return "action_policy must be an object";
  for (const k of Object.keys(ap)) if (!["default", "actions"].includes(k)) return `invalid config: unknown field action_policy.${k}`;
  if (ap.default === undefined) return "action_policy.default is required";
  const defErr = validateActionPolicy(ap.default, "action_policy.default");
  if (defErr) return defErr;
  if (!isPlainObject(ap.actions)) return "action_policy.actions must be an object";
  for (const [name, policy] of Object.entries(ap.actions)) {
    if (!/^[A-Za-z0-9_.:-]{1,64}$/.test(name)) return `action_policy.actions key "${name}" must match [A-Za-z0-9_.:-]{1,64}`;
    const err = validateActionPolicy(policy, `action_policy.actions.${name}`);
    if (err) return err;
  }
  return null;
}

function validateAgentPolicy(ap) {
  if (!isPlainObject(ap)) return "agent_policy must be an object";
  for (const k of Object.keys(ap)) if (!["enabled", "default_action", "default_challenge_provider", "rules"].includes(k)) return `invalid config: unknown field agent_policy.${k}`;
  if (typeof ap.enabled !== "boolean") return "agent_policy.enabled must be a boolean";
  if (!AGENT_ACTIONS.includes(ap.default_action)) return "agent_policy.default_action must be allow, limited, challenge or block";
  if (!CHALLENGE_PROVIDERS.includes(ap.default_challenge_provider)) return "agent_policy.default_challenge_provider must be pow or auto";
  if (!Array.isArray(ap.rules)) return "agent_policy.rules must be an array";
  if (ap.rules.length > 50) return "agent_policy.rules must contain at most 50 rules";
  for (let i = 0; i < ap.rules.length; i++) {
    const r = ap.rules[i];
    const path = `agent_policy.rules[${i}]`;
    if (!isPlainObject(r)) return `${path} must be an object`;
    for (const k of Object.keys(r)) if (!["match", "action", "limits", "challenge_provider"].includes(k)) return `invalid config: unknown field ${path}.${k}`;
    const m = r.match;
    if (!isPlainObject(m)) return `${path}.match must be an object`;
    for (const k of Object.keys(m)) if (!["category", "crawler", "verified"].includes(k)) return `invalid config: unknown field ${path}.match.${k}`;
    if ((m.category === undefined || m.category === "") && (m.crawler === undefined || m.crawler === "") && (m.verified === undefined || m.verified === null)) return `${path}.match must select a category, crawler or verified state`;
    if (m.category !== undefined && !AGENT_CATEGORIES.includes(m.category)) return `${path}.match.category is not supported`;
    if (m.crawler !== undefined && (typeof m.crawler !== "string" || !/^[a-zA-Z0-9_.-]{1,64}$/.test(m.crawler))) return `${path}.match.crawler is invalid`;
    if (m.verified !== undefined && m.verified !== null && typeof m.verified !== "boolean") return `${path}.match.verified must be a boolean`;
    if (!AGENT_ACTIONS.includes(r.action)) return `${path}.action must be allow, limited, challenge or block`;
    if (r.limits !== undefined) {
      if (!isPlainObject(r.limits)) return `${path}.limits must be an object`;
      for (const k of Object.keys(r.limits)) if (!["per_minute", "per_day"].includes(k)) return `invalid config: unknown field ${path}.limits.${k}`;
      for (const k of ["per_minute", "per_day"]) {
        if (r.limits[k] === undefined) continue;
        if (!Number.isInteger(r.limits[k]) || r.limits[k] < 0 || r.limits[k] > 1000000) return `${path}.limits.${k} must be between 0 and 1000000`;
      }
    }
    if (r.challenge_provider !== undefined && !CHALLENGE_PROVIDERS.includes(r.challenge_provider)) return `${path}.challenge_provider must be pow or auto`;
  }
  return null;
}
const cloneJson = (v) => JSON.parse(JSON.stringify(v));

function mergeInto(base, patch) {
  for (const [k, v] of Object.entries(patch)) {
    if (v === null) {
      delete base[k];
    } else if (v && typeof v === "object" && !Array.isArray(v) && base[k] && typeof base[k] === "object" && !Array.isArray(base[k])) {
      mergeInto(base[k], v);
    } else {
      base[k] = v;
    }
  }
}

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/** Merge patch over the default config, rejecting unknown keys. */
function applyConfigPatch(current, patch, defaults = defaultConfig()) {
  if (!patch || typeof patch !== "object" || Array.isArray(patch)) return { error: "config patch must be a JSON object" };
  const merged = cloneJson(defaults);
  // overlay current
  const overlay = (dst, src) => {
    for (const [k, v] of Object.entries(src)) {
      if (isPlainObject(v) && isPlainObject(dst[k])) overlay(dst[k], v);
      else dst[k] = cloneJson(v);
    }
  };
  overlay(merged, current);

  const apply = (dst, src, path) => {
    for (const [k, v] of Object.entries(src)) {
      if (!(k in dst)) return `invalid config: unknown field ${path ? `${path}.${k}` : k}`;
      if (v === null) {
        delete dst[k];
      } else if (isPlainObject(v)) {
        if (!isPlainObject(dst[k])) return `invalid config: ${path ? `${path}.${k}` : k} must be an object`;
        const childPath = path ? `${path}.${k}` : k;
        // weight_overrides is a free-form map keyed by signal names (which contain dots).
        // Merge-patch semantics: null removes that override.
        // action overrides are replaced as a whole map so deleting a key sticks.
        if (childPath === "action_policy.actions") {
          dst[k] = cloneJson(v);
          continue;
        }
        if (childPath === "risk.weight_overrides") {
          const base = isPlainObject(dst[k]) ? dst[k] : {};
          for (const [wk, wv] of Object.entries(v)) {
            if (wv === null) delete base[wk];
            else base[wk] = cloneJson(wv);
          }
          dst[k] = base;
          continue;
        }
        const err = apply(dst[k], v, childPath);
        if (err) return err;
      } else {
        dst[k] = cloneJson(v);
      }
    }
    return null;
  };
  const err = apply(merged, patch, "");
  if (err) return { error: err };
  if (!isPlainObject(merged.risk)) merged.risk = defaultConfig().risk;
  if (!isPlainObject(merged.risk.weight_overrides)) merged.risk.weight_overrides = {};
  const v = validateConfig(merged);
  if (v) return { error: v };
  return { config: merged };
}

function validateConfig(c) {
  const w = c.widget || {};
  if (!["auto", "light", "dark"].includes(w.theme)) return "widget.theme must be auto, light or dark";
  if (!["compact", "normal", "expanded"].includes(w.size)) return "widget.size must be compact, normal or expanded";
  if (!["checkbox", "inline"].includes(w.verification_mode)) return "widget.verification_mode must be checkbox or inline";
  if (w.locale !== "auto" && !["en", "hi", "es", "fr", "de", "pt"].includes(w.locale)) return "widget.locale is not supported";
  for (const k of ["primary", "background", "text", "border", "muted", "success", "error"]) {
    if (typeof w.colors?.[k] !== "string" || !/^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/.test(w.colors[k])) return `widget.colors.${k} must be a hex color`;
  }
  if (!Number.isInteger(w.radius) || w.radius < 0 || w.radius > 48) return "widget.radius must be between 0 and 48";
  if (typeof w.font !== "string" || w.font.length > 120 || /[<>{};\\]/.test(w.font)) return "widget.font contains unsupported characters";
  if (typeof w.logo !== "string" || w.logo.length > 2048 || /[<>"'\\]/.test(w.logo) || (w.logo !== "" && !/^https?:\/\/[^\s]+/i.test(w.logo) && !(w.logo.startsWith("/") && !w.logo.startsWith("//")))) return "widget.logo must be an http(s) URL or an absolute path";
  if (typeof w.background !== "string" || w.background.length > 512 || /[<>{};\\]/.test(w.background)) return "widget.background contains unsupported characters";

  const ch = c.challenge || {};
  if (ch.force_challenge !== undefined && !["", "auto", "pow", "arithmetic", "image", "text", "audio"].includes(ch.force_challenge)) return "challenge.force_challenge must be empty, auto, pow, arithmetic, image, text or audio";
  if (ch.force_challenge === "audio" && ch.audio_alternative === false) return "challenge.force_challenge audio requires challenge.audio_alternative to be enabled";
  if (!Array.isArray(ch.interactive_order) || ch.interactive_order.length === 0) return "challenge.interactive_order must not be empty";
  for (const t of ch.interactive_order) if (!PROVIDERS.includes(t)) return `challenge.interactive_order contains unsupported provider "${t}"`;
  if (!Array.isArray(ch.strong_order)) return "challenge.strong_order must be an array";
  for (const t of ch.strong_order) if (!PROVIDERS.includes(t)) return `challenge.strong_order contains unsupported provider "${t}"`;
  if (!Number.isInteger(ch.pow?.difficulty) || ch.pow.difficulty < 10 || ch.pow.difficulty > 26) return "challenge.pow.difficulty must be between 10 and 26";
  if (!Array.isArray(ch.arithmetic?.operations) || ch.arithmetic.operations.length === 0) return "challenge.arithmetic.operations must not be empty";
  for (const op of ch.arithmetic.operations) if (!["add", "sub", "mul"].includes(op)) return `challenge.arithmetic.operations contains unsupported operation "${op}"`;
  if (!["easy", "medium", "hard"].includes(ch.arithmetic.difficulty)) return "challenge.arithmetic.difficulty must be easy, medium or hard";
  if (!["select_category", "odd_one_out", "pairs", "mixed"].includes(ch.image?.mode)) return "challenge.image.mode is not supported";
  if (!Array.isArray(ch.image.categories) || ch.image.categories.length === 0) return "challenge.image.categories must not be empty";
  for (const cat of ch.image.categories) if (!IMAGE_CATEGORIES.includes(cat)) return `challenge.image.categories contains unknown category "${cat}"`;
  if (ch.image.packs !== undefined && (!Array.isArray(ch.image.packs) || ch.image.packs.length > 20 || !ch.image.packs.every((p) => typeof p === "string" && p.length > 0 && p.length <= 40))) return "challenge.image.packs must contain at most 20 non-empty pack names";
  if (![4, 6, 9].includes(ch.image.grid_size)) return "challenge.image.grid_size must be 4, 6 or 9";
  if (!Number.isInteger(ch.image.max_attempts) || ch.image.max_attempts < 1 || ch.image.max_attempts > 10) return "challenge.image.max_attempts must be between 1 and 10";
  if (!Number.isInteger(ch.text?.length) || ch.text.length < 4 || ch.text.length > 8) return "challenge.text.length must be between 4 and 8";
  if (!["sans", "mono", "bold", "mono-bold"].includes(ch.text.font)) return "challenge.text.font is not supported";
  if (!["light", "dark", "random"].includes(ch.text.background)) return "challenge.text.background is not supported";
  if (!Number.isInteger(ch.text.max_attempts) || ch.text.max_attempts < 1 || ch.text.max_attempts > 10) return "challenge.text.max_attempts must be between 1 and 10";
  if (!["en", "hi", "es", "fr", "de", "pt"].includes(ch.audio?.language)) return "challenge.audio.language is not supported";
  if (!Number.isInteger(ch.audio.length) || ch.audio.length < 4 || ch.audio.length > 8) return "challenge.audio.length must be between 4 and 8";
  if (!Number.isInteger(ch.audio.max_attempts) || ch.audio.max_attempts < 1 || ch.audio.max_attempts > 10) return "challenge.audio.max_attempts must be between 1 and 10";

  const th = c.risk?.thresholds || {};
  const vals = [th.passive_approve, th.monitor, th.challenge, th.strong];
  if (!vals.every((n) => Number.isInteger(n)) || th.passive_approve < 1 || !(th.passive_approve < th.monitor && th.monitor < th.challenge && th.challenge < th.strong && th.strong <= 100)) {
    return "risk.thresholds must be strictly ascending values between 1 and 100 (passive_approve < monitor < challenge < strong <= 100)";
  }
  for (const [k, n] of Object.entries(c.risk.weight_overrides || {})) {
    if (typeof n !== "number" || !Number.isFinite(n) || n < 0 || n > 10) return `risk.weight_overrides.${k} must be between 0 and 10`;
    if (!k || k.length > 64) return "risk.weight_overrides contains an invalid signal name";
  }
  const apErr = validateActionPolicies(c.action_policy);
  if (apErr) return apErr;
  const agErr = validateAgentPolicy(c.agent_policy);
  if (agErr) return agErr;
  if (!Array.isArray(c.origins)) return "origins must be an array";
  if (c.origins.length > 50) return "origins must contain at most 50 entries";
  for (const o of c.origins) {
    let ok = false;
    try {
      const u = new URL(o);
      ok = (u.protocol === "http:" || u.protocol === "https:") && u.host !== "" && (u.pathname === "/" || u.pathname === "") && u.search === "" && u.hash === "" && u.username === "" && u.password === "";
      if (ok && /\/$/.test(o)) ok = true;
      if (/[?#\s]/.test(o)) ok = false;
    } catch {
      ok = false;
    }
    if (!ok || !/^https?:\/\/[^/?#\s@]+(\/)?$/.test(o)) return `origins entry "${o}" must be an origin like https://app.example.com`;
  }
  if (!Array.isArray(c.hostnames)) return "hostnames must be an array";
  if (c.hostnames.length > 50) return "hostnames must contain at most 50 entries";
  for (const h of c.hostnames) {
    if (typeof h !== "string" || h.length === 0 || h.length > 253 || /[ /\\:@]/.test(h)) return `hostnames entry "${h}" is not a valid hostname`;
  }
  return null;
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

const state = {
  admin: { username: ADMIN_USERNAME, password: ADMIN_PASSWORD },
  sessions: new Map(),
  loginChallengeEnabled: false,
  internalSite: null,
  internalKey: null,
  sites: [],
  keys: [],
  assets: [],
  uploads: new Map(), // asset id → { buffer, mime }
  audit: [],
  decisions: new Map(), // site id → RiskDecision[]
  traffic: new Map(), // site id → { mode, auto }
  integrity: new Map(), // site id → IntegrityItem[]
  agentSummary: new Map(), // site id → { blocked, limited, challenged, allowed }
  integritySeq: 1,
  auditSeq: 1,
  auditBaseMs: Date.now(),
};

function audit(event, level, message, extra = {}) {
  const entry = {
    id: state.auditSeq++,
    ts: nowIso(),
    site_id: extra.site_id || "",
    actor: extra.actor || "system",
    event,
    level,
    message,
    data: extra.data === undefined ? null : extra.data,
  };
  state.audit.unshift(entry);
  if (state.audit.length > 200) state.audit.length = 200;
  return entry;
}

const activeKey = (siteId) => state.keys.find((k) => k.site_id === siteId && !k.revoked_at);
const findSite = (id) => state.sites.find((s) => s.id === id);
const trafficFor = (siteId) => state.traffic.get(siteId) ?? { mode: "normal", auto: true };
const emptyAgentSummary = () => ({ blocked: 0, limited: 0, challenged: 0, allowed: 0 });
const agentSummaryFor = (siteId) => ({ ...(state.agentSummary.get(siteId) ?? emptyAgentSummary()) });
const markerBase = () => `http://localhost:${PORT}`;
const integrityView = (item) => ({
  id: item.id,
  label: item.label,
  kind: item.kind,
  token: item.token,
  url: `${markerBase()}/c/${item.token}`,
  hits: item.hits,
  created_at: item.created_at,
  expires_at: item.expires_at,
});
const sitePacks = (siteId) => Array.from(new Set(state.assets.filter((a) => a.builtin || a.site_id === siteId).map((a) => a.pack).filter(Boolean))).sort();
const findAsset = (id) => state.assets.find((a) => a.id === id);

// Mirrors internal/engine classifyAgentUA + internal/netrep crawler roles.
// Most specific patterns come first so googlebot-image wins over googlebot.
const AGENT_CRAWLER_PATTERNS = [
  { token: "oai-searchbot", id: "oai-searchbot", class: "ai_search" },
  { token: "chatgpt-user", id: "chatgpt-user", class: "ai_search" },
  { token: "claude-searchbot", id: "claude-searchbot", class: "ai_search" },
  { token: "claude-user", id: "claude-user", class: "ai_search" },
  { token: "perplexitybot", id: "perplexitybot", class: "ai_search" },
  { token: "perplexity-user", id: "perplexity-user", class: "ai_crawler_other" },
  { token: "duckassistbot", id: "duckassistbot", class: "ai_search" },
  { token: "phindbot", id: "phindbot", class: "ai_search" },
  { token: "mistralai-user", id: "mistralai-user", class: "ai_crawler_other" },
  { token: "gptbot", id: "gptbot", class: "ai_training" },
  { token: "claudebot", id: "claudebot", class: "ai_training" },
  { token: "anthropic-ai", id: "anthropic-ai", class: "ai_training" },
  { token: "ccbot", id: "ccbot", class: "ai_training" },
  { token: "bytespider", id: "bytespider", class: "ai_training" },
  { token: "google-extended", id: "google-extended", class: "ai_training" },
  { token: "applebot-extended", id: "applebot-extended", class: "ai_training" },
  { token: "meta-externalagent", id: "meta-externalagent", class: "ai_training" },
  { token: "meta-externalfetcher", id: "meta-externalfetcher", class: "ai_crawler_other" },
  { token: "amazonbot", id: "amazonbot", class: "ai_training" },
  { token: "cohere-ai", id: "cohere-ai", class: "ai_training" },
  { token: "cohere-training-data-crawler", id: "cohere-training-data-crawler", class: "ai_crawler_other" },
  { token: "diffbot", id: "diffbot", class: "ai_training" },
  { token: "imagesiftbot", id: "imagesiftbot", class: "ai_training" },
  { token: "omgilibot", id: "omgilibot", class: "ai_training" },
  { token: "facebookbot", id: "facebookbot", class: "ai_training" },
  { token: "googlebot-image", id: "googlebot-image", class: "search_engine" },
  { token: "googlebot-news", id: "googlebot-news", class: "search_engine" },
  { token: "googlebot-video", id: "googlebot-video", class: "search_engine" },
  { token: "googlebot", id: "googlebot", class: "search_engine" },
  { token: "bingbot", id: "bingbot", class: "search_engine" },
  { token: "duckduckbot", id: "duckduckbot", class: "search_engine" },
  { token: "yandexbot", id: "yandexbot", class: "search_engine" },
  { token: "baiduspider", id: "baiduspider", class: "search_engine" },
  { token: "applebot", id: "applebot", class: "search_engine" },
  { token: "slurp", id: "slurp", class: "search_engine" },
  { token: "sogou", id: "sogou", class: "search_engine" },
  { token: "exabot", id: "exabot", class: "search_engine" },
  { token: "seznambot", id: "seznambot", class: "search_engine" },
  { token: "headlesschrome", id: "headlesschrome", class: "browser_automation" },
  { token: "playwright", id: "playwright", class: "browser_automation" },
  { token: "puppeteer", id: "puppeteer", class: "browser_automation" },
  { token: "selenium", id: "selenium", class: "browser_automation" },
  { token: "phantomjs", id: "phantomjs", class: "browser_automation" },
  { token: "python-requests", id: "python-requests", class: "http_library" },
  { token: "python-urllib", id: "python-urllib", class: "http_library" },
  { token: "go-http-client", id: "go-http-client", class: "http_library" },
  { token: "okhttp", id: "okhttp", class: "http_library" },
  { token: "curl/", id: "curl", class: "http_library" },
  { token: "wget/", id: "wget", class: "http_library" },
  { token: "node-fetch", id: "node-fetch", class: "http_library" },
  { token: "axios/", id: "axios", class: "http_library" },
  { token: "scrapy", id: "scrapy", class: "http_library" },
  { token: "nmap", id: "nmap", class: "scanner" },
  { token: "masscan", id: "masscan", class: "scanner" },
  { token: "zgrab", id: "zgrab", class: "scanner" },
  { token: "nuclei", id: "nuclei", class: "scanner" },
];
const MOCK_VERIFIED_CRAWLERS = new Set(["oai-searchbot", "googlebot", "bingbot"]);

function classifyAgentUA(ua) {
  const lower = String(ua || "").toLowerCase();
  if (!lower) return { class: "", crawler: "" };
  for (const p of AGENT_CRAWLER_PATTERNS) {
    if (lower.includes(p.token)) return { class: p.class, crawler: p.id };
  }
  return { class: "", crawler: "" };
}

function simulateAgent(site, ua, ip) {
  void ip;
  const { class: cls, crawler } = classifyAgentUA(ua);
  const verified = crawler !== "" && MOCK_VERIFIED_CRAWLERS.has(crawler);
  const classification = { class: cls, crawler, verified, hosting: false, proxy: false };
  const ap = site.config.agent_policy;
  let action = ap.default_action;
  let challengeProvider = "";
  let matchedRuleIndex = -1;
  let limits = null;
  for (let i = 0; i < ap.rules.length; i++) {
    const r = ap.rules[i];
    const m = r.match || {};
    if (m.category && m.category !== cls) continue;
    if (m.crawler && m.crawler.toLowerCase() !== crawler.toLowerCase()) continue;
    if (m.verified !== undefined && m.verified !== null && Boolean(m.verified) !== verified) continue;
    action = r.action;
    matchedRuleIndex = i;
    if (action === "challenge") challengeProvider = r.challenge_provider || ap.default_challenge_provider || "pow";
    if (action === "limited") {
      const l = { per_minute: 60, per_day: 10000 };
      if (r.limits && typeof r.limits.per_minute === "number" && r.limits.per_minute > 0) l.per_minute = r.limits.per_minute;
      if (r.limits && typeof r.limits.per_day === "number" && r.limits.per_day > 0) l.per_day = r.limits.per_day;
      limits = l;
    }
    break;
  }
  if (matchedRuleIndex === -1 && action === "challenge") challengeProvider = ap.default_challenge_provider || "pow";
  const decision = { action, challenge_provider: challengeProvider, matched_rule_index: matchedRuleIndex };
  if (limits) decision.limits = limits;
  return { classification, decision, traffic: { ...trafficFor(site.id) } };
}

// ---------------------------------------------------------------------------
// Seed data
// ---------------------------------------------------------------------------

const SITE_PROFILES = {
  site_nimbus: { hourly: 38, daily: 960, seed: 7331, types: { pow: 0.32, image: 0.27, arithmetic: 0.22, text: 0.13, audio: 0.06 } },
  site_harbor: { hourly: 9, daily: 235, seed: 9117, types: { pow: 0.3, image: 0.24, arithmetic: 0.3, text: 0.13, audio: 0.03 } },
};

function seedSites() {
  const mk = (id, name, createdAt, updatedAt, publicKey, createdKey, oldKey) => {
    state.sites.push({ id, name, created_at: createdAt, updated_at: updatedAt, config: defaultConfig() });
    if (oldKey) {
      state.keys.push({ id: `key_${randHex(5)}`, site_id: id, public_key: oldKey.public, created_at: oldKey.created_at, revoked_at: oldKey.revoked_at });
    }
    state.keys.push({ id: `key_${randHex(5)}`, site_id: id, public_key: publicKey, created_at: createdKey, revoked_at: null });
  };
  mk("site_nimbus", "Nimbus Store", "2026-11-18T09:24:00Z", "2026-12-21T16:40:00Z", "pub_nm7Qk3xR2vL9pA4tYw8s", "2026-12-02T10:12:00Z", {
    public: "pub_nm2Hd5cJ8rT1mW6qZ0vB",
    created_at: "2026-11-18T09:24:00Z",
    revoked_at: "2026-12-02T10:12:00Z",
  });
  mk("site_harbor", "Harbor Docs", "2026-11-29T15:02:00Z", "2026-12-19T11:05:00Z", "pub_hb5Vd8mS1cK6zE2rXn4k", "2026-11-29T15:02:00Z", null);
}

const PACKS = {
  animals: { pack: "builtin/fauna", words: ["Fox", "Heron", "Otter", "Bison", "Koala", "Whale", "Falcon", "Badger", "Llama", "Gecko", "Panda", "Robin", "Tiger", "Moose", "Raven", "Seal", "Wren", "Camel", "Lynx", "Toucan", "Koala", "Puffin"] },
  vehicles: { pack: "builtin/transit", words: ["Tram", "Ferry", "Tractor", "Scooter", "Kayak", "Caboose", "Glider", "Trolley", "Barge", "Rickshaw", "Tanker", "Skiff", "Combine", "Bulldozer" ] },
  food: { pack: "builtin/market", words: ["Pear", "Baguette", "Radish", "Pretzel", "Lentil", "Apricot", "Dumpling", "Mango", "Walnut", "Pepper", "Sorbet", "Brioche", "Endive", "Pomegranate"] },
  nature: { pack: "builtin/terrain", words: ["Basalt", "Delta", "Tundra", "Fjord", "Mesa", "Glacier", "Canyon", "Marsh", "Dune", "Estuary", "Caldera", "Atoll", "Steppe", "Geyser"] },
  objects: { pack: "builtin/tools", words: ["Compass", "Lantern", "Kettle", "Wrench", "Spindle", "Hourglass", "Calipers", "Bellows", "Sextant", "Trowel", "Abacus", "Chisel", "Locket", "Mortar"] },
  architecture: { pack: "builtin/skyline", words: ["Rotunda", "Belfry", "Cloister", "Pagoda", "Arcade", "Turret", "Atrium", "Viaduct", "Pavilion", "Gable", "Minaret", "Portico", "Bastion", "Cupola"] },
  household: { pack: "builtin/home", words: ["Teapot", "Ottoman", "Colander", "Duvet", "Tumbler", "Hanger", "Trivet", "Carafe", "Doorstop", "Eggcup", "Sieve", "Coaster", "Apron", "Tureen"] },
};
const EXTRA_WORDS = ["Amber", "Birch", "Cedar", "Dusk", "Ember", "Flint", "Grove", "Harbor", "Ivory", "Juniper", "Kelp", "Lumen", "Meadow", "Nectar", "Ochre", "Pebble"];
const BUILTIN_PER_CATEGORY = 22; // 7 × 22 = 154 built-in assets

function seedAssets() {
  const categories = IMAGE_CATEGORIES;
  categories.forEach((cat, ci) => {
    const meta = PACKS[cat];
    for (let i = 0; i < BUILTIN_PER_CATEGORY; i++) {
      const name = meta.words[i % meta.words.length];
      const label = i < meta.words.length ? name : `${EXTRA_WORDS[(ci * 5 + i) % EXTRA_WORDS.length]} ${name}`;
      const id = `ast_bi_${cat.slice(0, 3)}_${String(i + 1).padStart(2, "0")}`;
      const r = rng(hashSeed(id));
      state.assets.push({
        id,
        site_id: null,
        pack: meta.pack,
        category: cat,
        label,
        mime: "image/png",
        width: 512,
        height: 512,
        size_bytes: Math.round(between(r, 16000, 42000)),
        builtin: true,
        created_at: "2026-11-01T00:00:00Z",
      });
    }
  });
}

function builtinSvg(asset) {
  const r = rng(hashSeed(asset.id));
  const palettes = {
    animals: ["#f6efe4", "#c2703d", "#3f3a36", "#e2b13c", "#7c9a6d"],
    vehicles: ["#eef1f5", "#35506e", "#d9482b", "#f2b544", "#8aa1b8"],
    food: ["#fbf3e6", "#c94f3d", "#6a994e", "#e9c46a", "#2f3e46"],
    nature: ["#eaf0e6", "#2f6b4f", "#8ab17d", "#d4a373", "#4a6fa5"],
    objects: ["#f1eef7", "#4f46e5", "#b08968", "#e0a458", "#3d405b"],
    architecture: ["#eef0ee", "#5c6b73", "#c25b3f", "#e6ccb2", "#22333b"],
    household: ["#f7f0ea", "#9c6644", "#588157", "#e07a5f", "#3d405b"],
  };
  const p = palettes[asset.category] || palettes.objects;
  const bg = p[0];
  const a = p[1 + Math.floor(r() * 4)];
  const b = p[1 + Math.floor(r() * 4)];
  const shapes = [];
  const n = 3 + Math.floor(r() * 3);
  for (let i = 0; i < n; i++) {
    const kind = Math.floor(r() * 4);
    const x = Math.round(between(r, 40, 280));
    const y = Math.round(between(r, 50, 270));
    const s = Math.round(between(r, 36, 120));
    const fill = i % 2 === 0 ? a : b;
    const op = between(r, 0.75, 1).toFixed(2);
    if (kind === 0) shapes.push(`<circle cx="${x}" cy="${y}" r="${Math.round(s / 2)}" fill="${fill}" opacity="${op}"/>`);
    else if (kind === 1) shapes.push(`<rect x="${x - s / 2}" y="${y - s / 2}" width="${s}" height="${s}" rx="${Math.round(s * 0.18)}" fill="${fill}" opacity="${op}" transform="rotate(${Math.round(between(r, -20, 20))} ${x} ${y})"/>`);
    else if (kind === 2) shapes.push(`<path d="M${x} ${y - s / 2} L${x + s / 1.6} ${y + s / 2} L${x - s / 1.6} ${y + s / 2} Z" fill="${fill}" opacity="${op}"/>`);
    else shapes.push(`<path d="M${x - s / 2} ${y} Q${x} ${y - s / 1.3} ${x + s / 2} ${y} Q${x} ${y + s / 1.3} ${x - s / 2} ${y} Z" fill="${fill}" opacity="${op}"/>`);
  }
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 320" width="320" height="320"><rect width="320" height="320" fill="${bg}"/><circle cx="160" cy="160" r="128" fill="none" stroke="${p[2]}" stroke-opacity=".12" stroke-width="2"/><clipPath id="c"><circle cx="160" cy="160" r="118"/></clipPath><g clip-path="url(#c)">${shapes.join("")}</g></svg>`;
}

// ---------------------------------------------------------------------------
// Analytics fixtures (deterministic per site + range + time window)
// ---------------------------------------------------------------------------

const RANGE_MS = { "24h": 24 * 3600 * 1000, "7d": 7 * 86400 * 1000, "30d": 30 * 86400 * 1000 };

function analyticsFor(siteId, range) {
  const rkey = RANGE_MS[range] ? range : "24h";
  const now = Date.now();
  const bucketMs = rkey === "24h" ? 3600 * 1000 : 86400 * 1000;
  const count = rkey === "24h" ? 24 : rkey === "7d" ? 7 : 30;
  const interval = rkey === "24h" ? "hour" : "day";
  let to = Math.floor(now / bucketMs) * bucketMs + (rkey === "24h" ? 0 : 0);
  if (rkey === "24h") to = Math.floor(now / bucketMs) * bucketMs + bucketMs; // current hour completes the window
  const from = to - count * bucketMs;
  const profile = SITE_PROFILES[siteId];
  const emptySeries = Array.from({ length: count }, (_, i) => ({ t: from + i * bucketMs, requests: 0, verified: 0, failed: 0, blocked: 0, rate_limited: 0 }));
  if (!profile) {
    return {
      range: rkey,
      from,
      to,
      interval,
      totals: { requests: 0, challenges_issued: 0, passive_approved: 0, verified: 0, failed: 0, success_rate: 0, blocked: 0, rate_limited: 0 },
      series: emptySeries,
      challenge_types: [],
      risk_bands: [],
      latency: { verify_p50_ms: null, verify_p95_ms: null },
      completion: { p50_ms: null, p95_ms: null },
      rate_limit_events: 0,
      top_actions: [],
    };
  }
  const base = rkey === "24h" ? profile.hourly : profile.daily;
  const totals = { requests: 0, challenges_issued: 0, passive_approved: 0, verified: 0, failed: 0, success_rate: 0, blocked: 0, rate_limited: 0 };
  const series = [];
  for (let i = 0; i < count; i++) {
    const t = from + i * bucketMs;
    const d = new Date(t);
    // Deterministic pseudo-random from site + bucket timestamp.
    const r = rng(hashSeed(`${siteId}:${rkey}:${t}`));
    let factor;
    if (rkey === "24h") {
      const hour = d.getUTCHours();
      factor = 0.42 + 0.58 * Math.max(0, Math.sin(((hour - 3) / 24) * Math.PI * 2 - Math.PI / 2) * 0.5 + 0.5);
    } else {
      const day = d.getUTCDay();
      factor = day === 0 || day === 6 ? 0.62 : 1.0;
    }
    const requests = Math.max(0, Math.round(base * factor * between(r, 0.82, 1.2)));
    const passive = Math.round(requests * between(r, 0.36, 0.48));
    const issued = requests - passive;
    const verified = Math.round(issued * between(r, 0.76, 0.86));
    const failed = Math.round(issued * between(r, 0.045, 0.08));
    const blocked = Math.max(0, Math.round(requests * between(r, 0.004, 0.018)));
    const rateLimited = Math.max(0, Math.round(requests * between(r, 0.002, 0.011)));
    series.push({ t, requests, verified, failed, blocked, rate_limited: rateLimited });
    totals.requests += requests;
    totals.passive_approved += passive;
    totals.challenges_issued += issued;
    totals.verified += verified;
    totals.failed += failed;
    totals.blocked += blocked;
    totals.rate_limited += rateLimited;
  }
  const completed = totals.verified + totals.failed;
  totals.success_rate = completed > 0 ? totals.verified / completed : 0;

  const r2 = rng(hashSeed(`${siteId}:${rkey}:types`));
  const challengeTypes = [];
  let allocated = 0;
  const typeEntries = Object.entries(profile.types).filter(([, w]) => w > 0);
  typeEntries.forEach(([type, weight], idx) => {
    const issued = idx === typeEntries.length - 1 ? Math.max(0, totals.challenges_issued - allocated) : Math.round(totals.challenges_issued * weight * between(r2, 0.92, 1.08));
    allocated += issued;
    if (issued <= 0) return;
    const verified = Math.round(issued * between(r2, 0.78, 0.88));
    const failed = siteId === "site_harbor" && type === "text" ? Math.round(issued * 0.45) : Math.round(issued * between(r2, 0.04, 0.08));
    const avg = { pow: 0.8, arithmetic: 0.6, image: 2.4, text: 1.9, audio: 0.9 }[type] || 1;
    const p50 = { pow: 950, arithmetic: 4100, image: 6800, text: 7400, audio: 5200 }[type] || 5000;
    const noCompletions = siteId === "site_harbor" && type === "audio";
    challengeTypes.push({
      type,
      issued,
      verified: noCompletions ? 0 : verified,
      failed: noCompletions ? 0 : failed,
      avg_verify_ms: Math.round(avg * between(r2, 0.8, 1.3) * 100) / 100,
      p50_completion_ms: noCompletions ? null : Math.round(p50 * between(r2, 0.82, 1.25)),
      p95_completion_ms: noCompletions ? null : Math.round(p50 * between(r2, 1.9, 2.6)),
    });
  });

  const r3 = rng(hashSeed(`${siteId}:${rkey}:bands`));
  const monitor = Math.round(totals.challenges_issued * between(r3, 0.14, 0.2));
  const strong = Math.round(totals.challenges_issued * between(r3, 0.16, 0.24));
  const block = Math.round(totals.blocked * 0.7);
  const challengeBand = Math.max(0, totals.requests - totals.passive_approved - monitor - strong - block);
  const riskBands = [
    { band: "passive", count: totals.passive_approved },
    { band: "monitor", count: monitor },
    { band: "challenge", count: challengeBand },
    { band: "strong", count: strong },
    { band: "block", count: block },
  ].filter((b) => b.count > 0);

  const scale = rkey === "24h" ? 1 : rkey === "7d" ? 1.05 : 1.12;
  return {
    range: rkey,
    from,
    to,
    interval,
    totals,
    series,
    challenge_types: challengeTypes,
    risk_bands: riskBands,
    latency: { verify_p50_ms: Math.round(1.1 * scale * 100) / 100, verify_p95_ms: Math.round(3.6 * scale * 100) / 100 },
    completion: { p50_ms: Math.round(4300 * scale), p95_ms: Math.round(10400 * scale) },
    rate_limit_events: totals.rate_limited + 3,
    top_actions: [
      { action: "signup", count: Math.round(totals.requests * 0.41) },
      { action: "login", count: Math.round(totals.requests * 0.32) },
      { action: "checkout", count: Math.round(totals.requests * 0.15) },
      { action: "reset_password", count: Math.round(totals.requests * 0.07) },
      { action: "contact", count: Math.round(totals.requests * 0.05) },
    ],
  };
}

function stats24h(siteId) {
  const a = analyticsFor(siteId, "24h");
  return { requests_24h: a.totals.requests, verified_24h: a.totals.verified, passive_24h: a.totals.passive_approved };
}

// ---------------------------------------------------------------------------
// Risk decision fixtures
// ---------------------------------------------------------------------------

const NETWORK_UNAVAILABLE = [
  { name: "network.reputation", category: "network", value: "unavailable", confidence: 0, available: false, explanation: "no reputation feed configured", disposition: "unknown", points: 0 },
  { name: "network.hosting", category: "network", value: "unavailable", confidence: 0, available: false, explanation: "no hosting reputation feed configured", disposition: "unknown", points: 0 },
  { name: "network.vpn_proxy", category: "network", value: "unavailable", confidence: 0, available: false, explanation: "no reputation feed configured", disposition: "unknown", points: 0 },
];

function sig(name, category, value, confidence, points, explanation, disposition = "normal", available = true) {
  return { name, category, value, confidence, available, explanation, disposition, points };
}

function seedDecisions() {
  const now = Date.now();
  const mk = (siteId, idx, minutesAgo, spec) => {
    const r = rng(hashSeed(`${siteId}:dec:${idx}`));
    const ts = iso(now - minutesAgo * 60000);
    const sessionId = `ses_${randHex(8)}`;
    void r;
    return {
      ts,
      site_id: siteId,
      session_id: sessionId,
      challenge_id: spec.band === "block" ? "" : `chl_${randHex(7)}`,
      action: spec.action,
      score: spec.score,
      band: spec.band,
      signals: spec.signals,
      summary: spec.summary || "",
    };
  };

  const baseUa = (extra = {}) => [
    sig("ua.present", "useragent", "present", 0.5, 0, "User-Agent is present"),
    extra.automation ? sig("ua.automation", "useragent", extra.automation, 0.9, 40, `User-Agent contains automation identifier ${extra.automation}`, "suspicious") : sig("ua.automation", "useragent", "none", 0.5, 0, "no automation identifiers found"),
    extra.library ? sig("ua.http_library", "useragent", extra.library, 0.9, 30, `User-Agent identifies an HTTP library or CLI client: ${extra.library}`, "suspicious") : sig("ua.http_library", "useragent", "none", 0.5, 0, "not an HTTP library client"),
    extra.crawler ? sig("ua.crawler", "useragent", extra.crawler, 0.8, 10, `known crawler/bot User-Agent: ${extra.crawler} (not malicious by itself)`, "unknown") : sig("ua.crawler", "useragent", "none", 0.5, 0, "not a known crawler"),
    extra.browser ? sig("ua.browser", "useragent", extra.browser, 0.6, 8, "browser could not be identified as a mainstream browser", "suspicious") : sig("ua.browser", "useragent", "Chrome 131", 0.5, 0, "recognized browser: Chrome 131"),
    sig("ua.os", "useragent", "Windows", 0.5, 0, "operating system: Windows"),
    extra.consistency ? sig("ua.consistency", "useragent", "mismatch:platform,model", 0.8, 15, "User-Agent disagrees with client hints: platform, model", "suspicious") : sig("ua.consistency", "useragent", "consistent", 0.5, 0, "User-Agent is consistent with client hints"),
  ];

  const baseHeaders = (extra = {}) => [
    sig("headers.accept", "headers", extra.accept || "text/html,application/xhtml+xml", 0.5, 0, extra.accept ? "browser Accept header present" : "Accept header present", extra.accept ? "suspicious" : "normal"),
    extra.language ? sig("headers.accept_language", "headers", "missing", 0.8, 8, "browser request is missing the Accept-Language header", "suspicious") : sig("headers.accept_language", "headers", "en-US,en;q=0.9", 0.5, 0, "Accept-Language header present"),
    sig("headers.accept_encoding", "headers", "gzip, br", 0.5, 0, "Accept-Encoding header present"),
    extra.secFetch ? sig("headers.sec_fetch", "headers", "missing", 0.7, 6, "browser request is missing Fetch Metadata headers", "suspicious") : sig("headers.sec_fetch", "headers", "same-origin", 0.5, 0, "Fetch Metadata headers present"),
    sig("headers.sec_ch_ua", "headers", "Chromium;v=131", 0.5, 0, "client hints present"),
    sig("headers.consistency", "headers", "consistent", 0.5, 0, "headers are consistent with the claimed browser"),
  ];

  const baseBrowser = (extra = {}) => [
    extra.missing
      ? sig("browser.report", "browser", "missing", 0.8, 15, "no browser telemetry: script did not run or was not reported", "suspicious")
      : sig("browser.report", "browser", "js=true", 0.5, 0, "browser telemetry present with JavaScript enabled"),
    extra.noWorker
      ? sig("browser.capabilities", "browser", "webcrypto=true,worker=false", 0.5, 4, "browser report claims a Web Worker is unavailable", "unknown")
      : sig("browser.capabilities", "browser", "webcrypto=true,worker=true", 0.5, 0, "WebCrypto and Web Worker available per report"),
    extra.slowInit
      ? sig("browser.init", "browser", 18, 0.6, 6, "browser initialization time is implausible", "suspicious")
      : sig("browser.init", "browser", 9, 0.5, 0, "browser initialization time is plausible"),
  ];

  const baseSession = (extra = {}) => [
    extra.token === "new"
      ? sig("session.token", "session", "new", 0.8, 10, "new session: no history yet", "unknown")
      : extra.token === "invalid"
        ? sig("session.token", "session", "invalid", 0.9, 30, "unknown, expired or wrong-site session token supplied", "suspicious")
        : sig("session.token", "session", "valid", 0.5, 0, "existing valid session token"),
    extra.cookieMismatch
      ? sig("session.cookie", "session", "mismatch", 0.8, 15, "session cookie does not match the session token in the request", "suspicious")
      : sig("session.cookie", "session", "match", 0.5, 0, "session cookie matches the request session"),
    extra.uaChanged
      ? sig("session.ua", "session", "changed", 0.7, 12, "User-Agent changed during an existing session", "suspicious")
      : sig("session.ua", "session", "unchanged", 0.5, 0, "User-Agent matches the session’s original User-Agent"),
    extra.history === "verified"
      ? sig("session.history", "session", 2, 0.8, -8, "previously verified session")
      : sig("session.history", "session", 0, 0.5, 0, "existing session with no prior verifications"),
  ];

  const baseBehavior = (extra = {}) => [
    extra.challengeRate ? sig("behavior.challenge_rate", "behavior", { session_10m: 9, ip_10m: 24 }, 0.75, 14, "unusually many challenge requests for this session", "suspicious") : sig("behavior.challenge_rate", "behavior", { session_10m: 1, ip_10m: 3 }, 0.5, 0, "challenge creation rate is normal"),
    sig("behavior.request_rate", "behavior", 4, 0.5, 0, "request rate is normal"),
    extra.failureRate ? sig("behavior.failure_rate", "behavior", 5, 0.75, 18, "repeated failed verifications for this session", "suspicious") : sig("behavior.failure_rate", "behavior", 0, 0.5, 0, "no recent failed verifications"),
    extra.tokenReuse ? sig("behavior.token_reuse", "behavior", 3, 0.9, 35, "verification token reuse attempts recorded for this IP", "confirmed_abuse") : sig("behavior.token_reuse", "behavior", 0, 0.5, 0, "no token reuse recorded"),
    extra.fastCompletion ? sig("behavior.fast_completion", "behavior", 2, 0.75, 16, "implausibly fast successful solves for this session", "suspicious") : sig("behavior.fast_completion", "behavior", 0, 0.5, 0, "no implausibly fast solves"),
    extra.mismatch ? sig("behavior.session_mismatch", "behavior", 2, 0.8, 15, "verify attempts with a foreign or missing session for this IP", "suspicious") : sig("behavior.session_mismatch", "behavior", 0, 0.5, 0, "no session mismatches"),
    sig("behavior.endpoint_abuse", "behavior", 0, 0.5, 0, "no endpoint abuse recorded"),
  ];

  const nimbus = [];
  const scenarios = [
    { score: 12, band: "passive", action: "allow", minutes: 4, parts: { ua: {}, headers: {}, browser: {}, session: { token: "new", history: "verified" }, behavior: {} }, summary: "Ordinary browser with a clean session history — approved passively." },
    { score: 27, band: "monitor", action: "monitor", minutes: 13, parts: { ua: { crawler: "Googlebot" }, headers: {}, browser: {}, session: { token: "new" }, behavior: {} }, summary: "A crawler User-Agent adds a small amount of risk; a silent proof of work is enough." },
    { score: 47, band: "challenge", action: "challenge", minutes: 21, parts: { ua: {}, headers: { language: true }, browser: {}, session: { token: "new" }, behavior: { challengeRate: true } }, summary: "Missing Accept-Language and a burst of challenge requests land in the challenge band." },
    { score: 18, band: "passive", action: "allow", minutes: 29, parts: { ua: {}, headers: {}, browser: {}, session: { history: "verified" }, behavior: {} }, summary: "Returning verified session on a mainstream browser." },
    { score: 64, band: "challenge", action: "challenge", minutes: 38, parts: { ua: {}, headers: { secFetch: true }, browser: { noWorker: true, slowInit: true }, session: { uaChanged: true }, behavior: {} }, summary: "Browser claims, header and session inconsistencies suggest a scripted client." },
    { score: 33, band: "monitor", action: "monitor", minutes: 52, parts: { ua: { browser: "UnknownBrowser" }, headers: { language: true }, browser: {}, session: {}, behavior: {} }, summary: "Unrecognized browser with a missing language header." },
    { score: 76, band: "strong", action: "strong_challenge", minutes: 67, parts: { ua: { library: "python-requests" }, headers: { language: true, secFetch: true }, browser: { missing: true }, session: { token: "new" }, behavior: {} }, summary: "HTTP library User-Agent with no browser telemetry requires a strong challenge." },
    { score: 15, band: "passive", action: "allow", minutes: 83, parts: { ua: {}, headers: {}, browser: {}, session: {}, behavior: {} }, summary: "Clean browser request." },
    { score: 94, band: "block", action: "block", minutes: 96, parts: { ua: { automation: "HeadlessChrome", library: "curl" }, headers: { language: true, secFetch: true }, browser: { missing: true }, session: { token: "invalid", cookieMismatch: true }, behavior: { tokenReuse: true } }, summary: "Headless automation, curl signature, invalid session and token reuse attempts." },
    { score: 41, band: "challenge", action: "challenge", minutes: 118, parts: { ua: { browser: "UnknownBrowser", consistency: true }, headers: {}, browser: {}, session: { token: "new" }, behavior: { challengeRate: true } }, summary: "User-Agent disagrees with client hints and request rate is elevated." },
    { score: 22, band: "monitor", action: "monitor", minutes: 142, parts: { ua: {}, headers: { secFetch: true }, browser: { slowInit: true }, session: {}, behavior: {} }, summary: "Missing Fetch Metadata headers and an implausible init time." },
    { score: 58, band: "challenge", action: "challenge", minutes: 171, parts: { ua: {}, headers: {}, browser: {}, session: { uaChanged: true, history: "verified" }, behavior: { failureRate: true } }, summary: "Session User-Agent changed mid-session and several verifications failed." },
    { score: 31, band: "monitor", action: "monitor", minutes: 205, parts: { ua: { crawler: "AhrefsBot" }, headers: { language: true }, browser: {}, session: { token: "new" }, behavior: {} }, summary: "Known crawler with missing language header." },
    { score: 72, band: "strong", action: "strong_challenge", minutes: 244, parts: { ua: {}, headers: { accept: "*/*", language: true, secFetch: true }, browser: { noWorker: true }, session: { token: "invalid" }, behavior: { fastCompletion: true } }, summary: "Invalid session token, wildcard Accept and fast completions." },
    { score: 11, band: "passive", action: "allow", minutes: 290, parts: { ua: {}, headers: {}, browser: {}, session: { history: "verified" }, behavior: {} }, summary: "Returning verified visitor." },
    { score: 49, band: "challenge", action: "challenge", minutes: 340, parts: { ua: {}, headers: {}, browser: {}, session: { token: "new" }, behavior: { challengeRate: true, mismatch: true } }, summary: "Session mismatches and elevated challenge rate." },
  ];
  scenarios.forEach((sc, i) => {
    const p = sc.parts;
    nimbus.push(mk("site_nimbus", i, sc.minutes, { action: sc.action, band: sc.band, score: sc.score, summary: sc.summary, signals: [...baseUa(p.ua), ...baseHeaders(p.headers), ...baseBrowser(p.browser), ...baseSession(p.session), ...baseBehavior(p.behavior), ...NETWORK_UNAVAILABLE] }));
  });
  state.decisions.set("site_nimbus", nimbus);

  const harborScenarios = [
    { score: 9, band: "passive", action: "allow", minutes: 9, parts: { ua: {}, headers: {}, browser: {}, session: { history: "verified" }, behavior: {} }, summary: "Returning verified reader." },
    { score: 26, band: "monitor", action: "monitor", minutes: 34, parts: { ua: { crawler: "bingbot" }, headers: {}, browser: {}, session: { token: "new" }, behavior: {} }, summary: "Crawler User-Agent with a fresh session." },
    { score: 44, band: "challenge", action: "challenge", minutes: 77, parts: { ua: {}, headers: { language: true, secFetch: true }, browser: { slowInit: true }, session: { token: "new" }, behavior: {} }, summary: "Missing headers and slow initialization." },
    { score: 16, band: "passive", action: "allow", minutes: 132, parts: { ua: {}, headers: {}, browser: {}, session: {}, behavior: {} }, summary: "Clean browser request." },
    { score: 79, band: "strong", action: "strong_challenge", minutes: 210, parts: { ua: { library: "Go-http-client" }, headers: { language: true }, browser: { missing: true }, session: { token: "invalid" }, behavior: {} }, summary: "Go HTTP client with an invalid session token." },
    { score: 92, band: "block", action: "block", minutes: 320, parts: { ua: { automation: "HeadlessChrome" }, headers: { language: true, secFetch: true }, browser: { missing: true }, session: { token: "invalid", cookieMismatch: true }, behavior: { tokenReuse: true, challengeRate: true } }, summary: "Automation markers, invalid session and token reuse." },
  ];
  state.decisions.set("site_harbor", harborScenarios.map((sc, i) => {
    const p = sc.parts;
    return mk("site_harbor", i, sc.minutes, { action: sc.action, band: sc.band, score: sc.score, summary: sc.summary, signals: [...baseUa(p.ua), ...baseHeaders(p.headers), ...baseBrowser(p.browser), ...baseSession(p.session), ...baseBehavior(p.behavior), ...NETWORK_UNAVAILABLE] });
  }));
}

const hoursAgo = (h) => h * 3600000;

function seedAudit() {
  const now = Date.now();
  const entries = [
    { event: "server.start", level: "info", message: "Verity 1.0.0 started in development mode", actor: "system", data: { environment: "development", version: "1.0.0", base_url: `http://localhost:${PORT}` } },
    { event: "auth.login", level: "info", message: "Administrator signed in", actor: "admin", site_id: "", data: { ip_hash: "9f2c1ab4e7", user_agent: "Chrome" } },
    { event: "site.created", level: "info", message: "Site “Nimbus Store” created", actor: "admin", site_id: "site_nimbus", data: { site_id: "site_nimbus", name: "Nimbus Store" } },
    { event: "site.created", level: "info", message: "Site “Harbor Docs” created", actor: "admin", site_id: "site_harbor", data: { site_id: "site_harbor", name: "Harbor Docs" } },
    { event: "site.keys_rotated", level: "info", message: "Keys rotated for “Nimbus Store”", actor: "admin", site_id: "site_nimbus", data: { site_id: "site_nimbus", revoked: 1 } },
    { event: "site.config_updated", level: "info", message: "Appearance updated for “Nimbus Store”", actor: "admin", site_id: "site_nimbus", data: { site_id: "site_nimbus", sections: ["widget"] } },
    { event: "asset.uploaded", level: "info", message: "3 assets uploaded to “Nimbus Store”", actor: "admin", site_id: "site_nimbus", data: { site_id: "site_nimbus", imported: 3, skipped: 0 } },
    { event: "auth.login_failed", level: "warn", message: "Failed administrator sign-in", actor: "anonymous", site_id: "", data: { ip_hash: "c41d8e0a72", reason: "invalid credentials" } },
    { event: "asset.rejected", level: "warn", message: "Upload rejected: SVG is not an accepted image type", actor: "admin", site_id: "site_harbor", data: { site_id: "site_harbor", filename: "logo.svg", reason: "unsupported media type" } },
    { event: "rate_limit.exceeded", level: "warn", message: "Challenge rate limit exceeded for 14 requests from one IP", actor: "system", site_id: "site_nimbus", data: { site_id: "site_nimbus", scope: "challenge_per_minute_ip", limit: 30, bucket_hash: "7bd1f0c9a4" } },
    { event: "token.reuse_detected", level: "error", message: "Verification token reuse attempt blocked", actor: "system", site_id: "site_nimbus", data: { site_id: "site_nimbus", token_hash: "5e9a…c1", ip_hash: "2fa0b6d8e1", action: "signup" } },
    { event: "auth.login_failed", level: "warn", message: "Failed administrator sign-in", actor: "anonymous", site_id: "", data: { ip_hash: "c41d8e0a72", reason: "invalid credentials" } },
    { event: "cleanup.completed", level: "info", message: "Retention cleanup removed expired challenges and rate-limit events", actor: "system", data: { older_than_days: 30, removed_challenges: 1482, removed_rate_limit_events: 64 } },
    { event: "site.config_updated", level: "info", message: "Risk thresholds updated for “Harbor Docs”", actor: "admin", site_id: "site_harbor", data: { site_id: "site_harbor", sections: ["risk"] } },
  ];
  // Newest first, spread over the last 6 days.
  const offsets = [0.12, 1.4, 6, 6.2, 22, 40, 52, 61, 66, 79, 88, 91, 96, 120];
  let seq = 1;
  for (let i = entries.length - 1; i >= 0; i--) {
    const e = entries[i];
    state.audit.unshift({
      id: seq,
      ts: iso(now - hoursAgo(offsets[i] ?? 24 * (entries.length - i))),
      site_id: e.site_id || "",
      actor: e.actor,
      event: e.event,
      level: e.level,
      message: e.message,
      data: e.data,
    });
  }
  // Keep chronological ids roughly aligned with timestamps (newest = largest id).
  state.audit.sort((a, b) => new Date(b.ts) - new Date(a.ts));
  state.audit.forEach((e, i) => {
    e.id = state.audit.length - i;
  });
  state.auditSeq = state.audit.length + 1;
}

function seedIntegrity() {
  state.integrity.set("site_nimbus", [
    { id: "int_seed01", label: "Support footer field", kind: "field", token: "vc_9f2a6c41d8b3e507", hits: 3, created_at: "2026-12-10T09:15:00Z", expires_at: null },
    { id: "int_seed02", label: "Pricing page link", kind: "link", token: "vc_4b7d1e93a0c6f285", hits: 0, created_at: "2026-12-14T12:30:00Z", expires_at: "2027-03-14T12:30:00Z" },
  ]);
  state.integritySeq = 3;
}

function seedAgentSummary() {
  state.agentSummary.clear();
  state.agentSummary.set("site_nimbus", { blocked: 4, limited: 9, challenged: 6, allowed: 27 });
}

function seed() {
  seedSites();
  seedAssets();
  seedDecisions();
  seedIntegrity();
  seedAgentSummary();
  seedAudit();
}

/** Test helper: wipe all mutable state and reseed. `empty` leaves no sites. */
function resetState(empty = false) {
  state.admin = { username: ADMIN_USERNAME, password: ADMIN_PASSWORD };
  state.sessions.clear();
  state.loginChallengeEnabled = false;
  state.internalSite = null;
  state.internalKey = null;
  state.sites = [];
  state.keys = [];
  state.assets = [];
  state.uploads.clear();
  state.audit = [];
  state.decisions.clear();
  state.traffic.clear();
  state.integrity.clear();
  state.agentSummary.clear();
  state.integritySeq = 1;
  state.auditSeq = 1;
  seed();
  if (empty) {
    state.sites = [];
    state.keys = [];
    state.decisions.clear();
    state.integrity.clear();
    state.traffic.clear();
    state.agentSummary.clear();
  }
}

// ---------------------------------------------------------------------------
// Admin password policy + login challenge (mirrors internal/token)
// ---------------------------------------------------------------------------

const COMMON_PASSWORDS = new Set([
  "change_this", "changeme", "change-me", "changethis", "change-this", "password", "password123", "password1234",
  "admin", "admin123", "admin1234", "administrator", "verity", "verity123", "secret", "letmein",
  "qwerty", "qwerty123", "123456", "12345678", "123456789", "1234567890", "111111", "abc123",
  "your-password", "replace-me", "welcome", "welcome123", "iloveyou", "default", "root", "test", "pass",
]);
const COMMON_FRAGMENTS = [
  "changeme", "changethis", "changeit", "usealong", "longrandom", "replacewith", "replaceme", "yourpassword",
  "yourown", "placeholder", "examplepassword", "adminpassword", "admin123", "veritypassword", "password123",
  "letmein", "qwerty",
];

function validateAdminPassword(password, username) {
  const chars = Array.from(password).length;
  if (chars < 12 || chars > 200) return "password must be 12–200 characters";
  let classes = 0;
  if (/\p{Ll}/u.test(password)) classes += 1;
  if (/\p{Lu}/u.test(password)) classes += 1;
  if (/\p{Nd}/u.test(password)) classes += 1;
  if (/[^\p{Ll}\p{Lu}\p{Nd}]/u.test(password)) classes += 1;
  if (classes < 2) return "password must mix at least two of: lower case, upper case, digits, symbols";
  const uname = String(username || "").trim();
  if (Array.from(uname).length >= 3 && password.toLowerCase().includes(uname.toLowerCase())) return "password must not contain the username";
  const lowered = password.trim().toLowerCase();
  if (COMMON_PASSWORDS.has(lowered)) return "password is too common or a placeholder";
  const normalized = lowered.replace(/[^a-z0-9]/g, "");
  if (COMMON_FRAGMENTS.some((frag) => normalized.includes(frag))) return "password is too common or a placeholder";
  return null;
}

function ensureInternalSite() {
  if (!state.internalSite) {
    state.internalSite = { id: "site_internal_admin_login", name: "Admin sign-in verification", created_at: nowIso(), updated_at: nowIso(), config: defaultConfig() };
  }
  if (!state.internalKey) {
    state.internalKey = {
      id: "key_internal_admin_login",
      site_id: state.internalSite.id,
      public_key: "pub_admin_login_challenge",
      secret_key: `vsk_mock_internal_${randHex(12)}`,
      created_at: nowIso(),
      revoked_at: null,
    };
  }
  return state.internalSite;
}

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

function currentSession(req) {
  const token = parseCookies(req)[COOKIE_NAME];
  if (!token) return null;
  const sess = state.sessions.get(token);
  if (!sess) return null;
  if (sess.expires < Date.now()) {
    state.sessions.delete(token);
    return null;
  }
  return { token, ...sess };
}

function cookieHeader(token, maxAgeSeconds) {
  return `${COOKIE_NAME}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAgeSeconds}`;
}

/** Returns the session or writes 401/403 and returns null. */
function requireAuth(req, res, { csrf = true } = {}) {
  const sess = currentSession(req);
  if (!sess) {
    apiError(res, 401, "unauthorized", "authentication required");
    return null;
  }
  if (csrf) {
    const header = req.headers["x-csrf-token"];
    if (!header || header !== sess.csrf) {
      apiError(res, 403, "csrf_invalid", "CSRF token missing or invalid");
      return null;
    }
  }
  return sess;
}

// ---------------------------------------------------------------------------
// Admin API handlers
// ---------------------------------------------------------------------------

const siteView = (s) => {
  const k = activeKey(s.id);
  return { id: s.id, name: s.name, created_at: s.created_at, updated_at: s.updated_at, public_key: k ? k.public_key : "", ...stats24h(s.id) };
};

const keyView = (k) => ({ id: k.id, site_id: k.site_id, public_key: k.public_key, created_at: k.created_at, revoked_at: k.revoked_at ?? null });

function publicSiteKeys(siteId) {
  return state.keys.filter((k) => k.site_id === siteId).sort((a, b) => (b.revoked_at === null) - (a.revoked_at === null) || new Date(b.created_at) - new Date(a.created_at));
}

async function handleAdmin(req, res, url) {
  const method = req.method || "GET";
  const parts = url.pathname.split("/").filter(Boolean); // api, v1, admin, ...
  const seg = parts.slice(3); // after /api/v1/admin
  const route = seg.join("/");

  // ---- Auth endpoints ----
  if (method === "GET" && route === "login/config") {
    return json(res, 200, {
      challenge_required: state.loginChallengeEnabled,
      sitekey: state.loginChallengeEnabled && state.internalKey ? state.internalKey.public_key : "",
    });
  }

  if (method === "POST" && route === "login") {
    const { body } = await readJson(req);
    const username = body && typeof body.username === "string" ? body.username.trim() : "";
    const password = body && typeof body.password === "string" ? body.password : "";
    if (!username || !password) return apiError(res, 400, "invalid_request", "username and password are required");
    if (state.loginChallengeEnabled) {
      const verityToken = body && typeof body.verity_token === "string" ? body.verity_token.trim() : "";
      if (!verityToken) return apiError(res, 403, "challenge_required", "complete the Verity verification to sign in");
      if (!verityToken.startsWith("vfy_") || verityToken.length < 5) return apiError(res, 403, "invalid_challenge", "Verity verification failed or expired; complete it again");
    }
    if (username !== state.admin.username || password !== state.admin.password) {
      audit("auth.login_failed", "warn", "Failed administrator sign-in", { actor: "anonymous", data: { ip_hash: randHex(5), reason: "invalid credentials" } });
      return apiError(res, 401, "invalid_credentials", "invalid username or password");
    }
    const token = randHex(24);
    const csrf = randB64u(24);
    state.sessions.set(token, { username, csrf, expires: Date.now() + SESSION_TTL_MS });
    audit("auth.login", "info", "Administrator signed in", { actor: username, data: { ip_hash: randHex(5) } });
    return json(res, 200, { username, csrf_token: csrf }, { "Set-Cookie": cookieHeader(token, SESSION_TTL_MS / 1000) });
  }

  if (method === "GET" && route === "me") {
    const sess = requireAuth(req, res, { csrf: false });
    if (!sess) return;
    return json(res, 200, { username: sess.username, csrf_token: sess.csrf, environment: "development", version: "1.0.0", base_url: `http://localhost:${PORT}` });
  }

  // Every other admin route requires a session.
  const mutating = method !== "GET" && method !== "HEAD";
  const sess = requireAuth(req, res, { csrf: mutating });
  if (!sess) return;

  // ---- Logout / password ----
  if (method === "POST" && route === "logout") {
    state.sessions.delete(sess.token);
    audit("auth.logout", "info", "Administrator signed out", { actor: sess.username });
    res.writeHead(204, { "Set-Cookie": cookieHeader("", 0), "Cache-Control": "no-store" });
    return res.end();
  }

  if (method === "POST" && route === "password") {
    const { body } = await readJson(req);
    const cur = body && typeof body.current_password === "string" ? body.current_password : "";
    const next = body && typeof body.new_password === "string" ? body.new_password : "";
    if (cur !== state.admin.password) return apiError(res, 401, "invalid_credentials", "current password is incorrect");
    if (next === cur) return apiError(res, 422, "validation_failed", "new password must differ from the current password");
    const pwErr = validateAdminPassword(next, state.admin.username);
    if (pwErr) return apiError(res, 422, "validation_failed", `new ${pwErr}`);
    state.admin.password = next;
    audit("auth.password_changed", "info", "Administrator password changed", { actor: sess.username });
    return json(res, 200, { ok: true });
  }

  // ---- Sites ----
  if (route === "sites" && method === "GET") {
    return json(res, 200, { sites: state.sites.map(siteView) });
  }

  if (route === "sites" && method === "POST") {
    const { body } = await readJson(req);
    const name = body && typeof body.name === "string" ? body.name.trim() : "";
    if (!name) return apiError(res, 422, "invalid_request", "name is required");
    if (name.length > 64) return apiError(res, 422, "validation_failed", "name must be at most 64 characters");
    const now = nowIso();
    const site = { id: `site_${randHex(5)}`, name, created_at: now, updated_at: now, config: defaultConfig() };
    const key = { id: `key_${randHex(6)}`, site_id: site.id, public_key: `pub_${randB64u(11).replace(/[^A-Za-z0-9]/g, "").slice(0, 18)}${randHex(2)}`, secret_key: `vsk_${randB64u(30).replace(/[^A-Za-z0-9]/g, "")}`, created_at: now, revoked_at: null };
    state.sites.push(site);
    state.keys.push(key);
    state.decisions.set(site.id, []);
    audit("site.created", "info", `Site “${name}” created`, { actor: sess.username, site_id: site.id, data: { site_id: site.id, name } });
    return json(res, 201, {
      site: siteView(site),
      config: site.config,
      keys: { key_id: key.id, public_key: key.public_key, secret_key: key.secret_key },
    });
  }

  if (seg[0] === "sites" && seg[1] && seg.length === 2) {
    const site = findSite(seg[1]);
    if (!site) return apiError(res, 404, "not_found", "site not found");
    if (method === "GET") {
      const k = activeKey(site.id);
      return json(res, 200, {
        site: { id: site.id, name: site.name, created_at: site.created_at, updated_at: site.updated_at },
        public_key: k ? k.public_key : "",
        keys: publicSiteKeys(site.id).map(keyView),
        config: site.config,
        traffic: trafficFor(site.id),
        packs: sitePacks(site.id),
        stats_24h: stats24h(site.id),
      });
    }
    if (method === "PATCH") {
      const { body } = await readJson(req);
      if (!body || typeof body !== "object" || Array.isArray(body)) return apiError(res, 400, "invalid_request", "body must be a JSON object");
      for (const k of Object.keys(body)) if (!["name", "config"].includes(k)) return apiError(res, 422, "invalid_request", `unknown field "${k}"`);
      let newName = site.name;
      if (body.name !== undefined) {
        if (typeof body.name !== "string" || !body.name.trim()) return apiError(res, 422, "invalid_request", "name must not be empty");
        if (body.name.trim().length > 80) return apiError(res, 422, "invalid_request", "name must be at most 80 characters");
        newName = body.name.trim();
      }
      let newConfig = site.config;
      if (body.config !== undefined) {
        const merged = applyConfigPatch(site.config, body.config);
        if (merged.error) return apiError(res, 422, "invalid_request", merged.error);
        newConfig = merged.config;
      }
      site.name = newName;
      site.config = newConfig;
      site.updated_at = nowIso();
      const sections = body.config && typeof body.config === "object" ? Object.keys(body.config) : [];
      audit("site.config_updated", "info", sections.length ? `${sections.map((s) => s[0].toUpperCase() + s.slice(1)).join(", ")} updated for “${site.name}”` : `Site “${site.name}” updated`, { actor: sess.username, site_id: site.id, data: { site_id: site.id, sections } });
      const k = activeKey(site.id);
      return json(res, 200, {
        site: { id: site.id, name: site.name, created_at: site.created_at, updated_at: site.updated_at },
        public_key: k ? k.public_key : "",
        keys: publicSiteKeys(site.id).map(keyView),
        config: site.config,
        traffic: trafficFor(site.id),
        packs: sitePacks(site.id),
        stats_24h: stats24h(site.id),
      });
    }
    if (method === "DELETE") {
      const name = site.name;
      state.sites = state.sites.filter((s) => s.id !== site.id);
      state.keys = state.keys.filter((k) => k.site_id !== site.id);
      for (const a of state.assets.filter((a) => a.site_id === site.id)) state.uploads.delete(a.id);
      state.assets = state.assets.filter((a) => a.site_id !== site.id);
      state.decisions.delete(site.id);
      state.traffic.delete(site.id);
      state.integrity.delete(site.id);
      state.agentSummary.delete(site.id);
      audit("site.deleted", "warn", `Site “${name}” deleted`, { actor: sess.username, site_id: site.id, data: { site_id: site.id, name } });
      res.writeHead(204, { "Cache-Control": "no-store" });
      return res.end();
    }
    return apiError(res, 405, "method_not_allowed", "method not allowed");
  }

  // ---- Agent traffic summary ----
  if (seg[0] === "sites" && seg[1] && seg[2] === "agents" && seg[3] === "summary" && seg.length === 4 && method === "GET") {
    const site = findSite(seg[1]);
    if (!site) return apiError(res, 404, "not_found", "site not found");
    return json(res, 200, agentSummaryFor(site.id));
  }

  // ---- Agent simulator ----
  if (route === "agents/simulate" && method === "POST") {
    const { body } = await readJson(req);
    if (!isPlainObject(body)) return apiError(res, 422, "validation_failed", "body must be a JSON object");
    const siteId = typeof body.site_id === "string" ? body.site_id : "";
    const site = siteId ? findSite(siteId) : null;
    if (!site) return apiError(res, 422, "validation_failed", "site_id must reference an existing site");
    const userAgent = typeof body.user_agent === "string" ? body.user_agent.trim() : "";
    if (userAgent.length < 1 || userAgent.length > 512) return apiError(res, 422, "validation_failed", "user_agent must be 1–512 characters");
    const ip = typeof body.ip === "string" ? body.ip.trim() : "";
    if (!ip || isIP(ip) === 0) return apiError(res, 422, "validation_failed", "ip must be a valid IPv4 or IPv6 address");
    const result = simulateAgent(site, userAgent, ip);
    const summary = agentSummaryFor(site.id);
    const key = { block: "blocked", limited: "limited", challenge: "challenged", allow: "allowed" }[result.decision.action];
    if (key) summary[key] += 1;
    state.agentSummary.set(site.id, summary);
    return json(res, 200, result);
  }

  // ---- Traffic mode ----
  if (seg[0] === "sites" && seg[1] && seg[2] === "traffic" && seg.length === 3 && method === "PUT") {
    const site = findSite(seg[1]);
    if (!site) return apiError(res, 404, "not_found", "site not found");
    const { body } = await readJson(req);
    if (!isPlainObject(body)) return apiError(res, 400, "invalid_request", "body must be a JSON object");
    if (!("mode" in body)) return apiError(res, 422, "invalid_request", "mode is required");
    const mode = body.mode;
    let next;
    if (mode === "" || mode === null) next = { mode: "normal", auto: true };
    else if (TRAFFIC_MODES.includes(mode)) next = { mode, auto: false };
    else return apiError(res, 422, "invalid_request", "mode must be normal, guarded, under_attack, block_new or empty");
    state.traffic.set(site.id, next);
    audit("site.traffic_updated", "info", `Traffic mode updated for “${site.name}”`, { actor: sess.username, site_id: site.id, data: { site_id: site.id, mode: next.mode, auto: next.auto } });
    return json(res, 200, { traffic: next });
  }

  // ---- Integrity checks ----
  if (seg[0] === "sites" && seg[1] && seg[2] === "integrity") {
    const site = findSite(seg[1]);
    if (!site) return apiError(res, 404, "not_found", "site not found");
    const items = state.integrity.get(site.id) ?? [];
    if (seg.length === 3 && method === "GET") {
      return json(res, 200, { items: items.map(integrityView) });
    }
    if (seg.length === 3 && method === "POST") {
      const { body } = await readJson(req);
      if (!isPlainObject(body)) return apiError(res, 400, "invalid_request", "body must be a JSON object");
      const label = typeof body.label === "string" ? body.label.trim() : "";
      if (!label) return apiError(res, 422, "invalid_request", "label is required");
      if (label.length > 60) return apiError(res, 422, "invalid_request", "label must be at most 60 characters");
      const kind = body.kind === undefined ? "field" : body.kind;
      if (!INTEGRITY_KINDS.includes(kind)) return apiError(res, 422, "invalid_request", "kind must be field, link or marker");
      if (items.length >= 100) return apiError(res, 422, "invalid_request", "a site can have at most 100 integrity checks");
      const item = {
        id: `int_${randHex(6)}`,
        label,
        kind,
        token: `vc_${randHex(12)}`,
        hits: 0,
        created_at: nowIso(),
        expires_at: null,
      };
      items.push(item);
      state.integrity.set(site.id, items);
      audit("site.integrity_created", "info", `Integrity check “${label}” created for “${site.name}”`, { actor: sess.username, site_id: site.id, data: { site_id: site.id, integrity_id: item.id, kind } });
      return json(res, 201, { item: integrityView(item) });
    }
    if (seg.length === 4 && method === "DELETE") {
      const idx = items.findIndex((it) => it.id === seg[3]);
      if (idx < 0) return apiError(res, 404, "not_found", "integrity check not found");
      const [removed] = items.splice(idx, 1);
      state.integrity.set(site.id, items);
      audit("site.integrity_deleted", "info", `Integrity check “${removed.label}” deleted for “${site.name}”`, { actor: sess.username, site_id: site.id, data: { site_id: site.id, integrity_id: removed.id } });
      res.writeHead(204, { "Cache-Control": "no-store" });
      return res.end();
    }
    return apiError(res, 405, "method_not_allowed", "method not allowed");
  }

  if (seg[0] === "sites" && seg[1] && seg[2] === "keys") {
    const site = findSite(seg[1]);
    if (!site) return apiError(res, 404, "not_found", "site not found");
    if (seg.length === 3 && method === "GET") {
      return json(res, 200, { keys: publicSiteKeys(site.id).map(keyView) });
    }
    if (seg.length === 4 && seg[3] === "rotate" && method === "POST") {
      const now = nowIso();
      let revoked = 0;
      for (const k of state.keys) {
        if (k.site_id === site.id && !k.revoked_at) {
          k.revoked_at = now;
          revoked += 1;
        }
      }
      const key = { id: `key_${randHex(6)}`, site_id: site.id, public_key: `pub_${randB64u(11).replace(/[^A-Za-z0-9]/g, "").slice(0, 18)}${randHex(2)}`, secret_key: `vsk_${randB64u(30).replace(/[^A-Za-z0-9]/g, "")}`, created_at: now, revoked_at: null };
      state.keys.push(key);
      site.updated_at = now;
      audit("site.keys_rotated", "info", `Keys rotated for “${site.name}”`, { actor: sess.username, site_id: site.id, data: { site_id: site.id, revoked } });
      return json(res, 201, {
        keys: { key_id: key.id, public_key: key.public_key, secret_key: key.secret_key },
        revoked,
      });
    }
    return apiError(res, 404, "not_found", "not found");
  }

  // ---- Analytics ----
  if (route === "analytics" && method === "GET") {
    const siteId = url.searchParams.get("site_id") || "";
    const range = url.searchParams.get("range") || "24h";
    if (!["24h", "7d", "30d"].includes(range)) return apiError(res, 400, "invalid_request", "range must be 24h, 7d or 30d");
    if (siteId && siteId !== "all" && !findSite(siteId)) return apiError(res, 404, "not_found", "site not found");
    if (!siteId || siteId === "all") {
      // Aggregate known sites for the "all sites" case.
      const ids = Object.keys(SITE_PROFILES).filter((id) => findSite(id));
      const parts = ids.map((id) => analyticsFor(id, range));
      if (parts.length === 0) return json(res, 200, analyticsFor("__none__", range));
      const base = parts[0];
      const totals = { requests: 0, challenges_issued: 0, passive_approved: 0, verified: 0, failed: 0, success_rate: 0, blocked: 0, rate_limited: 0 };
      const series = base.series.map((p) => ({ t: p.t, requests: 0, verified: 0, failed: 0, blocked: 0, rate_limited: 0 }));
      let rateLimitEvents = 0;
      for (const p of parts) {
        for (const k of Object.keys(totals)) if (k !== "success_rate") totals[k] += p.totals[k];
        p.series.forEach((pt, i) => {
          if (!series[i]) return;
          for (const k of ["requests", "verified", "failed", "blocked", "rate_limited"]) series[i][k] += pt[k];
        });
        rateLimitEvents += p.rate_limit_events;
      }
      const completed = totals.verified + totals.failed;
      totals.success_rate = completed > 0 ? totals.verified / completed : 0;
      return json(res, 200, { ...base, totals, series, rate_limit_events: rateLimitEvents });
    }
    return json(res, 200, analyticsFor(siteId, range));
  }

  // ---- Risk decisions ----
  if (route === "risk/decisions" && method === "GET") {
    const siteId = url.searchParams.get("site_id") || "";
    const limitRaw = Number(url.searchParams.get("limit") || 20);
    const limit = Number.isFinite(limitRaw) ? Math.min(100, Math.max(1, Math.floor(limitRaw))) : 20;
    if (siteId && !findSite(siteId)) return apiError(res, 404, "not_found", "site not found");
    let list = [];
    if (siteId) list = state.decisions.get(siteId) || [];
    else list = [...state.decisions.values()].flat();
    list = [...list].sort((a, b) => new Date(b.ts) - new Date(a.ts)).slice(0, limit);
    return json(res, 200, { decisions: list });
  }

  // ---- Assets ----
  if (route === "assets" && method === "GET") {
    const siteId = url.searchParams.get("site_id") || "";
    const scope = url.searchParams.get("scope") || "all";
    const category = url.searchParams.get("category") || "";
    const q = (url.searchParams.get("q") || "").trim().toLowerCase();
    const limitRaw = Number(url.searchParams.get("limit") || 60);
    const offsetRaw = Number(url.searchParams.get("offset") || 0);
    const limit = Number.isFinite(limitRaw) ? Math.min(500, Math.max(1, Math.floor(limitRaw))) : 60;
    const offset = Number.isFinite(offsetRaw) ? Math.max(0, Math.floor(offsetRaw)) : 0;
    if (siteId && !findSite(siteId)) return apiError(res, 404, "not_found", "site not found");
    if (!["all", "builtin", "site"].includes(scope)) return apiError(res, 400, "invalid_request", "scope must be all, builtin or site");
    let list = state.assets.filter((a) => {
      if (scope === "builtin") return a.builtin;
      if (scope === "site") return !a.builtin && a.site_id === siteId;
      if (a.builtin) return true;
      return siteId ? a.site_id === siteId : false;
    });
    if (category) list = list.filter((a) => a.category.toLowerCase() === category.toLowerCase());
    if (q) list = list.filter((a) => (a.label + " " + a.pack + " " + a.category).toLowerCase().includes(q));
    list = [...list].sort((a, b) => (a.builtin === b.builtin ? 0 : a.builtin ? -1 : 1) || a.id.localeCompare(b.id));
    const total = list.length;
    const page = list.slice(offset, offset + limit).map(({ id, site_id, pack, category: cat, label, mime, width, height, size_bytes, builtin, created_at }) => ({ id, site_id, pack, category: cat, label, mime, width, height, size_bytes, builtin, created_at }));
    let quota = null;
    if (siteId && findSite(siteId)) {
      quota = { used: state.assets.filter((a) => !a.builtin && a.site_id === siteId).length, limit: ASSET_QUOTA };
    }
    return json(res, 200, { assets: page, total, limit, offset, quota });
  }

  if (route === "assets" && method === "POST") {
    const ctype = req.headers["content-type"] || "";
    const boundaryMatch = /boundary=(?:"([^"]+)"|([^;]+))/i.exec(ctype);
    if (!/^multipart\/form-data/i.test(ctype) || !boundaryMatch) return apiError(res, 400, "invalid_request", "expected multipart/form-data");
    const boundary = boundaryMatch[1] || boundaryMatch[2];
    const { buffer, tooLarge } = await readBody(req, 20 * 1024 * 1024 + 1024 * 1024);
    if (tooLarge) return apiError(res, 413, "payload_too_large", "upload exceeds the 20 MiB limit");
    const parts = parseMultipart(buffer, boundary);
    const fields = {};
    let filePart = null;
    for (const p of parts) {
      if (p.filename !== undefined) filePart = p;
      else fields[p.name] = p.data.toString("utf8");
    }
    const siteId = fields.site_id || "";
    const site = findSite(siteId);
    if (!site) return apiError(res, 422, "invalid_request", "site_id is required and must reference an existing site");
    if (!filePart || filePart.data.length === 0) return apiError(res, 422, "invalid_request", "file is required");
    if (filePart.data.length > 20 * 1024 * 1024) return apiError(res, 413, "payload_too_large", "upload exceeds the 20 MiB limit");
    const mime = sniffImage(filePart.data);
    if (!mime) return apiError(res, 415, "unsupported_media_type", "unsupported file type: upload a PNG, JPEG, WebP image or ZIP archive");
    if (mime === "application/zip") {
      return json(res, 200, { imported: 0, skipped: 0, errors: ["ZIP archives are not imported by the mock server — upload single images instead."], assets: [] });
    }
    if (filePart.data.length > 5 * 1024 * 1024) return apiError(res, 413, "payload_too_large", "images are limited to 5 MiB");
    const category = (fields.category || "custom").trim() || "custom";
    const pack = (fields.pack || "uploads").trim().slice(0, 64) || "uploads";
    const filename = (filePart.filename || "upload").replace(/\.[^.]+$/, "");
    const label = (fields.label || filename || "Uploaded image").trim().slice(0, 120);
    const sha = crypto.createHash("sha256").update(filePart.data).digest("hex");
    const existing = state.assets.find((a) => !a.builtin && a.site_id === siteId && a.sha256 === sha);
    if (existing) {
      audit("asset.upload_skipped", "info", `Duplicate upload skipped for “${site.name}”`, { actor: sess.username, site_id: site.id, data: { site_id: site.id, filename: filePart.filename, reason: "duplicate" } });
      return json(res, 200, { imported: 0, skipped: 1, errors: [], assets: [] });
    }
    const used = state.assets.filter((a) => !a.builtin && a.site_id === siteId).length;
    if (used >= ASSET_QUOTA) return apiError(res, 422, "invalid_request", `site asset quota of ${ASSET_QUOTA} reached`);
    const dims = imageSize(filePart.data, mime);
    const asset = {
      id: `ast_${randHex(8)}`,
      site_id: siteId,
      pack,
      category,
      label,
      mime,
      width: dims.width,
      height: dims.height,
      size_bytes: filePart.data.length,
      builtin: false,
      created_at: nowIso(),
      sha256: sha,
    };
    state.assets.push(asset);
    state.uploads.set(asset.id, { buffer: Buffer.from(filePart.data), mime });
    audit("asset.uploaded", "info", `1 asset uploaded to “${site.name}”`, { actor: sess.username, site_id: site.id, data: { site_id: site.id, imported: 1, skipped: 0, filename: filePart.filename } });
    const { sha256: _sha, ...view } = asset;
    return json(res, 201, { imported: 1, skipped: 0, errors: [], assets: [view] });
  }

  if (seg[0] === "assets" && seg[1] && method === "DELETE") {
    const asset = findAsset(seg[1]);
    if (!asset) return apiError(res, 404, "not_found", "asset not found");
    if (asset.builtin) return apiError(res, 403, "forbidden", "built-in assets are read-only");
    const siteId = url.searchParams.get("site_id") || "";
    if (siteId !== asset.site_id) return apiError(res, 403, "forbidden", "asset belongs to another site");
    state.assets = state.assets.filter((a) => a.id !== asset.id);
    state.uploads.delete(asset.id);
    audit("asset.deleted", "info", `Asset “${asset.label}” deleted`, { actor: sess.username, site_id: asset.site_id, data: { site_id: asset.site_id, asset_id: asset.id } });
    res.writeHead(204, { "Cache-Control": "no-store" });
    return res.end();
  }

  // ---- Security ----
  if (route === "security/login-challenge" && method === "POST") {
    const { body } = await readJson(req);
    if (!body || typeof body.enabled !== "boolean") return apiError(res, 422, "validation_failed", "field 'enabled' is required");
    const enabled = body.enabled;
    if (enabled) ensureInternalSite();
    state.loginChallengeEnabled = enabled;
    audit("admin.login_challenge_updated", "warn", "Admin sign-in challenge updated", { actor: sess.username, data: { enabled } });
    return json(res, 200, {
      login_challenge_enabled: enabled,
      sitekey: enabled && state.internalKey ? state.internalKey.public_key : "",
    });
  }

  if (route === "security" && method === "GET") {
    return json(res, 200, {
      posture: {
        environment: "development",
        base_url: `http://localhost:${PORT}`,
        tls_mode: "off",
        https: false,
        admin_username: state.admin.username,
        admin_password_source: "config",
        token_ttl_seconds: 120,
        session_ttl_seconds: SESSION_TTL_MS / 1000,
        trusted_proxies: 0,
        cookie_secure: false,
        cookie_samesite: "Strict",
        rate_limits: {
          challenge_per_minute_ip: 30,
          challenge_per_minute_session: 12,
          verify_per_minute_session: 30,
          verify_per_minute_ip: 60,
          siteverify_per_minute: 600,
          admin_login_per_minute: 10,
        },
        audit_retention_days: 30,
        version: "1.0.0",
        network_feeds: 0,
        login_challenge_enabled: state.loginChallengeEnabled,
      },
      audit: state.audit.slice(0, 80),
    });
  }

  return apiError(res, 404, "not_found", "unknown admin endpoint");
}

// ---------------------------------------------------------------------------
// Public endpoints used by the widget preview
// ---------------------------------------------------------------------------

function findSiteByPublicKey(pub) {
  const k = state.keys.find((k) => k.public_key === pub && !k.revoked_at);
  if (k) return findSite(k.site_id);
  if (state.internalKey && state.internalKey.public_key === pub && !state.internalKey.revoked_at) return state.internalSite;
  return null;
}

async function handlePublic(req, res, url) {
  const method = req.method || "GET";
  const path = url.pathname;

  // GET /api/v1/sites/{public_key}/config
  let m = /^\/api\/v1\/sites\/([^/]+)\/config$/.exec(path);
  if (m && method === "GET") {
    const site = findSiteByPublicKey(decodeURIComponent(m[1]));
    if (!site) return apiError(res, 404, "not_found", "unknown site key");
    const ch = site.config.challenge;
    return json(res, 200, {
      sitekey: decodeURIComponent(m[1]),
      widget: site.config.widget,
      challenges: {
        interactive: ch.interactive_order,
        audio_available: ch.interactive_order.includes("audio") || ch.audio_alternative,
        audio_alternative: ch.audio_alternative,
        pow_difficulty: ch.pow.difficulty,
      },
    });
  }

  // POST /api/v1/challenges — mock always returns a verified token so previews work.
  if (path === "/api/v1/challenges" && method === "POST") {
    const { body } = await readJson(req);
    const site = body && typeof body.sitekey === "string" ? findSiteByPublicKey(body.sitekey) : null;
    if (!site) return apiError(res, 400, "invalid_sitekey", "unknown sitekey");
    const now = Math.floor(Date.now() / 1000);
    const token = `vfy_mock_${randHex(12)}`;
    return json(res, 200, { status: "verified", session: `ses_mock_${randHex(6)}`, token, expires_at: now + 120, expires_in: 120 });
  }

  // POST /api/v1/siteverify — accepts mock tokens for snippet testing.
  if (path === "/api/v1/siteverify" && method === "POST") {
    const { buffer } = await readBody(req, 64 * 1024);
    const text = buffer.toString("utf8");
    let payload = {};
    if ((req.headers["content-type"] || "").includes("application/json")) {
      try {
        payload = JSON.parse(text || "{}");
      } catch {
        payload = {};
      }
    } else {
      payload = Object.fromEntries(new URLSearchParams(text));
    }
    const secret = String(payload.secret || "");
    const response = String(payload.response || "");
    const key = state.keys.find((k) => k.secret_key === secret && !k.revoked_at);
    const base = { success: false, "error-codes": [] };
    if (!secret) return json(res, 200, { ...base, "error-codes": ["missing-input-secret"] });
    if (!key) return json(res, 200, { ...base, "error-codes": ["invalid-input-secret"] });
    if (!response) return json(res, 200, { ...base, "error-codes": ["missing-input-response"] });
    if (!response.startsWith("vfy_mock_")) return json(res, 200, { ...base, "error-codes": ["invalid-input-response"] });
    const site = findSite(key.site_id);
    return json(res, 200, { success: true, sitekey: key.public_key, action: "signup", hostname: "localhost", challenge_ts: nowIso(), challenge_type: "passive", "error-codes": [], site_name: site ? site.name : "" });
  }

  // GET /api/v1/assets/{id}/image
  m = /^\/api\/v1\/assets\/([^/]+)\/image$/.exec(path);
  if (m && method === "GET") {
    const asset = findAsset(decodeURIComponent(m[1]));
    if (!asset) return apiError(res, 404, "not_found", "asset not found");
    const upload = state.uploads.get(asset.id);
    if (upload) {
      res.writeHead(200, { "Content-Type": upload.mime, "Content-Length": upload.buffer.length, "Cache-Control": "public, max-age=3600", ETag: `"${crypto.createHash("sha1").update(upload.buffer).digest("hex")}"` });
      return res.end(upload.buffer);
    }
    const svg = builtinSvg(asset);
    res.writeHead(200, { "Content-Type": "image/svg+xml; charset=utf-8", "Cache-Control": "public, max-age=3600" });
    return res.end(svg);
  }

  return apiError(res, 404, "not_found", "not found");
}

// ---------------------------------------------------------------------------
// Widget stub (used when web/widget/dist/widget.js has not been built yet)
// ---------------------------------------------------------------------------

const WIDGET_STUB = `
(function () {
  if (window.Verity && window.Verity.__stub) return;
  var instances = new WeakMap();
  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  function render(target, options) {
    var host = typeof target === "string" ? document.querySelector(target) : target;
    if (!host) throw new Error("Verity preview stub: target not found");
    options = options || {};
    var prev = instances.get(host);
    if (prev && prev.root && prev.root.parentNode) prev.root.parentNode.removeChild(prev.root);
    var theme = options.theme === "dark" ? "dark" : "light";
    var colors = options.colors || {};
    var bg = options.background || colors.background || (theme === "dark" ? "#18181b" : "#ffffff");
    if (theme === "dark") bg = options.background || "#18181b";
    var text = colors.text || (theme === "dark" ? "#f4f4f5" : "#18181b");
    var muted = colors.muted || "#71717a";
    var border = colors.border || (theme === "dark" ? "#3f3f46" : "#e4e4e7");
    var primary = colors.primary || "#6366f1";
    var radius = typeof options.radius === "number" ? options.radius : 12;
    var root = el("div", "verity-stub");
    root.setAttribute("data-verity-stub", "1");
    root.style.cssText = "box-sizing:border-box;width:100%;max-width:340px;font-family:Inter,system-ui,-apple-system,'Segoe UI',sans-serif;color:" + text + ";background:" + bg + ";border:1px solid " + border + ";border-radius:" + radius + "px;padding:" + (options.size === "compact" ? "12px" : options.size === "expanded" ? "22px" : "16px") + ";box-shadow:0 10px 28px -14px rgba(20,20,22,.28);text-align:left;";
    var head = el("div");
    head.style.cssText = "display:flex;align-items:center;gap:10px;";
    if (options.logo) {
      var img = el("img");
      img.src = options.logo;
      img.alt = "";
      img.style.cssText = "width:28px;height:28px;border-radius:7px;object-fit:contain;flex:none;";
      img.addEventListener("error", function () { img.style.display = "none"; });
      head.appendChild(img);
    } else {
      var badge = el("span");
      badge.style.cssText = "width:28px;height:28px;border-radius:8px;background:" + primary + ";display:inline-flex;align-items:center;justify-content:center;flex:none;";
      badge.innerHTML = '<svg width="28" height="28" viewBox="0 0 32 32" aria-hidden="true"><path d="M8.5 9.5 15.5 22 24.5 6.5" fill="none" stroke="#fff" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/></svg>';
      head.appendChild(badge);
    }
    var title = el("div");
    title.appendChild(el("div", "", "Verify you\\u2019re human"));
    var sub = el("div", "", "Quick check powered by Verity");
    sub.style.cssText = "font-size:11.5px;color:" + muted + ";margin-top:1px;";
    title.appendChild(sub);
    title.style.cssText = "font-size:14px;font-weight:600;line-height:1.25;min-width:0;";
    head.appendChild(title);
    root.appendChild(head);
    var body = el("div");
    body.style.cssText = "margin-top:14px;border:1px solid " + border + ";border-radius:" + Math.max(4, radius - 4) + "px;padding:12px;background:" + (theme === "dark" ? "rgba(255,255,255,.04)" : "rgba(20,20,22,.025)") + ";display:flex;align-items:center;gap:10px;";
    var box = el("span");
    box.style.cssText = "width:18px;height:18px;border-radius:5px;border:1.5px solid " + border + ";flex:none;display:inline-block;";
    var label = el("span", "", options.size === "compact" ? "I\\u2019m human" : "Click to verify you\\u2019re human");
    label.style.cssText = "font-size:13px;font-weight:500;flex:1;";
    body.appendChild(box);
    body.appendChild(label);
    root.appendChild(body);
    var foot = el("div");
    foot.style.cssText = "display:flex;align-items:center;justify-content:space-between;gap:8px;margin-top:12px;font-size:11px;color:" + muted + ";";
    foot.appendChild(el("span", "", "Action \\u00b7 " + (options.action || "default")));
    if (options.branding !== false) foot.appendChild(el("span", "", "Protected by Verity"));
    root.appendChild(foot);
    host.appendChild(root);
    function emitMockToken() {
      if (options.preview === true) return;
      if (typeof options.callback === "function") options.callback("vfy_mock_stub_" + Math.random().toString(36).slice(2, 10));
    }
    var handle = { root: root, reset: function () { setTimeout(emitMockToken, 30); }, destroy: function () { if (root.parentNode) root.parentNode.removeChild(root); instances.delete(host); }, getResponse: function () { return ""; }, execute: function () {} };
    setTimeout(emitMockToken, 30);
    instances.set(host, handle);
    return handle;
  }
  window.Verity = {
    __stub: true,
    render: render,
    reset: function (t) { var h = instances.get(typeof t === "string" ? document.querySelector(t) : t); if (h) h.reset(); },
    destroy: function (t) { var host = typeof t === "string" ? document.querySelector(t) : t; var h = host && instances.get(host); if (h) h.destroy(); },
    getResponse: function (t) { var h = instances.get(typeof t === "string" ? document.querySelector(t) : t); return h ? h.getResponse() : ""; }
  };
})();
`;

function widgetScript() {
  if (existsSync(WIDGET_DIST)) {
    try {
      return { body: readFileSync(WIDGET_DIST), type: "application/javascript; charset=utf-8", source: "dist" };
    } catch {
      // fall through to stub
    }
  }
  return { body: Buffer.from(WIDGET_STUB, "utf8"), type: "application/javascript; charset=utf-8", source: "stub" };
}

// ---------------------------------------------------------------------------
// Static files
// ---------------------------------------------------------------------------

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".json": "application/json; charset=utf-8",
  ".ico": "image/x-icon",
};

function serveStatic(res, filePath) {
  try {
    const st = statSync(filePath);
    if (!st.isFile()) return false;
    const ext = extname(filePath).toLowerCase();
    const data = readFileSync(filePath);
    res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream", "Content-Length": data.length, "Cache-Control": ext === ".html" ? "no-store" : "no-cache" });
    res.end(data);
    return true;
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// HTTP server
// ---------------------------------------------------------------------------

seed();
if (!existsSync(join(DIST_DIR, "index.html"))) {
  console.warn("[mock] web/dashboard/dist is missing — run `npm run build:dashboard` first.");
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url || "/", `http://${req.headers.host || `localhost:${PORT}`}`);
    const path = url.pathname;
    const method = req.method || "GET";

    // Test/dev helper: reset all mock state (used by the e2e suite).
    if (path === "/__mock/reset" && method === "POST") {
      resetState(url.searchParams.get("empty") === "1");
      return json(res, 200, { ok: true, sites: state.sites.length });
    }

    // Admin API
    if (path === "/api/v1/admin" || path.startsWith("/api/v1/admin/")) {
      return await handleAdmin(req, res, url);
    }

    // Public API used by the widget
    if (path.startsWith("/api/v1/")) {
      return await handlePublic(req, res, url);
    }

    // Widget runtime (real build if present, stub otherwise)
    if (path === "/widget.js" || path === "/api/v1/widget.js") {
      const w = widgetScript();
      res.writeHead(200, { "Content-Type": w.type, "Cache-Control": "no-store", "X-Verity-Mock-Widget": w.source });
      return res.end(w.body);
    }

    // Dashboard
    if (path === "/" || path === "/admin") {
      res.writeHead(302, { Location: "/admin/" });
      return res.end();
    }
    if (path === "/admin/" || path === "/admin/index.html") {
      if (serveStatic(res, join(DIST_DIR, "index.html"))) return;
      res.writeHead(503, { "Content-Type": "text/plain; charset=utf-8" });
      return res.end("Dashboard is not built yet. Run: npm run build:dashboard");
    }
    if (path.startsWith("/admin/")) {
      const rel = decodeURIComponent(path.slice("/admin/".length));
      const target = normalize(join(DIST_DIR, rel));
      if (!target.startsWith(DIST_DIR + sep)) {
        res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
        return res.end("Forbidden");
      }
      if (serveStatic(res, target)) return;
      // SPA fallback for extension-less paths only.
      if (!extname(rel)) {
        if (serveStatic(res, join(DIST_DIR, "index.html"))) return;
      }
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      return res.end("Not found");
    }

    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Not found");
  } catch (err) {
    console.error("[mock] request failed:", err);
    if (!res.headersSent) apiError(res, 500, "internal_error", "mock server error");
    else res.end();
  }
});

server.listen(PORT, HOST, () => {
  const widgetSource = existsSync(WIDGET_DIST) ? "web/widget/dist/widget.js" : "built-in preview stub";
  console.log(`[mock] Verity dashboard mock listening on http://localhost:${PORT}/admin/`);
  console.log(`[mock] login: ${ADMIN_USERNAME} / ${ADMIN_PASSWORD}`);
  console.log(`[mock] widget: ${widgetSource}`);
  console.log(`[mock] seeded ${state.sites.length} sites, ${state.assets.length} built-in assets, ${state.audit.length} audit entries`);
});

process.on("SIGTERM", () => server.close(() => process.exit(0)));
process.on("SIGINT", () => server.close(() => process.exit(0)));
