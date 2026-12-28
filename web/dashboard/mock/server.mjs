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
const PROVIDERS = ["arithmetic", "image", "text", "audio", "cognitive"];
const COGNITIVE_FAMILIES = ["hidden_clicks", "path_trace", "rotate_match", "click_order", "dot_count", "block_fit", "slider_fit", "sequence_recall"];

function defaultConfig() {
  return {
    widget: {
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
      strong_order: ["cognitive", "image", "text"],
      audio_alternative: true,
      pow: { difficulty: 8 },
      arithmetic: { operations: ["add", "sub", "mul"], difficulty: "easy" },
      image: { mode: "mixed", categories: [...IMAGE_CATEGORIES], packs: [], grid_size: 9, max_attempts: 3 },
      text: { length: 5, font: "sans", background: "light", max_attempts: 3 },
      audio: { language: "en", length: 5, max_attempts: 3 },
      cognitive: { families: [], chain: 1, max_attempts: 3 },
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
    policies: {
      version: 0,
      default_action: "allow",
      rules: [],
      shared_lists: {},
      weights: {},
    },
    form_proxy: {
      enabled: false,
      destination: "",
      forward_ip: false,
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
const POLICY_ACTIONS = ["allow", "challenge", "block", "flag", "harder", "limited", "maze", "weigh"];
const POLICY_DEFAULT_ACTIONS = ["allow", "challenge", "block", "flag", "maze"];
const POLICY_PROVIDERS = ["", "pow", "auto", "image", "text", "arithmetic", "audio"];
const WIDGET_TRIGGERS = ["inline", "floating", "default"];
const WIDGET_DENSITIES = ["compact", "comfortable", "spacious"];
const WIDGET_SHAPES = ["rounded", "square", "pill"];
const WIDGET_POSITIONS = ["bottom-right", "bottom-left", "top-right", "top-left"];
const WEBHOOK_EVENTS = ["verification.completed", "verification.failed", "risk.blocked", "policy.triggered", "site.config_updated"];
const API_KEY_SCOPES = ["read", "site", "full"];
const DEVICE_MODES = ["url", "header"];
const DEVICE_HOST_RE = /^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$/;
const HEX_RE = /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/;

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

function validatePoliciesConfig(p) {
  if (!isPlainObject(p)) return "policies must be an object";
  for (const k of Object.keys(p)) if (!["version", "default_action", "rules", "shared_lists", "weights"].includes(k)) return `invalid config: unknown field policies.${k}`;
  if (!Number.isInteger(p.version) || (p.version !== 0 && p.version !== 1)) return "policies.version must be 0 (disabled) or 1 (enabled)";
  if (!POLICY_DEFAULT_ACTIONS.includes(p.default_action)) return "policies.default_action must be allow, challenge, block, flag or maze";
  if (!Array.isArray(p.rules) || p.rules.length > 50) return "policies.rules must be an array of at most 50 rules";
  for (let i = 0; i < p.rules.length; i++) {
    const r = p.rules[i];
    const path = `policies.rules[${i}]`;
    if (!isPlainObject(r)) return `${path} must be an object`;
    for (const k of Object.keys(r)) if (!["id", "description", "priority", "enabled", "expression", "action", "weight", "challenge_provider", "harder", "limits", "reason"].includes(k)) return `invalid config: unknown field ${path}.${k}`;
    if (typeof r.id !== "string" || !r.id || r.id.length > 64) return `${path}.id must be a non-empty string up to 64 characters`;
    if (typeof r.description !== "string" || r.description.length > 200) return `${path}.description must be a string up to 200 characters`;
    if (!Number.isInteger(r.priority) || r.priority < 0 || r.priority > 10000) return `${path}.priority must be a non-negative integer`;
    if (typeof r.enabled !== "boolean") return `${path}.enabled must be a boolean`;
    if (typeof r.expression !== "string" || !r.expression.trim() || r.expression.length > 1000) return `${path}.expression must be a non-empty string up to 1000 characters`;
    if (!POLICY_ACTIONS.includes(r.action)) return `${path}.action is not a supported action`;
    if (typeof r.weight !== "number" || !Number.isFinite(r.weight) || r.weight < 0 || r.weight > 10) return `${path}.weight must be between 0 and 10`;
    if (!POLICY_PROVIDERS.includes(r.challenge_provider)) return `${path}.challenge_provider is not supported`;
    if (!Number.isInteger(r.harder) || r.harder < 0 || r.harder > 5) return `${path}.harder must be between 0 and 5`;
    if (r.limits !== undefined) {
      if (!isPlainObject(r.limits)) return `${path}.limits must be an object`;
      for (const k of Object.keys(r.limits)) if (!["per_minute", "per_hour", "per_day"].includes(k)) return `invalid config: unknown field ${path}.limits.${k}`;
      for (const k of ["per_minute", "per_hour", "per_day"]) {
        if (r.limits[k] === undefined) continue;
        if (!Number.isInteger(r.limits[k]) || r.limits[k] < 0 || r.limits[k] > 1000000) return `${path}.limits.${k} must be between 0 and 1000000`;
      }
    }
    if (typeof r.reason !== "string" || r.reason.length > 200) return `${path}.reason must be a string up to 200 characters`;
  }
  if (!isPlainObject(p.shared_lists)) return "policies.shared_lists must be an object";
  for (const [name, list] of Object.entries(p.shared_lists)) {
    if (!/^[A-Za-z0-9_.-]{1,40}$/.test(name)) return `policies.shared_lists.${name} has an invalid list name`;
    if (!Array.isArray(list) || list.length > 500 || !list.every((x) => typeof x === "string" && x.length <= 200)) return `policies.shared_lists.${name} must be an array of at most 500 strings`;
  }
  if (!isPlainObject(p.weights)) return "policies.weights must be an object";
  for (const [name, val] of Object.entries(p.weights)) {
    if (!/^[A-Za-z0-9_.:-]{1,64}$/.test(name)) return `policies.weights.${name} has an invalid name`;
    if (typeof val !== "number" || !Number.isFinite(val) || val < 0 || val > 10) return `policies.weights.${name} must be between 0 and 10`;
  }
  return null;
}

function validateFormProxy(fp) {
  if (!isPlainObject(fp)) return "form_proxy must be an object";
  for (const k of Object.keys(fp)) if (!["enabled", "destination", "forward_ip"].includes(k)) return `invalid config: unknown field form_proxy.${k}`;
  if (typeof fp.enabled !== "boolean") return "form_proxy.enabled must be a boolean";
  if (typeof fp.forward_ip !== "boolean") return "form_proxy.forward_ip must be a boolean";
  if (typeof fp.destination !== "string" || fp.destination.length > 512) return "form_proxy.destination must be a string up to 512 characters";
  if (fp.destination !== "") {
    let ok = fp.destination.startsWith("/") && !fp.destination.startsWith("//") && !/\s/.test(fp.destination);
    if (!ok) {
      try {
        const u = new URL(fp.destination);
        ok = (u.protocol === "https:" || u.protocol === "http:") && u.host !== "" && !/\s/.test(fp.destination);
      } catch {
        ok = false;
      }
    }
    if (!ok) return "form_proxy.destination must be an http(s) URL or an absolute path";
  }
  if (fp.enabled && fp.destination === "") return "form_proxy.destination is required when enabled";
  return null;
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
        if (childPath === "action_policy.actions" || childPath === "policies.shared_lists" || childPath === "policies.weights") {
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
  if (!WIDGET_TRIGGERS.includes(w.trigger)) return "widget.trigger must be inline or floating";
  if (!WIDGET_DENSITIES.includes(w.density)) return "widget.density must be compact, comfortable or spacious";
  if (!WIDGET_SHAPES.includes(w.shape)) return "widget.shape must be rounded, square or pill";
  if (!WIDGET_POSITIONS.includes(w.position)) return "widget.position must be bottom-right, bottom-left, top-right or top-left";
  if (typeof w.accent !== "string" || (w.accent !== "" && !HEX_RE.test(w.accent))) return "widget.accent must be an empty string or a hex color";
  if (typeof w.success_animation !== "boolean") return "widget.success_animation must be a boolean";
  if (w.locale !== "auto" && !["en", "hi", "es", "fr", "de", "pt"].includes(w.locale)) return "widget.locale is not supported";
  for (const k of ["primary", "background", "text", "border", "muted", "success", "error"]) {
    if (typeof w.colors?.[k] !== "string" || !/^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/.test(w.colors[k])) return `widget.colors.${k} must be a hex color`;
  }
  if (!Number.isInteger(w.radius) || w.radius < 0 || w.radius > 48) return "widget.radius must be between 0 and 48";
  if (typeof w.font !== "string" || w.font.length > 120 || /[<>{};\\]/.test(w.font)) return "widget.font contains unsupported characters";
  if (typeof w.logo !== "string" || w.logo.length > 2048 || /[<>"'\\]/.test(w.logo) || (w.logo !== "" && !/^https?:\/\/[^\s]+/i.test(w.logo) && !(w.logo.startsWith("/") && !w.logo.startsWith("//")))) return "widget.logo must be an http(s) URL or an absolute path";
  if (typeof w.background !== "string" || w.background.length > 512 || /[<>{};\\]/.test(w.background)) return "widget.background contains unsupported characters";

  const ch = c.challenge || {};
  if (ch.force_challenge !== undefined && !["", "auto", "pow", "arithmetic", "image", "text", "audio", "cognitive"].includes(ch.force_challenge)) return "challenge.force_challenge must be empty, auto, pow, arithmetic, image, text, audio or cognitive";
  if (ch.force_challenge === "audio" && ch.audio_alternative === false) return "challenge.force_challenge audio requires challenge.audio_alternative to be enabled";
  if (!Array.isArray(ch.interactive_order) || ch.interactive_order.length === 0) return "challenge.interactive_order must not be empty";
  for (const t of ch.interactive_order) if (!PROVIDERS.includes(t)) return `challenge.interactive_order contains unsupported provider "${t}"`;
  if (!Array.isArray(ch.strong_order)) return "challenge.strong_order must be an array";
  for (const t of ch.strong_order) if (!PROVIDERS.includes(t)) return `challenge.strong_order contains unsupported provider "${t}"`;
  if (!Number.isInteger(ch.pow?.difficulty) || ch.pow.difficulty < 4 || ch.pow.difficulty > 12) return "challenge.pow.difficulty must be between 4 and 12";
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
  const cg = ch.cognitive || {};
  if (!Array.isArray(cg.families) || cg.families.length > 8) return "challenge.cognitive.families must contain at most 8 entries";
  for (const fam of cg.families) if (!COGNITIVE_FAMILIES.includes(fam)) return `challenge.cognitive.families contains unsupported family "${fam}"`;
  if (new Set(cg.families).size !== cg.families.length) return "challenge.cognitive.families must not contain duplicates";
  if (!Number.isInteger(cg.chain) || cg.chain < 1 || cg.chain > 2) return "challenge.cognitive.chain must be 1 or 2";
  if (!Number.isInteger(cg.max_attempts) || cg.max_attempts < 1 || cg.max_attempts > 5) return "challenge.cognitive.max_attempts must be between 1 and 5";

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
  const polErr = validatePoliciesConfig(c.policies);
  if (polErr) return polErr;
  const fpErr = validateFormProxy(c.form_proxy);
  if (fpErr) return fpErr;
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
  apiKeys: [],
  webhooks: [],
  devices: [],
  shareLinks: new Map(), // site id → ShareLink[]
  accounts: new Map(), // site id → Account[]
  apiKeySeq: 1,
  webhookSeq: 1,
  deviceSeq: 1,
  shareLinkSeq: 1,
  accountSeq: 1,
  auditRetentionDays: 30,
  ipAnonymization: true,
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
// v3 policy presets + expression evaluator (mirrors internal/policy)
// ---------------------------------------------------------------------------

function policyPresetConfigs() {
  const rule = (id, description, priority, expression, action, extra = {}) => ({
    id,
    description,
    priority,
    enabled: true,
    expression,
    action,
    weight: 1,
    challenge_provider: "",
    harder: 0,
    limits: { per_minute: 60, per_hour: 1000, per_day: 10000 },
    reason: "",
    ...extra,
  });
  return {
    balanced: {
      version: 1,
      default_action: "challenge",
      rules: [
        rule("allow_low_risk", "Low-risk visitors pass without friction", 1, 'risk < 20 && agent_class == ""', "allow", { reason: "low risk human" }),
        rule("limit_verified", "Rate-limit verified crawlers instead of blocking them", 2, 'agent_class == "search_engine" && agent_verified == true', "limited", { reason: "verified crawler" }),
        rule("block_automation", "Block high risk and AI training crawlers", 3, 'risk >= 80 || agent_class == "ai_training"', "block", { reason: "automated client" }),
        rule("step_up_high_risk", "Harder challenge for elevated risk", 4, "risk >= 60", "harder", { challenge_provider: "auto", harder: 2, reason: "elevated risk score" }),
      ],
      shared_lists: { allow_countries: ["IN", "DE", "US", "GB"], trusted_networks: ["10.0.0.0/8"] },
      weights: {},
    },
    strict: {
      version: 1,
      default_action: "challenge",
      rules: [
        rule("block_high_risk", "Block high risk or proxied traffic", 1, 'risk >= 60 || network == "proxy"', "block", { reason: "high risk score" }),
        rule("maze_automation", "Maze suspected browser automation", 2, 'agent_class == "browser_automation"', "maze", { reason: "automation suspected" }),
        rule("harder_elevated", "Raise difficulty whenever risk is elevated", 3, "risk >= 25", "harder", { harder: 3, reason: "elevated risk score" }),
      ],
      shared_lists: { block_countries: [], deny_networks: [] },
      weights: {},
    },
    privacy: {
      version: 1,
      default_action: "challenge",
      rules: [
        rule("allow_quiet", "Allow low-risk traffic without history", 1, "risk < 30", "allow", { reason: "low request-local risk" }),
        rule("flag_network", "Flag anonymizing networks instead of blocking", 2, 'network == "vpn" && risk >= 40', "flag", { reason: "privacy signal" }),
        rule("step_up_login", "Harder verification on sensitive routes", 3, 'path == "/login" && risk >= 40', "harder", { challenge_provider: "pow", harder: 2, reason: "sensitive route" }),
      ],
      shared_lists: { allow_countries: ["DE", "FR", "NL", "CA"], do_not_track: ["*"] },
      weights: {},
    },
    permissive: {
      version: 1,
      default_action: "allow",
      rules: [
        rule("block_clear_abuse", "Block clear abuse", 1, "risk >= 90", "block", { reason: "clear abuse" }),
        rule("limit_bursts", "Limit bursts from one network", 2, "challenges_per_min >= 30", "limited", { reason: "burst rate" }),
      ],
      shared_lists: { allow_countries: [], trusted_networks: [] },
      weights: {},
    },
  };
}

function tokenizeExpr(input) {
  const tokens = [];
  let i = 0;
  while (i < input.length) {
    const ch = input[i];
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if ("()".includes(ch)) {
      tokens.push({ kind: ch === "(" ? "lparen" : "rparen", value: ch });
      i += 1;
      continue;
    }
    const two = input.slice(i, i + 2);
    if (["==", "!=", ">=", "<=", "&&", "||"].includes(two)) {
      tokens.push({ kind: "op", value: two });
      i += 2;
      continue;
    }
    if ("!<>".includes(ch)) {
      tokens.push({ kind: "op", value: ch });
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      let j = i + 1;
      let out = "";
      while (j < input.length && input[j] !== quote) {
        if (input[j] === "\\" && j + 1 < input.length) {
          out += input[j + 1];
          j += 2;
        } else {
          out += input[j];
          j += 1;
        }
      }
      if (j >= input.length) throw new Error("unterminated string literal");
      tokens.push({ kind: "string", value: out });
      i = j + 1;
      continue;
    }
    if (/[0-9]/.test(ch)) {
      let j = i;
      while (j < input.length && /[0-9.]/.test(input[j])) j += 1;
      tokens.push({ kind: "number", value: input.slice(i, j) });
      i = j;
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      let j = i;
      while (j < input.length && /[A-Za-z0-9_.-]/.test(input[j])) j += 1;
      tokens.push({ kind: "ident", value: input.slice(i, j) });
      i = j;
      continue;
    }
    throw new Error(`unexpected character '${ch}'`);
  }
  return tokens;
}

function evalExpressionMock(expression, context) {
  const tokens = tokenizeExpr(String(expression || ""));
  if (tokens.length === 0) return false;
  let pos = 0;
  const peek = () => tokens[pos];
  const take = () => tokens[pos++];
  const lookupPath = (path) => {
    if (path === "true") return true;
    if (path === "false") return false;
    if (path === "null") return null;
    let cur = context;
    for (const part of path.split(".")) {
      if (cur === null || typeof cur !== "object" || !(part in cur)) return undefined;
      cur = cur[part];
    }
    if (typeof cur === "string" || typeof cur === "number" || typeof cur === "boolean") return cur;
    return cur === null ? null : undefined;
  };
  const truthy = (v) => Boolean(v);
  const compare = (a, b, op) => {
    if (op === "==") return a === b || (a === undefined && b === null) || (a === null && b === undefined);
    if (op === "!=") return !(a === b || (a === undefined && b === null) || (a === null && b === undefined));
    if ((typeof a === "number" && typeof b === "number") || (typeof a === "string" && typeof b === "string")) {
      if (op === ">") return a > b;
      if (op === "<") return a < b;
      if (op === ">=") return a >= b;
      if (op === "<=") return a <= b;
    }
    return false;
  };
  const parsePrimary = () => {
    const t = take();
    if (!t) throw new Error("unexpected end of expression");
    if (t.kind === "lparen") {
      const v = parseOr();
      const close = take();
      if (!close || close.kind !== "rparen") throw new Error("missing closing parenthesis");
      return v;
    }
    if (t.kind === "number") return Number(t.value);
    if (t.kind === "string") return t.value;
    if (t.kind === "ident") return lookupPath(t.value);
    throw new Error(`unexpected token '${t.value}'`);
  };
  const parseCompare = () => {
    const left = parsePrimary();
    const t = peek();
    if (t && t.kind === "op" && ["==", "!=", ">", "<", ">=", "<="].includes(t.value)) {
      pos += 1;
      return compare(left, parsePrimary(), t.value);
    }
    return left;
  };
  const parseNot = () => {
    const t = peek();
    if (t && t.kind === "op" && t.value === "!") {
      pos += 1;
      return !truthy(parseNot());
    }
    return parseCompare();
  };
  const parseAnd = () => {
    let left = parseNot();
    while (peek() && peek().kind === "op" && peek().value === "&&") {
      pos += 1;
      const right = parseNot();
      left = truthy(left) && truthy(right);
    }
    return left;
  };
  const parseOr = () => {
    let left = parseAnd();
    while (peek() && peek().kind === "op" && peek().value === "||") {
      pos += 1;
      const right = parseAnd();
      left = truthy(left) || truthy(right);
    }
    return left;
  };
  const value = parseOr();
  if (pos < tokens.length) throw new Error(`unexpected token '${tokens[pos].value}'`);
  return value;
}

function evaluatePolicyMock(policy, request) {
  const pol = isPlainObject(policy) ? policy : defaultConfig().policies;
  const rules = Array.isArray(pol.rules) ? pol.rules.map((r, i) => ({ r, i })) : [];
  rules.sort((a, b) => (Number(a.r.priority) || 0) - (Number(b.r.priority) || 0) || a.i - b.i);
  const trace = [];
  let matchedRule = null;
  for (let i = 0; i < rules.length; i++) {
    const r = rules[i].r;
    let matched = false;
    let error = "";
    if (r.enabled !== false) {
      try {
        matched = Boolean(evalExpressionMock(r.expression, request));
      } catch (err) {
        error = err instanceof Error ? err.message : "invalid expression";
      }
    }
    const entry = { index: i, id: r.id || "", rule_id: r.id || "", description: r.description || "", enabled: r.enabled !== false, expression: r.expression || "", matched, action: r.action || "", reason: r.reason || "", error };
    trace.push(entry);
    if (matched && !matchedRule) {
      matchedRule = r;
      break;
    }
  }
  const defaultAction = POLICY_DEFAULT_ACTIONS.includes(pol.default_action) ? pol.default_action : "allow";
  if (matchedRule) {
    return {
      action: POLICY_ACTIONS.includes(matchedRule.action) ? matchedRule.action : defaultAction,
      matched: true,
      rule_id: matchedRule.id || "",
      challenge_provider: matchedRule.challenge_provider || "",
      harder: Number.isInteger(matchedRule.harder) ? matchedRule.harder : 0,
      limits: matchedRule.limits || null,
      trace,
      score: Number.isFinite(request.risk) ? request.risk : 0,
      default_action: defaultAction,
    };
  }
  return {
    action: defaultAction,
    matched: false,
    rule_id: "",
    challenge_provider: "",
    harder: 0,
    limits: null,
    trace,
    score: Number.isFinite(request.risk) ? request.risk : 0,
    default_action: defaultAction,
  };
}

function liveEventsFor(siteId, limit) {
  const actions = ["login", "signup", "checkout", "contact", "reset_password"];
  const countries = ["IN", "US", "DE", "GB", "BR", "FR", "JP"];
  const challenges = ["passive", "pow", "image", "arithmetic", "text"];
  const outcomes = ["verified", "verified", "passive", "failed", "blocked"];
  const agents = ["human", "human", "human", "ai_search", "http_library"];
  const now = Date.now();
  const tick = Math.floor(now / 3000);
  const ids = state.sites.map((s) => s.id).filter((id) => SITE_PROFILES[id]);
  const pool = siteId && siteId !== "all" ? [siteId] : ids.length ? ids : ["site_nimbus"];
  const out = [];
  for (let i = 0; i < limit; i++) {
    const seed = hashSeed(`live:${pool[i % pool.length]}:${tick}:${i}`);
    const r = rng(seed);
    const risk = Math.round(between(r, 4, 96));
    const band = risk >= 85 ? "block" : risk >= 70 ? "strong" : risk >= 40 ? "challenge" : risk >= 20 ? "monitor" : "passive";
    const outcome = band === "block" ? "blocked" : band === "passive" || band === "monitor" ? (r() > 0.2 ? "passive" : "verified") : r() > 0.18 ? "verified" : "failed";
    out.push({
      id: `evt_${tick.toString(36)}_${i}_${Math.floor(r() * 1e6).toString(36)}`,
      ts: iso(now - i * 1400),
      site_id: pool[i % pool.length],
      action: actions[Math.floor(r() * actions.length)],
      outcome,
      challenge: outcome === "passive" ? "passive" : challenges[1 + Math.floor(r() * (challenges.length - 1))],
      risk,
      band,
      country: countries[Math.floor(r() * countries.length)],
      agent: agents[Math.floor(r() * agents.length)],
    });
  }
  return out;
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

const EMPTY_BREAKDOWNS = () => ({ countries: [], networks: [], risk_flags: [], agents: [], failure_reasons: [], browsers: [], os: [], devices: [] });

function allocateBreakdown(total, entries) {
  const sum = entries.reduce((acc, [, w]) => acc + w, 0) || 1;
  return entries
    .map(([key, w]) => ({ key, count: Math.max(0, Math.round((total * w) / sum)) }))
    .filter((row) => row.count > 0)
    .sort((a, b) => b.count - a.count);
}

function breakdownsFor(siteId, rkey, totals, profile) {
  const out = EMPTY_BREAKDOWNS();
  if (!profile) return out;
  const r = rng(hashSeed(`${siteId}:${rkey}:breakdowns`));
  const jitter = (base) => base * between(r, 0.78, 1.22);
  out.countries = allocateBreakdown(totals.requests, [
    ["IN", jitter(0.34)], ["US", jitter(0.22)], ["DE", jitter(0.14)], ["GB", jitter(0.1)],
    ["BR", jitter(0.08)], ["FR", jitter(0.06)], ["JP", jitter(0.04)], ["CA", jitter(0.02)],
  ]);
  out.networks = allocateBreakdown(totals.requests, [
    ["residential", jitter(0.64)], ["mobile", jitter(0.17)], ["hosting", jitter(0.09)],
    ["vpn", jitter(0.06)], ["proxy", jitter(0.04)],
  ]);
  out.agents = allocateBreakdown(totals.requests, [
    ["human", jitter(0.72)], ["ai_search", jitter(0.09)], ["search_engine", jitter(0.08)],
    ["http_library", jitter(0.06)], ["browser_automation", jitter(0.03)], ["ai_training", jitter(0.02)],
  ]);
  const issued = Math.max(1, totals.challenges_issued + totals.passive_approved);
  out.risk_flags = allocateBreakdown(issued, [
    ["ua.automation", jitter(0.24)], ["headers.missing", jitter(0.19)], ["behavior.challenge_rate", jitter(0.16)],
    ["browser.report", jitter(0.13)], ["session.token", jitter(0.11)], ["behavior.token_reuse", jitter(0.07)],
    ["ua.http_library", jitter(0.06)], ["network.proxy", jitter(0.04)],
  ]);
  const failures = Math.max(1, totals.failed + Math.round(totals.challenges_issued * 0.12));
  out.failure_reasons = allocateBreakdown(failures, [
    ["wrong_answers", jitter(0.38)], ["timeout", jitter(0.27)], ["expired", jitter(0.18)], ["abandoned", jitter(0.17)],
  ]);
  const identified = Math.max(1, totals.verified + totals.passive_approved);
  out.browsers = allocateBreakdown(identified, [
    ["chrome", jitter(0.61)], ["safari", jitter(0.17)], ["firefox", jitter(0.1)], ["edge", jitter(0.08)], ["other", jitter(0.04)],
  ]);
  out.os = allocateBreakdown(identified, [
    ["windows", jitter(0.41)], ["android", jitter(0.23)], ["ios", jitter(0.16)], ["macos", jitter(0.12)], ["linux", jitter(0.08)],
  ]);
  out.devices = allocateBreakdown(identified, [
    ["desktop", jitter(0.58)], ["mobile", jitter(0.36)], ["tablet", jitter(0.06)],
  ]);
  return out;
}

function comparisonFor(siteId, rkey, totals, profile) {
  if (!profile) return null;
  const r = rng(hashSeed(`${siteId}:${rkey}:comparison`));
  const requests = Math.max(0, Math.round(totals.requests * between(r, 0.84, 1.12)));
  const verified = Math.max(0, Math.round(totals.verified * between(r, 0.82, 1.14)));
  const blocked = Math.max(0, Math.round(totals.blocked * between(r, 0.7, 1.3)));
  const success_rate = Math.min(0.99, Math.max(0.5, totals.success_rate + between(r, -0.045, 0.045)));
  return { requests, verified, success_rate, blocked };
}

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
      breakdowns: EMPTY_BREAKDOWNS(),
      comparison: null,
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
    breakdowns: breakdownsFor(siteId, rkey, totals, profile),
    comparison: comparisonFor(siteId, rkey, totals, profile),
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
    { event: "server.start", level: "info", message: "Verity 3.0.0 started in development mode", actor: "system", data: { environment: "development", version: "3.0.0", base_url: `http://localhost:${PORT}` } },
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

function seedAccounts() {
  state.accounts.clear();
  state.accounts.set("site_nimbus", [
    { id: "acct_seed01", site_id: "site_nimbus", external_id: "usr_1042", email: "maya@example.com", status: "active", risk_score: 12, events_count: 48, last_seen_at: iso(Date.now() - 8 * 60000), country: "IN" },
    { id: "acct_seed02", site_id: "site_nimbus", external_id: "usr_2088", email: "liam@example.com", status: "watch", risk_score: 54, events_count: 19, last_seen_at: iso(Date.now() - 46 * 60000), country: "US" },
    { id: "acct_seed03", site_id: "site_nimbus", external_id: "usr_3177", email: "noah@example.com", status: "restricted", risk_score: 68, events_count: 31, last_seen_at: iso(Date.now() - 2 * 3600000), country: "DE" },
    { id: "acct_seed04", site_id: "site_nimbus", external_id: "usr_4401", email: "botfarm@example.net", status: "blocked", risk_score: 91, events_count: 126, last_seen_at: iso(Date.now() - 5 * 3600000), country: "BR" },
  ]);
  state.accounts.set("site_harbor", [
    { id: "acct_seed05", site_id: "site_harbor", external_id: "docs_reader_7", email: "reader@example.org", status: "active", risk_score: 9, events_count: 22, last_seen_at: iso(Date.now() - 31 * 60000), country: "GB" },
    { id: "acct_seed06", site_id: "site_harbor", external_id: "docs_editor_2", email: "editor@example.org", status: "active", risk_score: 16, events_count: 14, last_seen_at: iso(Date.now() - 4 * 3600000), country: "CA" },
  ]);
  state.accountSeq = 20;
}

function seedIntegrations() {
  state.apiKeys = [
    { id: "ak_seed01", name: "CI deploy token", prefix: "vak_nb7k2m", scope: "site", created_at: "2026-12-03T09:10:00Z", last_used_at: iso(Date.now() - 22 * 60000), revoked_at: null, token_hash: "seed" },
    { id: "ak_seed02", name: "Analytics exporter", prefix: "vak_hb4x9q", scope: "read", created_at: "2026-12-08T14:22:00Z", last_used_at: iso(Date.now() - 5 * 3600000), revoked_at: null, token_hash: "seed" },
    { id: "ak_seed03", name: "Old staging token", prefix: "vak_old1c3", scope: "full", created_at: "2026-11-19T11:05:00Z", last_used_at: null, revoked_at: "2026-12-01T08:00:00Z", token_hash: "seed" },
  ];
  state.apiKeySeq = 10;
  state.webhooks = [
    { id: "wh_seed01", url: "https://hooks.nimbus.example/verity", description: "Ops alerts for blocked traffic", events: ["verification.completed", "risk.blocked", "policy.triggered"], enabled: true, created_at: "2026-12-04T10:00:00Z", secret_prefix: "whsec_nb7k2m", last_delivery_at: iso(Date.now() - 12 * 60000), last_status: 200 },
    { id: "wh_seed02", url: "https://docs.harbor.example/events", description: "Docs verification audit feed", events: ["verification.completed", "verification.failed"], enabled: false, created_at: "2026-12-12T16:40:00Z", secret_prefix: "whsec_hb4x9q", last_delivery_at: iso(Date.now() - 26 * 3600000), last_status: 503 },
  ];
  state.webhookSeq = 10;
  state.shareLinks.clear();
  state.shareLinks.set("site_nimbus", [
    { id: "sh_seed01", label: "Partner review · Q4", token: "shr_9f2a6c41d8b3e507", url: `${markerBase()}/share/shr_9f2a6c41d8b3e507`, created_at: "2026-12-15T10:12:00Z", expires_at: "2027-01-14T10:12:00Z", views: 18, active: true },
    { id: "sh_seed02", label: "Audit snapshot", token: "shr_4b7d1e93a0c6f285", url: `${markerBase()}/share/shr_4b7d1e93a0c6f285`, created_at: "2026-12-01T09:00:00Z", expires_at: null, views: 5, active: true },
  ]);
  state.shareLinks.set("site_harbor", [
    { id: "sh_seed03", label: "Support read-only", token: "shr_7a1c9e4b2d6f8031", url: `${markerBase()}/share/shr_7a1c9e4b2d6f8031`, created_at: "2026-12-18T08:45:00Z", expires_at: "2027-01-17T08:45:00Z", views: 2, active: true },
  ]);
  state.shareLinkSeq = 10;
}

function seedDevices() {
  const now = Date.now();
  const day = 86400000;
  state.devices = [
    { id: "dev_seed01", label: "Living room TV", host: "tv.nimbus.example", mode: "url", credential: `${markerBase()}/device/seed_url_01`, created_at: iso(now - 6 * day), expires_at: iso(now + 84 * day), revoked_at: null, last_seen_at: iso(now - 3600000) },
    { id: "dev_seed02", label: "Field tablet", host: "field.nimbus.example", mode: "header", credential: "vdev_seed_header_02", created_at: iso(now - 2 * day), expires_at: iso(now + 88 * day), revoked_at: null, last_seen_at: null },
    { id: "dev_seed03", label: "Old kiosk", host: "kiosk.nimbus.example", mode: "url", credential: "", created_at: iso(now - 40 * day), expires_at: null, revoked_at: iso(now - 10 * day), last_seen_at: iso(now - 20 * day) },
    { id: "dev_seed04", label: "Lobby display", host: "lobby.nimbus.example", mode: "header", credential: "vdev_seed_expired_04", created_at: iso(now - 70 * day), expires_at: iso(now - day), revoked_at: null, last_seen_at: iso(now - 3 * day) },
  ];
  state.deviceSeq = 10;
}

function seed() {
  seedSites();
  seedAssets();
  seedDecisions();
  seedIntegrity();
  seedAgentSummary();
  seedIntegrations();
  seedDevices();
  seedAccounts();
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
  state.apiKeys = [];
  state.webhooks = [];
  state.devices = [];
  state.shareLinks.clear();
  state.accounts.clear();
  state.apiKeySeq = 1;
  state.webhookSeq = 1;
  state.deviceSeq = 1;
  state.shareLinkSeq = 1;
  state.accountSeq = 1;
  state.auditRetentionDays = 30;
  state.ipAnonymization = true;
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
    state.shareLinks.clear();
    state.accounts.clear();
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

const apiKeyView = (k) => ({ id: k.id, name: k.name, prefix: k.prefix, scope: k.scope, created_at: k.created_at, last_used_at: k.last_used_at ?? null, revoked_at: k.revoked_at ?? null, active: !k.revoked_at });
const webhookView = (w) => ({ id: w.id, url: w.url, description: w.description || "", events: [...w.events], enabled: w.enabled !== false, created_at: w.created_at, secret_prefix: w.secret_prefix || "", last_delivery_at: w.last_delivery_at ?? null, last_status: w.last_status ?? null });
const shareLinkView = (l) => ({ id: l.id, label: l.label, token: l.token, url: l.url, created_at: l.created_at, expires_at: l.expires_at ?? null, views: l.views || 0, active: l.active !== false });
const accountView = (a) => ({ id: a.id, site_id: a.site_id, external_id: a.external_id || "", email: a.email || "", status: a.status, risk_score: a.risk_score, events_count: a.events_count, last_seen_at: a.last_seen_at, country: a.country || "" });
const deviceView = (d) => ({ id: d.id, label: d.label, host: d.host, mode: d.mode, credential: d.credential || "", created_at: d.created_at, expires_at: d.expires_at ?? null, revoked_at: d.revoked_at ?? null, last_seen_at: d.last_seen_at ?? null });

function securityBody() {
  return {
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
      audit_retention_days: state.auditRetentionDays,
      version: "3.0.0",
      network_feeds: 0,
      login_challenge_enabled: state.loginChallengeEnabled,
      ip_anonymization: state.ipAnonymization,
      crypto: { suite: "v3", token_hash: "SHA3-512", password_kdf: "Argon2id", proof_of_work: "Argon2id memory-bound", pki: "ML-DSA-65" },
    },
    audit: state.audit.slice(0, 80),
  };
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
    return json(res, 200, { username: sess.username, csrf_token: sess.csrf, environment: "development", version: "3.0.0", base_url: `http://localhost:${PORT}` });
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
      const dims = ["countries", "networks", "risk_flags", "agents", "failure_reasons", "browsers", "os", "devices"];
      const breakdowns = {};
      for (const dim of dims) {
        const sums = new Map();
        for (const part of parts) for (const row of part.breakdowns[dim] || []) sums.set(row.key, (sums.get(row.key) || 0) + row.count);
        breakdowns[dim] = [...sums.entries()].map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count);
      }
      const comps = parts.map((p) => p.comparison).filter(Boolean);
      let comparison = null;
      if (comps.length) {
        const prevRequests = comps.reduce((acc, c) => acc + c.requests, 0);
        const prevVerified = comps.reduce((acc, c) => acc + c.verified, 0);
        const prevBlocked = comps.reduce((acc, c) => acc + c.blocked, 0);
        const prevRate = comps.reduce((acc, c) => acc + c.success_rate * Math.max(1, c.requests), 0) / Math.max(1, prevRequests);
        comparison = { requests: prevRequests, verified: prevVerified, success_rate: prevRate, blocked: prevBlocked };
      }
      return json(res, 200, { ...base, totals, series, rate_limit_events: rateLimitEvents, breakdowns, comparison });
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
    const page = list.slice(offset, offset + limit).map(({ id, site_id, pack, category: cat, label, mime, width, height, size_bytes, builtin, created_at, digest }) => ({ id, site_id, pack, category: cat, label, mime, width, height, size_bytes, builtin, created_at, digest: digest ?? "" }));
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
    const digest = crypto.createHash("sha3-512").update(filePart.data).digest("hex");
    const existing = state.assets.find((a) => !a.builtin && a.site_id === siteId && a.digest === digest);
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
      digest,
    };
    state.assets.push(asset);
    state.uploads.set(asset.id, { buffer: Buffer.from(filePart.data), mime });
    audit("asset.uploaded", "info", `1 asset uploaded to “${site.name}”`, { actor: sess.username, site_id: site.id, data: { site_id: site.id, imported: 1, skipped: 0, filename: filePart.filename } });
    return json(res, 201, { imported: 1, skipped: 0, errors: [], assets: [asset] });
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
    return json(res, 200, securityBody());
  }

  if (route === "security/retention" && method === "POST") {
    const { body } = await readJson(req);
    if (!isPlainObject(body)) return apiError(res, 400, "invalid_request", "body must be a JSON object");
    const days = body.audit_retention_days;
    if (!Number.isInteger(days) || days < 7 || days > 365) return apiError(res, 422, "validation_failed", "audit_retention_days must be an integer between 7 and 365");
    if (typeof body.ip_anonymization !== "boolean") return apiError(res, 422, "validation_failed", "ip_anonymization must be a boolean");
    state.auditRetentionDays = days;
    state.ipAnonymization = body.ip_anonymization;
    audit("security.retention_updated", "warn", "Retention and IP anonymization settings updated", { actor: sess.username, data: { audit_retention_days: days, ip_anonymization: body.ip_anonymization } });
    return json(res, 200, securityBody());
  }

  // ---- Policy presets + rule evaluation ------------------------------------
  if (route === "policies/presets" && method === "GET") {
    return json(res, 200, { presets: policyPresetConfigs() });
  }

  if (seg[0] === "sites" && seg[1] && seg[2] === "policies" && seg[3] === "evaluate" && seg.length === 4 && method === "POST") {
    const site = findSite(seg[1]);
    if (!site) return apiError(res, 404, "not_found", "site not found");
    const { body } = await readJson(req);
    if (!isPlainObject(body)) return apiError(res, 400, "invalid_request", "body must be a JSON object");
    const request = isPlainObject(body.request) ? body.request : null;
    if (!request) return apiError(res, 422, "validation_failed", "request must be a JSON object");
    if (typeof body.expression === "string") {
      try {
        return json(res, 200, { matched: Boolean(evalExpressionMock(body.expression, request)) });
      } catch (err) {
        return json(res, 200, { matched: false, expression_error: err instanceof Error ? err.message : "invalid expression" });
      }
    }
    const policy = body.policy !== undefined ? body.policy : site.config.policies;
    const pErr = validatePoliciesConfig(policy);
    if (pErr) return apiError(res, 422, "validation_failed", pErr);
    const decision = evaluatePolicyMock(policy, request);
    return json(res, 200, { decision });
  }

  // ---- Scoped API keys ----------------------------------------------------
  if (route === "api-keys" && method === "GET") {
    return json(res, 200, { api_keys: state.apiKeys.map(apiKeyView) });
  }

  if (route === "api-keys" && method === "POST") {
    const { body } = await readJson(req);
    if (!isPlainObject(body)) return apiError(res, 400, "invalid_request", "body must be a JSON object");
    const name = typeof body.name === "string" ? body.name.trim() : "";
    if (!name) return apiError(res, 422, "validation_failed", "name is required");
    if (name.length > 80) return apiError(res, 422, "validation_failed", "name must be at most 80 characters");
    const scope = body.scope === undefined ? "read" : body.scope;
    if (!API_KEY_SCOPES.includes(scope)) return apiError(res, 422, "validation_failed", "scope must be read, site or full");
    const token = `vak_${randB64u(24).replace(/[^A-Za-z0-9]/g, "").slice(0, 32)}`;
    const key = {
      id: `ak_${randHex(6)}`,
      name,
      prefix: token.slice(0, 11),
      scope,
      created_at: nowIso(),
      last_used_at: null,
      revoked_at: null,
      token_hash: crypto.createHash("sha3-512").update(token).digest("hex"),
    };
    state.apiKeys.unshift(key);
    audit("apikey.created", "info", `Scoped API key “${name}” created (${scope})`, { actor: sess.username, data: { api_key_id: key.id, scope } });
    return json(res, 201, { key: apiKeyView(key), token });
  }

  if (seg[0] === "api-keys" && seg[1] && seg.length === 2 && method === "DELETE") {
    const key = state.apiKeys.find((k) => k.id === seg[1]);
    if (!key) return apiError(res, 404, "not_found", "API key not found");
    if (!key.revoked_at) {
      key.revoked_at = nowIso();
      audit("apikey.revoked", "warn", `Scoped API key “${key.name}” revoked`, { actor: sess.username, data: { api_key_id: key.id } });
    }
    res.writeHead(204, { "Cache-Control": "no-store" });
    return res.end();
  }

  // ---- Webhooks ------------------------------------------------------------
  if (route === "webhooks" && method === "GET") {
    return json(res, 200, { webhooks: state.webhooks.map(webhookView) });
  }

  if (route === "webhooks" && method === "POST") {
    const { body } = await readJson(req);
    if (!isPlainObject(body)) return apiError(res, 400, "invalid_request", "body must be a JSON object");
    const url = typeof body.url === "string" ? body.url.trim() : "";
    let urlOk = false;
    try {
      const u = new URL(url);
      urlOk = (u.protocol === "https:" || u.protocol === "http:") && u.host !== "";
    } catch {
      urlOk = false;
    }
    if (!urlOk || url.length > 512) return apiError(res, 422, "validation_failed", "url must be a valid http(s) URL");
    const description = typeof body.description === "string" ? body.description.trim() : "";
    if (description.length > 120) return apiError(res, 422, "validation_failed", "description must be at most 120 characters");
    const events = Array.isArray(body.events) ? body.events.filter((e) => typeof e === "string") : [];
    if (events.length === 0) return apiError(res, 422, "validation_failed", "events must contain at least one event");
    for (const e of events) if (!WEBHOOK_EVENTS.includes(e)) return apiError(res, 422, "validation_failed", `unsupported webhook event "${e}"`);
    const secret = `whsec_${randB64u(24).replace(/[^A-Za-z0-9]/g, "").slice(0, 32)}`;
    const webhook = {
      id: `wh_${randHex(6)}`,
      url,
      description,
      events,
      enabled: true,
      created_at: nowIso(),
      secret_prefix: secret.slice(0, 14),
      last_delivery_at: null,
      last_status: null,
    };
    state.webhooks.unshift(webhook);
    audit("webhook.created", "info", `Webhook created for ${url}`, { actor: sess.username, data: { webhook_id: webhook.id, events } });
    return json(res, 201, { webhook: webhookView(webhook), secret });
  }

  if (seg[0] === "webhooks" && seg[1] && seg.length === 2) {
    const webhook = state.webhooks.find((w) => w.id === seg[1]);
    if (!webhook) return apiError(res, 404, "not_found", "webhook not found");
    if (method === "PATCH") {
      const { body } = await readJson(req);
      if (!isPlainObject(body)) return apiError(res, 400, "invalid_request", "body must be a JSON object");
      for (const k of Object.keys(body)) if (!["enabled", "events"].includes(k)) return apiError(res, 422, "invalid_request", `unknown field "${k}"`);
      if (body.enabled !== undefined) {
        if (typeof body.enabled !== "boolean") return apiError(res, 422, "validation_failed", "enabled must be a boolean");
        webhook.enabled = body.enabled;
      }
      if (body.events !== undefined) {
        const events = Array.isArray(body.events) ? body.events.filter((e) => typeof e === "string") : [];
        if (events.length === 0) return apiError(res, 422, "validation_failed", "events must contain at least one event");
        for (const e of events) if (!WEBHOOK_EVENTS.includes(e)) return apiError(res, 422, "validation_failed", `unsupported webhook event "${e}"`);
        webhook.events = events;
      }
      return json(res, 200, { webhook: webhookView(webhook) });
    }
    if (method === "DELETE") {
      state.webhooks = state.webhooks.filter((w) => w.id !== webhook.id);
      audit("webhook.deleted", "info", `Webhook for ${webhook.url} deleted`, { actor: sess.username, data: { webhook_id: webhook.id } });
      res.writeHead(204, { "Cache-Control": "no-store" });
      return res.end();
    }
  }

  // ---- Share links ---------------------------------------------------------
  if (seg[0] === "sites" && seg[1] && seg[2] === "share-links" && (seg.length === 3 || seg.length === 4)) {
    const site = findSite(seg[1]);
    if (!site) return apiError(res, 404, "not_found", "site not found");
    let list = state.shareLinks.get(site.id) || [];
    if (seg.length === 3 && method === "GET") {
      return json(res, 200, { share_links: list.map(shareLinkView) });
    }
    if (seg.length === 3 && method === "POST") {
      const { body } = await readJson(req);
      if (!isPlainObject(body)) return apiError(res, 400, "invalid_request", "body must be a JSON object");
      const label = typeof body.label === "string" ? body.label.trim() : "";
      if (!label) return apiError(res, 422, "validation_failed", "label is required");
      if (label.length > 80) return apiError(res, 422, "validation_failed", "label must be at most 80 characters");
      let days = body.expires_in_days;
      if (days === undefined) days = null;
      if (days !== null && (!Number.isInteger(days) || days < 1 || days > 365)) return apiError(res, 422, "validation_failed", "expires_in_days must be null or an integer from 1 to 365");
      const token = `shr_${randHex(16)}`;
      const now = Date.now();
      const link = {
        id: `sh_${randHex(6)}`,
        label,
        token,
        url: `${markerBase()}/share/${token}`,
        created_at: iso(now),
        expires_at: days === null ? null : iso(now + days * 86400000),
        views: 0,
        active: true,
      };
      list = [link, ...list];
      state.shareLinks.set(site.id, list);
      audit("share_link.created", "info", `Share link “${label}” created for “${site.name}”`, { actor: sess.username, site_id: site.id, data: { share_link_id: link.id } });
      return json(res, 201, { link: shareLinkView(link) });
    }
    if (seg.length === 4 && method === "DELETE") {
      const link = list.find((l) => l.id === seg[3]);
      if (!link) return apiError(res, 404, "not_found", "share link not found");
      link.active = false;
      state.shareLinks.set(site.id, list);
      audit("share_link.revoked", "warn", `Share link “${link.label}” revoked for “${site.name}”`, { actor: sess.username, site_id: site.id, data: { share_link_id: link.id } });
      res.writeHead(204, { "Cache-Control": "no-store" });
      return res.end();
    }
    return apiError(res, 405, "method_not_allowed", "method not allowed");
  }

  // ---- Edge verification key ----------------------------------------------
  if (seg[0] === "sites" && seg[1] && seg[2] === "edge" && seg.length === 3 && method === "GET") {
    const site = findSite(seg[1]);
    if (!site) return apiError(res, 404, "not_found", "site not found");
    const seed = hashSeed(`edge:${site.id}`);
    const r = rng(seed);
    const hex = (n) => Array.from({ length: n }, () => Math.floor(r() * 16).toString(16)).join("");
    return json(res, 200, {
      edge: {
        algorithm: "ML-DSA-65",
        key_id: `edge_${hex(10)}`,
        public_key: `mldsa65_${hex(64)}`,
        verify_url: `${markerBase()}/api/v1/edge/verify`,
        header: "X-Verity-Edge-Signature",
        clock_skew_seconds: 60,
      },
    });
  }

  // ---- Devices (manual enrollment for native/mobile/TV/app clients) --------
  if (route === "devices" && method === "GET") {
    return json(res, 200, { devices: state.devices.map(deviceView) });
  }

  if (route === "devices" && method === "POST") {
    const { body } = await readJson(req);
    if (!isPlainObject(body)) return apiError(res, 400, "invalid_request", "body must be a JSON object");
    const label = typeof body.label === "string" ? body.label.trim() : "";
    if (!label) return apiError(res, 422, "validation_failed", "label is required");
    if (label.length > 64) return apiError(res, 422, "validation_failed", "label must be at most 64 characters");
    const host = typeof body.host === "string" ? body.host.trim().toLowerCase() : "";
    if (!host) return apiError(res, 422, "validation_failed", "host is required");
    if (host.length > 253 || !DEVICE_HOST_RE.test(host) || host.includes("..")) return apiError(res, 422, "validation_failed", "host must be a hostname like media.example.com");
    const mode = body.mode;
    if (!DEVICE_MODES.includes(mode)) return apiError(res, 422, "validation_failed", "mode must be url or header");
    const days = body.expires_days;
    if (!Number.isInteger(days) || days < 1 || days > 3650) return apiError(res, 422, "validation_failed", "expires_days must be an integer between 1 and 3650");
    const now = Date.now();
    const token = randHex(12);
    const device = {
      id: `dev_${randHex(6)}`,
      label,
      host,
      mode,
      credential: mode === "url" ? `${markerBase()}/device/${token}` : `vdev_${token}`,
      created_at: iso(now),
      expires_at: iso(now + days * 86400000),
      revoked_at: null,
      last_seen_at: null,
    };
    state.devices.unshift(device);
    audit("device.created", "info", `Device “${label}” enrolled for ${host}`, { actor: sess.username, data: { device_id: device.id, host, mode } });
    return json(res, 201, { device: deviceView(device) });
  }

  if (seg[0] === "devices" && seg[1] && seg.length === 2 && method === "DELETE") {
    const device = state.devices.find((d) => d.id === seg[1]);
    if (!device) return apiError(res, 404, "not_found", "device not found");
    if (!device.revoked_at) {
      device.revoked_at = nowIso();
      device.credential = "";
      audit("device.revoked", "warn", `Device “${device.label}” revoked`, { actor: sess.username, data: { device_id: device.id } });
    }
    return json(res, 200, { device: deviceView(device) });
  }

  // ---- Accounts ------------------------------------------------------------
  if (route === "accounts" && method === "GET") {
    const siteId = url.searchParams.get("site_id") || "";
    if (siteId && !findSite(siteId)) return apiError(res, 404, "not_found", "site not found");
    const list = siteId ? state.accounts.get(siteId) || [] : [...state.accounts.values()].flat();
    return json(res, 200, { accounts: list.map(accountView), total: list.length });
  }

  if (route === "accounts/report" && method === "POST") {
    const { body } = await readJson(req);
    if (!isPlainObject(body)) return apiError(res, 400, "invalid_request", "body must be a JSON object");
    const site = typeof body.site_id === "string" ? findSite(body.site_id) : null;
    if (!site) return apiError(res, 422, "validation_failed", "site_id must reference an existing site");
    const rawUa = typeof body.user_agent === "string" ? body.user_agent.trim() : "";
    if (rawUa.length < 1 || rawUa.length > 512) return apiError(res, 422, "validation_failed", "user_agent must be 1–512 characters");
    const ip = typeof body.ip === "string" ? body.ip.trim() : "";
    if (!ip || isIP(ip) === 0) return apiError(res, 422, "validation_failed", "ip must be a valid IPv4 or IPv6 address");
    const accountId = typeof body.account_id === "string" ? body.account_id : "";
    if (!accountId) return apiError(res, 422, "validation_failed", "account_id is required");
    const list = state.accounts.get(site.id) || [];
    const account = list.find((a) => a.id === accountId || a.external_id === accountId);
    if (!account) return apiError(res, 404, "not_found", "account not found");
    const event = typeof body.event === "string" && body.event.trim() ? body.event.trim() : "login";
    if (event.length > 40) return apiError(res, 422, "validation_failed", "event must be at most 40 characters");
    const note = typeof body.note === "string" ? body.note.trim().slice(0, 200) : "";
    let score = account.risk_score;
    const reasons = [];
    const eventBumps = { login_failed: 18, mfa_failed: 14, password_reset: 8, signup: 6, login: 1, checkout: 3, profile_update: 2 };
    if (event in eventBumps) {
      score += eventBumps[event];
      reasons.push(`Event “${event}” (+${eventBumps[event]})`);
    } else {
      score += 4;
      reasons.push(`Event “${event}” (+4)`);
    }
    const automated = /headless|curl|python|go-http|okhttp|playwright|puppeteer|selenium|wget|node-fetch/i.test(rawUa);
    if (automated) {
      score += 40;
      reasons.push("Automation or HTTP-library signature in User-Agent (+40)");
    } else {
      reasons.push("Browser-like User-Agent (no automation markers)");
    }
    if (ip.includes(":")) {
      reasons.push("IPv6 address bucketed to /64 before storage");
    }
    if (account.status === "blocked") {
      score += 10;
      reasons.push("Account is already blocked (+10)");
    } else if (account.status === "restricted" || account.status === "watch") {
      score += 6;
      reasons.push(`Account is on ${account.status} status (+6)`);
    }
    if (note) reasons.push(`Note: ${note}`);
    score = Math.max(0, Math.min(100, Math.round(score)));
    const verdict = score >= 75 ? "block" : score >= 35 ? "challenge" : "allow";
    reasons.push(`Final score ${score} → ${verdict}`);
    account.risk_score = score;
    account.events_count += 1;
    account.last_seen_at = nowIso();
    account.status = verdict === "block" ? "blocked" : verdict === "challenge" ? (score >= 55 ? "restricted" : "watch") : "active";
    state.accounts.set(site.id, list);
    audit("account.report_simulated", "info", `Account report simulated for “${account.external_id || account.id}” → ${verdict}`, { actor: sess.username, site_id: site.id, data: { account_id: account.id, event, verdict, score } });
    return json(res, 200, { verdict, score, reasons, account: accountView(account), matched_rule_index: -1 });
  }

  // ---- Live event stream ----------------------------------------------------
  if (route === "events/live" && method === "GET") {
    const siteId = url.searchParams.get("site_id") || "";
    if (siteId && siteId !== "all" && !findSite(siteId)) return apiError(res, 404, "not_found", "site not found");
    const limitRaw = Number(url.searchParams.get("limit") || 20);
    const limit = Number.isFinite(limitRaw) ? Math.min(50, Math.max(1, Math.floor(limitRaw))) : 20;
    return json(res, 200, { events: liveEventsFor(siteId, limit) });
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
      res.writeHead(200, { "Content-Type": upload.mime, "Content-Length": upload.buffer.length, "Cache-Control": "public, max-age=3600", ETag: `"${crypto.createHash("sha3-512").update(upload.buffer).digest("hex")}"` });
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
