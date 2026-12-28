#!/usr/bin/env node
// Tiny mock Verity API + static harness for Playwright e2e tests (implements docs/API.md subset).
import http from "node:http";
import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { pqAnswer, ticketNonce } from "./pq-node.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.VERITY_MOCK_PORT || 4173);
const WIDGET_DIR = path.resolve(here, "../dist");
const BASE = `http://127.0.0.1:${PORT}`;
const SEQUENCE_GIF_DATA_URL = "data:image/gif;base64," + readFileSync(path.join(here, "fixtures/sequence.gif")).toString("base64");

const challenges = new Map();
const tickets = new Map();
let seq = 0;
let limitedOnce = 0;

function json(res, status, body, headers = {}) {
  const data = JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
    "Content-Length": Buffer.byteLength(data),
    ...headers,
  });
  res.end(data);
}

function send(res, status, type, body) {
  res.writeHead(status, { "Content-Type": type, "Cache-Control": "no-store" });
  res.end(body);
}

function nowSec() {
  return Math.floor(Date.now() / 1000);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      try {
        resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {});
      } catch (e) {
        reject(e);
      }
    });
    req.on("error", reject);
  });
}

// ---------- mock media ----------

function svgTile(kind, i) {
  const palettes = [
    ["#dbeafe", "#1d4ed8", "#93c5fd"],
    ["#dcfce7", "#15803d", "#86efac"],
    ["#fef3c7", "#b45309", "#fcd34d"],
    ["#fae8ff", "#a21caf", "#f0abfc"],
    ["#ffe4e6", "#be123c", "#fda4af"],
    ["#e0f2fe", "#0369a1", "#7dd3fc"],
    ["#ede9fe", "#5b21b6", "#c4b5fd"],
    ["#ffedd5", "#c2410c", "#fdba74"],
    ["#ccfbf1", "#0f766e", "#5eead4"],
  ];
  const [bg, dark, light] = palettes[i % palettes.length];
  const shapes = [
    // cat-like face
    `<circle cx="100" cy="112" r="46" fill="${dark}"/><path d="M62 82l8-34 30 20zM138 82l-8-34-30 20z" fill="${dark}"/><circle cx="84" cy="106" r="6" fill="${bg}"/><circle cx="116" cy="106" r="6" fill="${bg}"/><path d="M92 124h16l-8 8z" fill="${light}"/>`,
    // bird-like
    `<ellipse cx="100" cy="112" rx="50" ry="36" fill="${dark}"/><circle cx="142" cy="86" r="22" fill="${dark}"/><path d="M160 84l20 8-20 8z" fill="${light}"/><circle cx="148" cy="82" r="4" fill="${bg}"/><path d="M60 116c20-22 44-22 62 0-18 20-44 20-62 0z" fill="${light}"/>`,
    // car-like
    `<rect x="34" y="106" width="132" height="34" rx="12" fill="${dark}"/><path d="M62 106l18-28h46l18 28z" fill="${dark}"/><circle cx="66" cy="142" r="13" fill="${light}"/><circle cx="134" cy="142" r="13" fill="${light}"/><rect x="78" y="86" width="44" height="18" rx="4" fill="${bg}"/>`,
    // boat-like
    `<path d="M36 124h128l-20 28H56z" fill="${dark}"/><rect x="94" y="52" width="6" height="72" fill="${dark}"/><path d="M102 60l40 44h-40z" fill="${light}"/>`,
    // fruit
    `<circle cx="100" cy="118" r="46" fill="${dark}"/><path d="M100 72c4-16 18-22 28-18-2 14-14 22-28 18z" fill="${light}"/><path d="M100 72v-16" stroke="${dark}" stroke-width="6" stroke-linecap="round"/>`,
    // leaf / nature
    `<path d="M52 146c0-56 44-88 96-92 4 56-30 96-96 92z" fill="${dark}"/><path d="M62 138c26-30 48-48 78-72" stroke="${light}" stroke-width="6" fill="none" stroke-linecap="round"/>`,
    // house
    `<path d="M46 106l54-48 54 48z" fill="${dark}"/><rect x="62" y="104" width="76" height="54" rx="4" fill="${dark}"/><rect x="90" y="122" width="20" height="36" fill="${light}"/><rect x="118" y="116" width="14" height="14" fill="${bg}"/>`,
    // object: lamp/ball
    `<circle cx="100" cy="110" r="44" fill="${dark}"/><path d="M56 110h88M100 66v88" stroke="${light}" stroke-width="5"/><circle cx="100" cy="110" r="18" fill="${light}"/>`,
    // mountain/architecture
    `<path d="M30 152l42-70 30 42 22-30 46 58z" fill="${dark}"/><circle cx="142" cy="68" r="16" fill="${light}"/>`,
  ];
  let shape = shapes[i % shapes.length];
  if (kind === "tile") shape = shapes[i % shapes.length];
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 200" width="200" height="200"><rect width="200" height="200" fill="${bg}"/><rect x="10" y="10" width="180" height="180" rx="18" fill="none" stroke="${light}" stroke-width="4"/>${shape}</svg>`;
}

// A real raster data URL: the widget only accepts base64 raster images from
// challenge payloads (never SVG). 260x84 matches the payload dimensions.
const TINY_CAPTCHA_PNG =
  "iVBORw0KGgoAAAANSUhEUgAAAQQAAABUCAAAAABBmhaVAAAAnUlEQVR42u3UsQ0AMAgDQfbfMlukRFEqz+CjpeIlbk7MjWnZjQgi/AidZ+dOhBfBOzCBCUwQAYxgBCMTmMAEEcAIRjAygQlMEAGMYAQjE5jABBHACEYwMoEJTBABjGAEIxOYwAQRwAhGMDKBCUwQAYxgBCMTmMAEEcAIRjAygQlMEAGMYAQjE5jABBHACEYwMoEJTBABjGAEIxOaIiz4DdT7TIRqggAAAABJRU5ErkJggg==";
function textImageDataUrl(_code) {
  return "data:image/png;base64," + TINY_CAPTCHA_PNG;
}

// 260x84 checker background with a 48x48 gap and a 48x48 transparent piece PNG.
const SLIDER_BG_PNG =
  "iVBORw0KGgoAAAANSUhEUgAAAQQAAABUCAYAAABk8UlJAAAB+ElEQVR42u3coQ3AIBRFUSbBd4bur9AdoKjKblBUZZMSzP/JEeib8MiRlHacz8rp17109PX14/SLC9HX1weCvr4+EPT19YGgr68PBH19fSDo6+sDQV9fHwj6+vpA0NfXB4K+vj4Q9PX1gaCvrw8EfX19IOjr6wNBX18/CAguVF9f/z1A0NfXB0K2ft321Mf+QDAIEIAABIMAAQhAMAgQgAAEgwABCEAwCBCAAASDAAEIQDAIEIAABIMAAQhAMAgQgAAEFwIEIADBhQABCPpAAAIQ9IEABCDof4PgQnP0s4Ngfz8mGQQIQACCQYAABCAYBAhAAIJBgAAEIBgECEAAgkGAAAQgGAQIQACCQYAABCAYBAhAAIILAQIQgOBCgAAEfSAAAQj6QAACEPSBAAQg6AMBCEDw/mZAcKE+SPFBir4fk4AABH0gAAEI+kAAAhD0gQAEIHh/QAACELw/IAABCN4fEIAABO8PCEAAgvcHBCAAwfsDAhCA4P0BQR8I9geCPhDsDwR9INgfCPpAsD8QDAIE+0cDwYX6IMUHKfp+TAICEPSBoK+vDwR9fX0g6OvrA0FfXx8I+vr6QNDX1weCvr4+EPT19YGgr68PBH19fSDo6+sDQV9fHwj6+vpAMIi+fjQQXKi+vr4fk/T19YGgr68PBH19/R/9AWa4MNgGCeG+AAAAAElFTkSuQmCC";
const SLIDER_PIECE_PNG =
  "iVBORw0KGgoAAAANSUhEUgAAADAAAAAwCAYAAABXAvmHAAAAsElEQVR4nO3SSwqAMAyEYe8qeH9PUF25kL6imaRpZyD7/4NsG8dx3NRL97wbupcE8259JokeDqMR74KQhO3HORakFdt7LgiN8F5IiHhTBCq+hggTD0VYxcMQlvElxLoAj3hVBAEErAzwjJ8CwRcigAAFgBdCLX5KABqR2y+AJQISb4WAxpcAWojSVAEohFl8CyGF1AaL70HkUJLB479ChgrXRrjFvxcyurVQsRzH2e8CAmavgnhvuiIAAAAASUVORK5CYII=";

function wavDataUrl(freq = 520, duration = 0.45, rate = 8000) {
  const samples = Math.floor(rate * duration);
  const buf = Buffer.alloc(44 + samples * 2);
  buf.write("RIFF", 0);
  buf.writeUInt32LE(36 + samples * 2, 4);
  buf.write("WAVE", 8);
  buf.write("fmt ", 12);
  buf.writeUInt32LE(16, 16);
  buf.writeUInt16LE(1, 20);
  buf.writeUInt16LE(1, 22);
  buf.writeUInt32LE(rate, 24);
  buf.writeUInt32LE(rate * 2, 28);
  buf.writeUInt16LE(2, 32);
  buf.writeUInt16LE(16, 34);
  buf.write("data", 36);
  buf.writeUInt32LE(samples * 2, 40);
  for (let i = 0; i < samples; i++) {
    const t = i / rate;
    const env = Math.min(1, i / 400) * Math.min(1, (samples - i) / 400);
    const v = Math.sin(2 * Math.PI * freq * t) * 0.35 * env;
    buf.writeInt16LE(Math.round(v * 32767), 44 + i * 2);
  }
  return "data:audio/wav;base64," + buf.toString("base64");
}

const LOGO_SVG = `<svg xmlns="http://www.w3.org/2000/svg" width="150" height="36" viewBox="0 0 150 36"><rect x="2" y="4" width="28" height="28" rx="9" fill="#0f766e"/><path d="M10 18l4 4 8-9" fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/><text x="38" y="24" font-family="Arial, Helvetica, sans-serif" font-size="17" font-weight="700" fill="#0f766e">Acme Labs</text></svg>`;

function widgetConfig(sitekey) {
  const widget = {
    theme: "auto",
    size: "normal",
    // The legacy widget e2e scenarios exercise inline mode; checkbox mode is
    // covered explicitly by passing verificationMode: "checkbox" in tests.
    verification_mode: "inline",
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
  const challengesCfg = {
    interactive: ["arithmetic", "image", "text"],
    audio_available: true,
    audio_alternative: true,
    pow_difficulty: 10,
  };
  if (sitekey === "pub_logo") {
    widget.logo = `${BASE}/logo.svg`;
    widget.background = "linear-gradient(135deg, #eef2ff 0%, #ffffff 70%)";
    widget.radius = 16;
  }
  if (sitekey === "pub_brandless") {
    widget.branding = false;
    widget.theme = "light";
  }
  if (sitekey === "pub_audio_off") {
    challengesCfg.audio_available = false;
    challengesCfg.audio_alternative = false;
  }
  if (sitekey === "pub_hi") {
    widget.locale = "hi";
  }
  return { sitekey, widget, challenges: challengesCfg };
}

function makeChallenge(sitekey, body) {
  seq++;
  const id = "chl_" + seq + "_" + crypto.randomBytes(3).toString("hex");
  const session = "ses_" + id;
  const preferred = body.preferred_type;
  let type = "arithmetic";
  if (preferred === "audio") type = "audio";
  else if (sitekey === "pub_image") type = "image";
  else if (sitekey === "pub_odd") type = "image";
  else if (sitekey === "pub_pairs") type = "image";
  else if (sitekey === "pub_text") type = "text";
  else if (sitekey === "pub_audio") type = "audio";
  else if (sitekey === "pub_pow") type = "pow";
  else if (
    sitekey === "pub_cognitive" ||
    sitekey === "pub_cognitive_rotate" ||
    sitekey === "pub_cognitive_chain" ||
    sitekey === "pub_cognitive_order" ||
    sitekey === "pub_cognitive_count" ||
    sitekey === "pub_cognitive_choose" ||
    sitekey === "pub_cognitive_slider" ||
    sitekey === "pub_cognitive_sequence" ||
    sitekey === "pub_cognitive_sequence_mixed" ||
    sitekey === "pub_cognitive_mixed"
  ) {
    type = "cognitive";
  }
  else if (sitekey === "pub_expired") type = "arithmetic";
  else if (sitekey === "pub_verify_ratelimit") type = "arithmetic";

  // Expire only the initial challenge so "Try again" produces a usable prompt.
  // Give the initial challenge long enough for CI assertions to observe the
  // prompt before it expires; retries ("Try again") get a normal lifetime.
  const expiresIn = sitekey === "pub_expired" ? (body.session ? 120 : 3) : 120;
  const expiresAt = nowSec() + expiresIn;
  const maxAttempts = 3;
  const record = {
    id,
    sitekey,
    type,
    session,
    expiresAt,
    expiresIn,
    maxAttempts,
    attemptsLeft: maxAttempts,
    expected: null,
    payload: {},
    state: "issued",
  };

  if (type === "arithmetic") {
    record.expected = "75";
    record.payload = { expression: "47 + 28" };
  } else if (type === "text") {
    record.expected = "k7m2";
    record.payload = { image: textImageDataUrl("K7M2"), width: 260, height: 84, prompt: "Enter the characters shown" };
  } else if (type === "audio") {
    record.expected = "4821";
    record.payload = { audio: wavDataUrl(), language: "en", length: 4, prompt: "Listen and enter the digits" };
  } else if (type === "image") {
    const mode = sitekey === "pub_odd" ? "odd_one_out" : sitekey === "pub_pairs" ? "pairs" : "select_category";
    const tiles = Array.from({ length: 9 }, (_, i) => ({ id: "t" + i, image: `/api/v1/assets/tile_${i}/image` }));
    record.expected = mode === "odd_one_out" ? ["t4"] : mode === "pairs" ? ["t1", "t6"] : ["t0", "t2", "t5"];
    record.payload = { mode, category: mode === "select_category" ? "animals" : undefined, prompt: "Select the images", columns: 3, tiles };
  } else if (type === "pow") {
    const powSession = "pow_" + id;
    const challenge = crypto.randomBytes(16).toString("base64url");
    const salt = crypto.randomBytes(16).toString("base64url");
    record.expected = "pow";
    record.payload = {
      algorithm: "argon2id-memory-bound-v1",
      challenge,
      difficulty: 10,
      expires_at: expiresAt,
      session: powSession,
      salt,
      m_kib: 64,
      time: 1,
      threads: 1,
    };
  } else if (type === "cognitive") {
    const image = "data:image/png;base64," + TINY_CAPTCHA_PNG;
    if (sitekey === "pub_cognitive_rotate") {
      record.payload = {
        steps: [
          {
            family: "rotate_match",
            kind: "rotate",
            prompt: "Rotate the image to match the reference",
            reference: image,
            image,
            width: 260,
            height: 84,
          },
        ],
      };
      record.expected = { steps: [{ kind: "rotate", angle: 90, tol: 2 }] };
    } else if (sitekey === "pub_cognitive_order") {
      record.payload = {
        steps: [{ family: "click_order", kind: "order", prompt: "Click the targets in order", image, width: 260, height: 84 }],
      };
      record.expected = { steps: [{ kind: "order" }] };
    } else if (sitekey === "pub_cognitive_count") {
      record.payload = {
        steps: [{ family: "dot_count", kind: "count", prompt: "Count the dots", image, width: 260, height: 84 }],
      };
      record.expected = { steps: [{ kind: "count", count: 4 }] };
    } else if (sitekey === "pub_cognitive_choose") {
      record.payload = {
        steps: [
          {
            family: "block_fit",
            kind: "choose",
            prompt: "Select the piece that fits",
            image,
            width: 260,
            height: 84,
            options: [image, image, image, image],
          },
        ],
      };
      record.expected = { steps: [{ kind: "choose", choice: 2 }] };
    } else if (sitekey === "pub_cognitive_slider") {
      record.payload = {
        steps: [
          {
            family: "slider_fit",
            kind: "slider",
            prompt: "Slide the puzzle piece into the matching gap",
            image: "data:image/png;base64," + SLIDER_BG_PNG,
            piece: "data:image/png;base64," + SLIDER_PIECE_PNG,
            width: 260,
            height: 84,
            piece_width: 48,
            piece_height: 48,
          },
        ],
      };
      record.expected = { steps: [{ kind: "slider" }] };
    } else if (sitekey === "pub_cognitive_sequence") {
      record.payload = {
        steps: [
          {
            family: "sequence_recall",
            kind: "sequence",
            prompt: "Watch 3 tiles light up in order, then click them in the same order.",
            image: SEQUENCE_GIF_DATA_URL,
            width: 420,
            height: 300,
            grid_rows: 3,
            grid_cols: 3,
            sequence_length: 3,
            duration_ms: 700,
          },
        ],
      };
      record.expected = { steps: [{ kind: "sequence", sequence: [4, 0, 8] }] };
    } else if (sitekey === "pub_cognitive_sequence_mixed") {
      record.payload = {
        steps: [
          {
            family: "sequence_recall",
            kind: "sequence",
            prompt: "Watch 3 tiles light up in order, then click them in the same order.",
            image: SEQUENCE_GIF_DATA_URL,
            width: 420,
            height: 300,
            grid_rows: 3,
            grid_cols: 3,
            sequence_length: 3,
            duration_ms: 700,
          },
          { family: "dot_count", kind: "count", prompt: "Count the dots", image, width: 260, height: 84 },
        ],
      };
      record.expected = { steps: [{ kind: "sequence", sequence: [4, 0, 8] }, { kind: "count", count: 4 }] };
    } else if (sitekey === "pub_cognitive_mixed") {
      record.payload = {
        steps: [
          { family: "click_order", kind: "order", prompt: "Click the targets in order", image, width: 260, height: 84 },
          { family: "dot_count", kind: "count", prompt: "Count the dots", image, width: 260, height: 84 },
          {
            family: "block_fit",
            kind: "choose",
            prompt: "Select the piece that fits",
            image,
            width: 260,
            height: 84,
            options: [image, image, image, image],
          },
        ],
      };
      record.expected = { steps: [{ kind: "order" }, { kind: "count", count: 4 }, { kind: "choose", choice: 2 }] };
    } else if (sitekey === "pub_cognitive_chain") {
      record.payload = {
        steps: [
          { family: "path_trace", kind: "point", prompt: "Trace the path", image, width: 260, height: 84 },
          { family: "rotate_match", kind: "rotate", prompt: "Rotate to match", reference: image, image, width: 260, height: 84 },
        ],
      };
      record.expected = {
        steps: [
          { kind: "points", points: [[0.5, 0.5]], tol: 0.06 },
          { kind: "rotate", angle: 90, tol: 2 },
        ],
      };
    } else {
      record.payload = {
        steps: [{ family: "hidden_clicks", kind: "points", prompt: "Click the hidden targets", image, width: 260, height: 84 }],
      };
      record.expected = { steps: [{ kind: "points", points: [[0.25, 0.5], [0.7, 0.4]], tol: 0.06 }] };
    }
  }
  record.expires_at = expiresAt;
  challenges.set(id, record);
  return {
    status: "challenge",
    session,
    challenge: {
      id,
      type,
      expires_at: expiresAt,
      expires_in: expiresIn,
      max_attempts: maxAttempts,
      payload: record.payload,
    },
  };
}

function checkPow(record, answer) {
  const s = String(answer ?? "").trim();
  if (!/^\d+$/.test(s)) return false;
  const p = record.payload;
  const expected = pqAnswer({
    password: `verity-pow-v3:${p.challenge}:${p.session}:${p.expires_at}`,
    salt: p.salt,
    m_kib: p.m_kib,
    time: p.time,
    threads: p.threads,
  });
  return s === expected;
}

function checkCogStep(expected, actual) {
  if (!expected || !actual || typeof actual !== "object") return false;
  if (expected.kind === "points") {
    if (!Array.isArray(actual.points) || actual.points.length !== expected.points.length) return false;
    if (!actual.points.every((p) => Array.isArray(p) && p.length === 2 && p.every((v) => typeof v === "number" && isFinite(v) && v >= 0 && v <= 1))) return false;
    const used = new Set();
    for (const ep of expected.points) {
      const i = actual.points.findIndex((p, idx) => !used.has(idx) && Math.hypot(p[0] - ep[0], p[1] - ep[1]) <= expected.tol);
      if (i < 0) return false;
      used.add(i);
    }
    return true;
  }
  if (expected.kind === "order") {
    if (!Array.isArray(actual.points) || actual.points.length < 1 || actual.points.length > 10) return false;
    return actual.points.every((p) => Array.isArray(p) && p.length === 2 && p.every((v) => typeof v === "number" && isFinite(v) && v >= 0 && v <= 1));
  }
  if (expected.kind === "count") {
    return typeof actual.count === "number" && Number.isInteger(actual.count) && actual.count >= 0 && (expected.count === undefined || actual.count === expected.count);
  }
  if (expected.kind === "choose") {
    return typeof actual.choice === "number" && Number.isInteger(actual.choice) && actual.choice >= 0 && (expected.choice === undefined || actual.choice === expected.choice);
  }
  if (expected.kind === "rotate") {
    return typeof actual.angle === "number" && isFinite(actual.angle) && Math.abs(actual.angle - expected.angle) <= expected.tol;
  }
  if (expected.kind === "slider") {
    return (
      typeof actual.x === "number" &&
      isFinite(actual.x) &&
      actual.x >= 0 &&
      actual.x <= 1 &&
      (expected.x === undefined || Math.abs(actual.x - expected.x) <= (expected.tol || 0.05))
    );
  }
  if (expected.kind === "sequence") {
    return (
      Array.isArray(actual.sequence) &&
      actual.sequence.length === expected.sequence.length &&
      actual.sequence.every((v, i) => Number.isInteger(v) && v === expected.sequence[i])
    );
  }
  return false;
}

function checkCognitive(record, answer) {
  const exp = record.expected;
  if (!answer || typeof answer !== "object" || !Array.isArray(answer.steps) || answer.steps.length !== exp.steps.length) return false;
  return exp.steps.every((s, i) => checkCogStep(s, answer.steps[i]));
}

async function handleVerify(req, res, id) {
  const record = challenges.get(id);
  if (!record) return json(res, 404, { error: { code: "not_found", message: "challenge not found" } });
  let body;
  try {
    body = await readBody(req);
  } catch {
    return json(res, 400, { error: { code: "invalid_request", message: "bad json" } });
  }
  const session = req.headers["x-verity-session"] || body.session || "";
  if (record.sitekey === "pub_verify_ratelimit") {
    return json(res, 429, { error: { code: "rate_limited", message: "Too many attempts" } }, { "Retry-After": "1" });
  }
  if (record.state === "exhausted") return json(res, 410, { error: { code: "challenge_exhausted", message: "No attempts left" } });
  if (record.state === "verified") return json(res, 409, { error: { code: "already_verified", message: "Already verified" } });
  if (nowSec() > record.expiresAt) {
    record.state = "expired";
    return json(res, 410, { error: { code: "challenge_expired", message: "Challenge expired" } });
  }
  if (!session || session !== record.session) {
    return json(res, 403, { error: { code: "session_mismatch", message: "Session mismatch" } });
  }
  const answer = body.answer;
  let ok = false;
  if (record.type === "arithmetic" || record.type === "text" || record.type === "audio") {
    ok = String(answer ?? "").trim().toLowerCase() === String(record.expected).trim().toLowerCase();
  } else if (record.type === "image") {
    ok =
      Array.isArray(answer) &&
      answer.length === record.expected.length &&
      answer
        .slice()
        .sort()
        .every((v, i) => v === record.expected.slice().sort()[i]);
  } else if (record.type === "pow") {
    ok = checkPow(record, answer);
  } else if (record.type === "cognitive") {
    ok = checkCognitive(record, answer);
  }
  if (!ok) {
    record.attemptsLeft -= 1;
    if (record.attemptsLeft <= 0) {
      // report failed with attempts_left 0 (client transitions to exhausted)
      record.state = "exhausted";
      return json(res, 200, { status: "failed", attempts_left: 0 });
    }
    return json(res, 200, { status: "failed", attempts_left: record.attemptsLeft });
  }
  record.state = "verified";
  record.token = "vfy_" + crypto.randomBytes(8).toString("hex");
  record.tokenExpiresAt = nowSec() + 120;
  return json(res, 200, { status: "verified", token: record.token, expires_at: record.tokenExpiresAt, expires_in: 120 });
}

const HARNESS = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Verity widget harness</title>
<style>
  :root { color-scheme: light dark; }
  body { margin: 0; padding: 24px; background: #f1f5f9; font-family: system-ui, sans-serif; }
  @media (max-width: 380px) { body { padding: 8px; } }
  @media (prefers-color-scheme: dark) { body { background: #020617; } }
  .harness { display: flex; flex-wrap: wrap; gap: 24px; align-items: flex-start; }
</style>
</head>
<body>
<div class="harness"><div id="captcha"></div><div id="captcha2"></div></div>
<script src="/widget.js"></script>
</body>
</html>`;

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, BASE);
    const p = url.pathname;

    if (p === "/healthz") return send(res, 200, "text/plain", "ok");
    if (p === "/harness") return send(res, 200, "text/html; charset=utf-8", HARNESS);
    if (p === "/widget.js") return send(res, 200, "application/javascript; charset=utf-8", readFileSync(path.join(WIDGET_DIR, "widget.js")));
    if (p === "/widget.css") return send(res, 200, "text/css; charset=utf-8", readFileSync(path.join(WIDGET_DIR, "widget.css")));
    if (p === "/widget-pq.wasm" || /^\/v\/[a-z0-9]+\/widget-pq\.wasm$/.test(p)) {
      return send(res, 200, "application/wasm", readFileSync(path.join(WIDGET_DIR, "widget-pq.wasm")));
    }
    if (p === "/logo.svg") return send(res, 200, "image/svg+xml", LOGO_SVG);

    const assetMatch = p.match(/^\/api\/v1\/assets\/([^/]+)\/image$/);
    if (assetMatch && req.method === "GET") {
      const m = assetMatch[1].match(/(\d+)$/);
      const i = m ? Number(m[1]) : 0;
      return send(res, 200, "image/svg+xml", svgTile("tile", i));
    }

    const configMatch = p.match(/^\/api\/v1\/sites\/([^/]+)\/config$/);
    if (configMatch && req.method === "GET") {
      return json(res, 200, widgetConfig(decodeURIComponent(configMatch[1])));
    }

    if (p === "/api/v1/challenges" && req.method === "POST") {
      let body;
      try {
        body = await readBody(req);
      } catch {
        return json(res, 400, { error: { code: "invalid_request", message: "bad json" } });
      }
      const sitekey = String(body.sitekey || "");
      if (sitekey === "pub_ratelimit" || (sitekey === "pub_ratelimit_once" && limitedOnce++ === 0)) {
        seq++;
        return json(res, 429, { error: { code: "rate_limited", message: "Too many requests" } }, { "Retry-After": "2" });
      }
      if (sitekey === "pub_risk") {
        seq++;
        return json(res, 429, { error: { code: "risk_blocked", message: "Risk too high" } }, { "Retry-After": "120" });
      }
      if (sitekey === "pub_passive") {
        seq++;
        return json(res, 200, { status: "verified", session: "ses_passive_" + seq, token: "vfy_passive_" + seq, expires_at: nowSec() + 120, expires_in: 120 });
      }
      if (sitekey === "pub_ticket") {
        const ticketStr = typeof body.ticket === "string" ? body.ticket : "";
        if (!ticketStr) {
          seq++;
          const record = {
            algorithm: "argon2id-memory-bound-v1",
            difficulty: 8,
            expires_at: nowSec() + 120,
            salt: crypto.randomBytes(16).toString("base64url"),
            m_kib: 64,
            time: 1,
            threads: 1,
          };
          const ticket = "tkt_" + crypto.randomBytes(8).toString("hex");
          const clientId = body.client_id || "vcid_" + crypto.randomBytes(4).toString("hex");
          tickets.set(ticket, { meta: record, clientId });
          return json(res, 403, {
            error: { code: "ticket_required", message: "Verification ticket required" },
            ticket: { ticket, ...record },
            client_id: clientId,
          });
        }
        const stored = tickets.get(ticketStr);
        if (!stored) {
          return json(res, 403, { error: { code: "ticket_invalid", message: "Ticket unknown" }, client_id: body.client_id });
        }
        const expected = ticketNonce(stored.meta, ticketStr);
        if (String(body.ticket_nonce || "") !== expected) {
          tickets.delete(ticketStr);
          return json(res, 403, { error: { code: "ticket_invalid", message: "Invalid ticket nonce" }, client_id: stored.clientId });
        }
        tickets.delete(ticketStr);
        body.client_id = body.client_id || stored.clientId;
      }
      return json(res, 200, makeChallenge(sitekey, body));
    }

    const verifyMatch = p.match(/^\/api\/v1\/challenges\/([^/]+)\/verify$/);
    if (verifyMatch && req.method === "POST") {
      return await handleVerify(req, res, decodeURIComponent(verifyMatch[1]));
    }

    json(res, 404, { error: { code: "not_found", message: "Not found: " + p } });
  } catch (e) {
    json(res, 500, { error: { code: "internal_error", message: String(e && e.message ? e.message : e) } });
  }
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`Verity mock server listening on ${BASE}`);
});
