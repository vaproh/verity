#!/usr/bin/env node
// Verity attack lab — bounded, opt-in cost-to-abuse probes against a Verity
// target you own or are explicitly authorized to test.
//
// Node 20+ (uses global fetch). No npm dependencies are required. The optional
// Playwright probe reuses an existing `playwright-core` install if one is found
// (repo root node_modules, a sibling main checkout, or --playwright-module).
//
// Probes are sequential and bounded by --max-attempts (default 10); there is no
// concurrency and the script refuses budgets above 50.

import { execFile } from "node:child_process";
import { access, constants, readdir, writeFile } from "node:fs/promises";
import os from "node:os";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);
const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const VERSION = "1.0.0";
const BACKENDS = ["direct", "lightpanda", "moli", "playwright"];
const MAX_ATTEMPTS_CAP = 50;
const MAX_DELAY_MS = 60_000;
const CHALLENGE_TEXT_RE = /\b(checking your browser|solve the challenge|verify(?:ing)? your browser|verification (?:required|temporarily unavailable)|ticket required|challenge required)\b/i;

export function usage() {
  return `Verity attack lab ${VERSION} — cost-to-abuse probes for an authorized Verity target

Usage:
  node scripts/attack-lab/run.mjs --url <verity-url> --sitekey <pub_...> [options]

Required for a live run:
  --url <url>              Verity base URL, e.g. http://localhost:8080
  --sitekey <key>          Public sitekey the probes request challenges for

Options:
  --backends <list>        Comma list of direct, lightpanda, moli, playwright, or "all" (default: direct)
  --max-attempts <n>       Total attempt budget across all backends, 1..${MAX_ATTEMPTS_CAP} (default: 10)
  --delay-ms <n>           Pause between attempts, 0..${MAX_DELAY_MS} (default: 250)
  --timeout-ms <n>         Per-attempt timeout, 500..120000 (default: 15000)
  --page <url>             Page loaded by browser/markdown backends (default: --url)
  --action <action>        Action sent with challenge requests (default: default)
  --playwright-module <p>  Path to a playwright-core package directory
  --playwright-executable <p> Chromium/Chrome binary for the playwright backend
  --user-agent <ua>        User-Agent for the direct backend (default: verity-attack-lab/${VERSION})
  --out <file>             Also write the JSON report to this file
  --json                   Print JSON instead of the markdown table
  --dry-run                Show the plan and backend availability; make no network requests
  --help                   Show this help

Outcomes per attempt (POST /api/v1/challenges):
  success            HTTP 2xx with status "verified" and a token
  ticket challenge   status "challenge", "ticket_required", "challenge_required", HTTP 428,
                     or an X-Verity-Ticket-Required response header
  blocked            any other non-2xx response (403, 429, 5xx, ...)
  other              unrecognised 2xx bodies and network/timeout errors

Examples:
  node scripts/attack-lab/run.mjs --url http://localhost:8080 --sitekey pub_... --dry-run
  node scripts/attack-lab/run.mjs --url http://localhost:8080 --sitekey pub_... --max-attempts 10
`;
}

function parseIntFlag(name, raw, min, max) {
  if (!/^\d+$/.test(String(raw))) throw new Error(`${name} must be an integer, got ${JSON.stringify(raw)}`);
  const n = Number(raw);
  if (n < min || n > max) throw new Error(`${name} must be between ${min} and ${max}, got ${n}`);
  return n;
}

export function parseArgs(argv) {
  const cfg = {
    url: "",
    sitekey: "",
    page: "",
    backends: "direct",
    maxAttempts: 10,
    delayMs: 250,
    timeoutMs: 15000,
    action: "default",
    out: "",
    playwrightModule: "",
    playwrightExecutable: "",
    userAgent: "",
    json: false,
    dryRun: false,
    help: false,
  };
  const valueFlags = {
    "--url": "url",
    "--sitekey": "sitekey",
    "--page": "page",
    "--backends": "backends",
    "--action": "action",
    "--out": "out",
    "--playwright-module": "playwrightModule",
    "--playwright-executable": "playwrightExecutable",
    "--user-agent": "userAgent",
  };
  const intFlags = {
    "--max-attempts": ["maxAttempts", 1, MAX_ATTEMPTS_CAP],
    "--delay-ms": ["delayMs", 0, MAX_DELAY_MS],
    "--timeout-ms": ["timeoutMs", 500, 120_000],
  };
  const boolFlags = { "--json": "json", "--dry-run": "dryRun", "--help": "help", "-h": "help" };

  for (let i = 0; i < argv.length; i++) {
    let arg = argv[i];
    let value;
    const eq = arg.indexOf("=");
    if (arg.startsWith("--") && eq > 0) {
      value = arg.slice(eq + 1);
      arg = arg.slice(0, eq);
    }
    if (boolFlags[arg]) {
      if (value !== undefined) throw new Error(`${arg} does not take a value`);
      cfg[boolFlags[arg]] = true;
      continue;
    }
    const takeValue = () => {
      if (value !== undefined) return value;
      if (i + 1 >= argv.length) throw new Error(`${arg} needs a value`);
      return argv[++i];
    };
    if (valueFlags[arg]) {
      cfg[valueFlags[arg]] = takeValue();
    } else if (intFlags[arg]) {
      const [field, min, max] = intFlags[arg];
      cfg[field] = parseIntFlag(arg, takeValue(), min, max);
    } else {
      throw new Error(`unknown argument ${JSON.stringify(argv[i])} (try --help)`);
    }
  }
  return cfg;
}

export function parseBackends(spec) {
  const names = String(spec || "direct")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  const out = [];
  for (const name of names) {
    if (name === "all") {
      for (const b of BACKENDS) if (!out.includes(b)) out.push(b);
    } else if (BACKENDS.includes(name)) {
      if (!out.includes(name)) out.push(name);
    } else {
      throw new Error(`unknown backend ${JSON.stringify(name)} (choose from ${BACKENDS.join(", ")}, all)`);
    }
  }
  if (out.length === 0) throw new Error("--backends needs at least one backend");
  return out;
}

function checkHTTPURL(flag, raw) {
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`${flag} must be an absolute http(s) URL, got ${JSON.stringify(raw)}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`${flag} must be an absolute http(s) URL, got ${JSON.stringify(raw)}`);
  }
  return parsed.toString().replace(/\/+$/, "");
}

// Validates and normalises cfg in place. Dry runs need no URL or sitekey.
export function validateConfig(cfg) {
  cfg.backendNames = parseBackends(cfg.backends);
  cfg.url = cfg.url ? checkHTTPURL("--url", cfg.url.trim()) : "";
  cfg.sitekey = String(cfg.sitekey || "").trim();
  cfg.page = cfg.page ? checkHTTPURL("--page", cfg.page.trim()) : "";
  cfg.userAgent = String(cfg.userAgent || "").trim();
  if (cfg.userAgent && !/^[\x20-\x7e]{1,512}$/.test(cfg.userAgent)) {
    throw new Error("--user-agent must be 1..512 printable ASCII characters");
  }
  if (!cfg.dryRun) {
    if (!cfg.url) throw new Error("--url is required");
    if (!cfg.sitekey) throw new Error("--sitekey is required");
  }
  if (!cfg.action || !/^[A-Za-z0-9_.:-]{1,64}$/.test(cfg.action)) {
    throw new Error("--action must match [A-Za-z0-9_.:-]{1,64}");
  }
  return cfg;
}

/* ----------------------------------------------------------- body helpers */

export function errorCodeOf(body) {
  if (!body || typeof body !== "object") return "";
  if (typeof body.error === "string") return body.error;
  if (body.error && typeof body.error === "object" && typeof body.error.code === "string") return body.error.code;
  if (typeof body.code === "string") return body.code;
  return "";
}

export function classifyResponse(status, headers, bodyText) {
  let body = null;
  if (bodyText && String(bodyText).trim() !== "") {
    try {
      body = JSON.parse(bodyText);
    } catch {
      body = null;
    }
  }
  const header = (name) => {
    if (!headers) return "";
    if (typeof headers.get === "function") return headers.get(name) || "";
    return headers[name] ?? headers[name.toLowerCase()] ?? "";
  };
  const code = errorCodeOf(body);
  const st = body && typeof body.status === "string" ? body.status : "";
  const ticketHeader = String(header("x-verity-ticket-required") || "").trim().toLowerCase();

  if (ticketHeader && ticketHeader !== "0" && ticketHeader !== "false") return "ticket_required";
  if (body && body.ticket_required === true) return "ticket_required";
  if (code === "ticket_required" || code === "challenge_required" || st === "ticket_required" || status === 428) {
    return "ticket_required";
  }
  if (status >= 200 && status < 300) {
    if (st === "verified" && body && typeof body.token === "string" && body.token !== "") return "verified";
    if (st === "challenge" || (body && body.challenge)) return "challenge";
    return "unknown";
  }
  return "blocked";
}

function detailFor(outcome, status, bodyText) {
  let body = null;
  try {
    body = bodyText ? JSON.parse(bodyText) : null;
  } catch {
    body = null;
  }
  if (outcome === "verified") return "token issued";
  const code = errorCodeOf(body);
  if (code) return code;
  if (body && typeof body.status === "string") return body.status;
  return `HTTP ${status}`;
}

export function classifyProbe(status, headers, bodyText, startedAt = performance.now()) {
  const outcome = classifyResponse(status, headers, bodyText);
  return {
    outcome,
    status,
    elapsedMs: Math.max(0, Math.round(performance.now() - startedAt)),
    detail: detailFor(outcome, status, bodyText),
  };
}

export function challengeBody(cfg) {
  const body = { sitekey: cfg.sitekey };
  if (cfg.action) body.action = cfg.action;
  const pageUrl = cfg.page || cfg.url;
  if (pageUrl) {
    try {
      body.hostname = new URL(pageUrl).hostname;
    } catch {
      // Leave hostname out; the server falls back to its own default.
    }
  }
  return body;
}

/* -------------------------------------------------------------- backends */

async function isExecutable(p) {
  try {
    await access(p, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export async function findOnPath(bin, pathEnv = process.env.PATH || "") {
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    const full = path.join(dir, bin);
    if (await isExecutable(full)) return full;
  }
  return null;
}

// Finds an existing playwright-core install: explicit flag, PLAYWRIGHT_CORE_PATH,
// node_modules next to this script or any ancestor (covers the repo root), and a
// sibling "verity" main checkout for git worktrees.
export async function findPlaywrightCore(explicit = "", scriptDir = SCRIPT_DIR) {
  if (explicit) {
    try {
      await access(path.join(explicit, "package.json"), constants.R_OK);
      return path.resolve(explicit);
    } catch {
      return path.resolve(explicit);
    }
  }
  const candidates = [];
  if (process.env.PLAYWRIGHT_CORE_PATH) candidates.push(path.resolve(process.env.PLAYWRIGHT_CORE_PATH));
  let dir = scriptDir;
  for (let i = 0; i < 6; i++) {
    candidates.push(path.join(dir, "node_modules", "playwright-core"));
    candidates.push(path.join(dir, "verity", "node_modules", "playwright-core"));
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  for (const candidate of candidates) {
    try {
      await access(path.join(candidate, "package.json"), constants.R_OK);
      return candidate;
    } catch {
      // try the next candidate
    }
  }
  return null;
}

// Looks for a Chromium build already present in a Playwright browser cache
// (PLAYWRIGHT_BROWSERS_PATH or ~/.cache/ms-playwright), newest revision first.
export async function findChromiumExecutable(cacheDir = "") {
  const roots = [];
  if (cacheDir) roots.push(cacheDir);
  else {
    if (process.env.PLAYWRIGHT_BROWSERS_PATH) roots.push(process.env.PLAYWRIGHT_BROWSERS_PATH);
    roots.push(path.join(os.homedir(), ".cache", "ms-playwright"));
  }
  const rels = [
    ["chrome-linux64", "chrome"],
    ["chrome-linux", "chrome"],
    ["chrome-headless-shell-linux64", "chrome-headless-shell"],
    ["chrome-headless-shell-linux", "chrome-headless-shell"],
  ];
  for (const root of roots) {
    let entries;
    try {
      entries = await readdir(root);
    } catch {
      continue;
    }
    const rev = (name) => Number((name.match(/-(\d+)$/) || [])[1] || 0);
    entries.sort((a, b) => rev(b) - rev(a));
    for (const name of entries) {
      if (!/^(chromium|chromium_headless_shell)-\d+$/.test(name)) continue;
      for (const rel of rels) {
        const full = path.join(root, name, ...rel);
        if (await isExecutable(full)) return full;
      }
    }
  }
  return null;
}

async function resolvePlaywrightExecutable(cfg) {
  const explicit = cfg.playwrightExecutable || process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE || "";
  if (explicit) return explicit;
  return (await findChromiumExecutable()) || "";
}

async function probeDirect(cfg) {
  const started = performance.now();
  try {
    const res = await fetch(`${cfg.url}/api/v1/challenges`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        "user-agent": cfg.userAgent || `verity-attack-lab/${VERSION}`,
      },
      body: JSON.stringify(challengeBody(cfg)),
      signal: AbortSignal.timeout(cfg.timeoutMs),
    });
    const text = await res.text();
    return classifyProbe(res.status, res.headers, text, started);
  } catch (err) {
    const reason = err && (err.name === "TimeoutError" || err.name === "AbortError")
      ? `timeout after ${cfg.timeoutMs} ms`
      : (err && err.message) || String(err);
    return {
      outcome: "error",
      status: 0,
      elapsedMs: Math.max(0, Math.round(performance.now() - started)),
      detail: `direct request failed: ${reason}`.slice(0, 240),
    };
  }
}

async function probeMarkdown(cfg, backend, binPath) {
  const started = performance.now();
  const pageUrl = cfg.page || cfg.url;
  try {
    const { stdout } = await execFileAsync(binPath, ["fetch", "--dump", "markdown", pageUrl], {
      timeout: cfg.timeoutMs,
      maxBuffer: 8 << 20,
    });
    const text = String(stdout || "");
    const challengeVisible = CHALLENGE_TEXT_RE.test(text);
    return {
      outcome: challengeVisible ? "challenge" : "unknown",
      status: 0,
      elapsedMs: Math.max(0, Math.round(performance.now() - started)),
      detail: `markdown ${text.length} chars; ${challengeVisible ? "challenge or verification text present" : "no challenge text found"}`,
      challengeVisible,
      textSample: text.replace(/\s+/g, " ").trim().slice(0, 160),
    };
  } catch (err) {
    const timedOut = err && (err.killed || err.code === "ETIMEDOUT" || err.signal === "SIGTERM");
    const reason = timedOut ? `timeout after ${cfg.timeoutMs} ms` : (err && err.message) || String(err);
    return {
      outcome: "error",
      status: 0,
      elapsedMs: Math.max(0, Math.round(performance.now() - started)),
      detail: `${backend} failed: ${reason}`.slice(0, 240),
    };
  }
}

async function createPlaywrightProbe(cfg, modulePath) {
  const require = createRequire(import.meta.url);
  const mod = require(modulePath);
  const chromium = (mod && mod.chromium) || (mod && mod.default && mod.default.chromium);
  if (!chromium) throw new Error("playwright-core module does not export chromium");
  const launchOpts = { headless: true };
  const executablePath = await resolvePlaywrightExecutable(cfg);
  if (executablePath) launchOpts.executablePath = executablePath;
  const browser = await chromium.launch(launchOpts);
  return {
    async probe() {
      const started = performance.now();
      const page = await browser.newPage();
      try {
        await page.goto(cfg.page || cfg.url, { waitUntil: "domcontentloaded", timeout: cfg.timeoutMs });
        const result = await page.evaluate(async ({ url, body, timeoutMs }) => {
          const ctrl = new AbortController();
          const timer = setTimeout(() => ctrl.abort(), timeoutMs);
          try {
            const res = await fetch(url, {
              method: "POST",
              headers: { "content-type": "application/json", accept: "application/json" },
              body: JSON.stringify(body),
              signal: ctrl.signal,
            });
            return { status: res.status, text: await res.text(), ticketHeader: res.headers.get("x-verity-ticket-required") || "" };
          } finally {
            clearTimeout(timer);
          }
        }, { url: `${cfg.url}/api/v1/challenges`, body: challengeBody(cfg), timeoutMs: cfg.timeoutMs });
        const headers = { get: (name) => (name.toLowerCase() === "x-verity-ticket-required" ? result.ticketHeader : "") };
        const classified = classifyProbe(result.status, headers, result.text, started);
        const visible = await page.evaluate(() => (document.body ? document.body.innerText : "")).catch(() => "");
        classified.challengeVisible = CHALLENGE_TEXT_RE.test(visible);
        classified.detail += classified.challengeVisible ? "; challenge text visible on page" : "; no challenge text on page";
        return classified;
      } catch (err) {
        const reason = err && err.message ? err.message : String(err);
        return {
          outcome: "error",
          status: 0,
          elapsedMs: Math.max(0, Math.round(performance.now() - started)),
          detail: `playwright probe failed: ${reason}`.slice(0, 240),
        };
      } finally {
        await page.close().catch(() => {});
      }
    },
    close: async () => {
      await browser.close().catch(() => {});
    },
  };
}

/* ------------------------------------------------------------ reporting */

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function probeBackend(cfg, name, binPath, attempts) {
  const results = [];
  let playwright = null;
  try {
    if (name === "playwright") playwright = await createPlaywrightProbe(cfg, binPath);
    for (let i = 0; i < attempts; i++) {
      if (i > 0 && cfg.delayMs > 0) await sleep(cfg.delayMs);
      if (name === "direct") results.push(await probeDirect(cfg));
      else if (name === "lightpanda" || name === "moli") results.push(await probeMarkdown(cfg, name, binPath));
      else results.push(await playwright.probe());
    }
  } finally {
    if (playwright) await playwright.close();
  }
  return results;
}

export function summarizeBackend(backend, results) {
  const outcomes = { verified: 0, challenge: 0, ticket_required: 0, blocked: 0, unknown: 0, error: 0 };
  let elapsed = 0;
  for (const r of results) {
    outcomes[r.outcome] = (outcomes[r.outcome] || 0) + 1;
    elapsed += r.elapsedMs || 0;
  }
  const details = new Map();
  for (const r of results) details.set(r.detail, (details.get(r.detail) || 0) + 1);
  const topDetail = [...details.entries()].sort((a, b) => b[1] - a[1])[0];
  return {
    backend,
    status: "ok",
    attempts: results.length,
    successes: outcomes.verified,
    blocked: outcomes.blocked,
    ticket_challenges: outcomes.ticket_required + outcomes.challenge,
    other: outcomes.unknown + outcomes.error,
    errors: outcomes.error,
    elapsed_ms: Math.round(elapsed),
    avg_ms: results.length > 0 ? Math.round(elapsed / results.length) : 0,
    outcomes,
    notes: topDetail ? `${topDetail[0]}${topDetail[1] > 1 ? ` (x${topDetail[1]})` : ""}` : "",
    samples: results.slice(0, 5),
  };
}

export function escapeCell(value) {
  const s = String(value ?? "").replace(/\r?\n/g, " ").replace(/\|/g, "\\|").trim();
  return s.length > 160 ? s.slice(0, 157) + "..." : s;
}

export function renderMarkdown(report) {
  const lines = [];
  lines.push("# Verity attack lab report", "");
  lines.push(`- Target: ${report.target ? "`" + report.target + "`" : "(not set)"}`);
  lines.push(`- Sitekey: ${report.sitekey ? "`" + report.sitekey + "`" : "(not set)"}`);
  lines.push(`- Action: \`${report.action}\``);
  lines.push(`- Mode: ${report.dry_run ? "dry run (no network requests)" : "live"}`);
  lines.push(`- Generated: ${report.generated_at}`);
  lines.push(`- Attempt budget: ${report.max_attempts} total, sequential, ${report.delay_ms} ms spacing, ${report.timeout_ms} ms timeout`);
  if (report.caveats && report.caveats.length > 0) {
    for (const c of report.caveats) lines.push(`- Note: ${c}`);
  }
  lines.push("");
  lines.push("| Backend | Status | Attempts | Successes | Blocked | Ticket challenges | Other | Elapsed (ms) | Avg (ms) | Notes |");
  lines.push("|---|---|---:|---:|---:|---:|---:|---:|---:|---|");
  for (const b of report.backends) {
    lines.push(
      `| ${escapeCell(b.backend)} | ${b.status} | ${b.attempts ?? 0} | ${b.successes ?? 0} | ${b.blocked ?? 0} | ${b.ticket_challenges ?? 0} | ${b.other ?? 0} | ${b.elapsed_ms ?? 0} | ${b.avg_ms ?? 0} | ${escapeCell(b.reason || b.notes || "")} |`,
    );
  }
  lines.push("");
  lines.push("Column meanings: **Successes** = attempts answered with a verification token; **Ticket challenges** = attempts answered with a challenge, `ticket_required` / `challenge_required`, or HTTP 428; **Blocked** = other non-2xx refusals (403, 429, 5xx); **Other** = unrecognised 2xx bodies and network or timeout errors.");
  if (report.dry_run) {
    lines.push("", "Dry run only: availability was checked locally and no network requests were made. Attempts shows the planned budget.");
  }
  return lines.join("\n") + "\n";
}

// Round-robin allocation of the total budget across usable backends, so the
// sum of planned attempts never exceeds cfg.maxAttempts.
export function allocateAttempts(backendNames, availableNames, maxAttempts) {
  const usable = backendNames.filter((n) => availableNames.includes(n));
  const alloc = new Map(backendNames.map((n) => [n, 0]));
  if (usable.length === 0) return alloc;
  for (let i = 0; i < maxAttempts; i++) {
    const name = usable[i % usable.length];
    alloc.set(name, alloc.get(name) + 1);
  }
  return alloc;
}

export async function runLab(cfg) {
  validateConfig(cfg);
  const backendNames = cfg.backendNames;
  const availability = [];
  for (const name of backendNames) {
    if (name === "direct") {
      availability.push({ name, available: true, resolved: "", detail: "built-in fetch" });
    } else if (name === "lightpanda" || name === "moli") {
      const bin = await findOnPath(name);
      availability.push({
        name,
        available: Boolean(bin),
        resolved: bin || "",
        detail: bin ? bin : `binary "${name}" not found on PATH`,
      });
    } else {
      const mod = await findPlaywrightCore(cfg.playwrightModule);
      const executable = mod ? await resolvePlaywrightExecutable(cfg) : "";
      availability.push({
        name,
        available: Boolean(mod),
        resolved: mod || "",
        executable,
        detail: mod
          ? `${mod}${executable ? ` (chromium: ${executable})` : " (using bundled chromium)"}`
          : "playwright-core not found (run npm ci at the repo root or pass --playwright-module)",
      });
    }
  }
  const alloc = allocateAttempts(backendNames, availability.filter((a) => a.available).map((a) => a.name), cfg.maxAttempts);

  const report = {
    tool: "verity-attack-lab",
    version: VERSION,
    generated_at: new Date().toISOString(),
    dry_run: Boolean(cfg.dryRun),
    target: cfg.url || null,
    sitekey: cfg.sitekey || null,
    page: cfg.page || cfg.url || null,
    action: cfg.action || "default",
    max_attempts: cfg.maxAttempts,
    delay_ms: cfg.delayMs,
    timeout_ms: cfg.timeoutMs,
    caveats: [],
    backends: [],
  };

  for (const a of availability) {
    const planned = alloc.get(a.name) || 0;
    if (!a.available) {
      report.backends.push({ backend: a.name, status: "skipped", attempts: 0, reason: a.detail });
      continue;
    }
    if (planned === 0) {
      report.backends.push({ backend: a.name, status: "skipped", attempts: 0, reason: "no attempt budget left" });
      continue;
    }
    if (cfg.dryRun) {
      report.backends.push({ backend: a.name, status: "planned", attempts: planned, reason: a.detail });
      continue;
    }
    try {
      const results = await probeBackend(cfg, a.name, a.resolved, planned);
      const summary = summarizeBackend(a.name, results);
      if (a.name === "playwright" && results.every((r) => r.outcome === "error")) {
        report.caveats.push("playwright: every attempt errored; check the browser install and --page");
      }
      report.backends.push(summary);
    } catch (err) {
      const reason = err && err.message ? err.message : String(err);
      report.backends.push({
        backend: a.name,
        status: "skipped",
        attempts: 0,
        reason: `${a.name} could not start: ${reason}`.slice(0, 200),
      });
    }
  }

  if (!cfg.dryRun) {
    const ran = report.backends.reduce((n, b) => n + (b.status === "ok" ? b.attempts : 0), 0);
    if (ran === 0) report.caveats.push("no probes ran; see skipped backend reasons");
  }
  return report;
}

export async function main(argv = process.argv.slice(2), stdout = process.stdout, stderr = process.stderr) {
  let cfg;
  try {
    cfg = parseArgs(argv);
    if (cfg.help) {
      stdout.write(usage());
      return 0;
    }
    validateConfig(cfg);
  } catch (err) {
    stderr.write(`attack-lab: ${err.message}\n`);
    return 2;
  }
  const report = await runLab(cfg);
  if (cfg.out) await writeFile(cfg.out, JSON.stringify(report, null, 2) + "\n");
  if (cfg.json) stdout.write(JSON.stringify(report, null, 2) + "\n");
  else stdout.write(renderMarkdown(report));
  return 0;
}

const invokedPath = process.argv[1] ? path.resolve(process.argv[1]) : "";
if (invokedPath && invokedPath === fileURLToPath(import.meta.url)) {
  main().then(
    (code) => { if (code !== 0) process.exitCode = code; },
    (err) => { console.error(`attack-lab: ${err.message}`); process.exitCode = 1; },
  );
}
