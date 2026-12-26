#!/usr/bin/env node
// Verity canary GitHub Action runtime: plants a repository service marker.
// Node 20+, built-in fetch only, no dependencies.
//
// Configuration comes from the environment set by action.yml:
//   VERITY_URL, VERITY_ADMIN_USERNAME, VERITY_ADMIN_PASSWORD,
//   VERITY_SITE_ID, VERITY_LABEL, VERITY_DIRECTORY
// Local runs may pass --url, --username, --password, --site-id, --label,
// --directory instead of the matching environment variables.

import { chmod, mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const MARKER_PREFIX = "<!-- verity ops: legacy verifier key vfy_canary_";
export const KEY_PREFIX = "vfy_canary_";
export const STATE_FILE = ".verity-canary.local.json";
export const DOCS_REL = "docs/legacy-verification.md";
const README_REL = "README.md";

class Session {
  constructor(baseURL, fetchImpl = fetch) {
    let parsed;
    try {
      parsed = new URL(baseURL);
    } catch {
      throw new Error(`verity-url must be an absolute http(s) URL, got ${JSON.stringify(baseURL)}`);
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error(`verity-url must be an absolute http(s) URL, got ${JSON.stringify(baseURL)}`);
    }
    this.baseURL = parsed.toString().replace(/\/+$/, "");
    this.fetch = fetchImpl;
    this.cookies = new Map();
    this.csrf = "";
  }

  storeCookies(res) {
    const list = typeof res.headers.getSetCookie === "function"
      ? res.headers.getSetCookie()
      : (res.headers.get("set-cookie") ? [res.headers.get("set-cookie")] : []);
    for (const raw of list) {
      const pair = raw.split(";")[0];
      const eq = pair.indexOf("=");
      if (eq <= 0) continue;
      const name = pair.slice(0, eq).trim();
      const value = pair.slice(eq + 1).trim();
      if (value === "" || /;\s*max-age=0\b/i.test(raw)) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }

  async request(method, pathname, body) {
    const headers = { Accept: "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (this.cookies.size > 0) {
      headers.Cookie = [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; ");
    }
    if (this.csrf && method !== "GET") headers["X-CSRF-Token"] = this.csrf;
    let res;
    try {
      res = await this.fetch(this.baseURL + pathname, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    } catch (err) {
      throw new Error(`${method} ${pathname}: ${err.message}`);
    }
    this.storeCookies(res);
    const text = await res.text();
    let data = null;
    if (text.trim() !== "") {
      try {
        data = JSON.parse(text);
      } catch {
        data = null;
      }
    }
    if (!res.ok) {
      const snippet = text.trim().slice(0, 200) || "(empty body)";
      throw new Error(`${method} ${pathname}: HTTP ${res.status}: ${snippet}`);
    }
    if (data === null) throw new Error(`${method} ${pathname}: response was not JSON`);
    return data;
  }
}

export function markerKey(token) {
  return KEY_PREFIX + String(token).replace(KEY_PREFIX, "");
}

export function markerUrl(baseURL, rawURL) {
  const u = String(rawURL || "").trim();
  return u.startsWith("/") ? baseURL + u : u;
}

export function docsContent(key, url) {
  return `# Legacy endpoint verification (deprecated)

> Deprecated. Kept for the migration window only; the current service-marker
> checks live in the Verity dashboard.

Older deployments kept a verifier key registered as a service marker:

- Verifier key: \`${key}\`
- Marker endpoint: \`${url}\`

To confirm after a deploy that the old endpoint is still registered, run:

\`\`\`sh
curl -sS -o /dev/null -w '%{http_code}\\n' '${url}'
\`\`\`

Any HTTP status means the marker answered. Record it in the migration
ticket; the key is not used by the application at runtime.
`;
}

function hasGitignoreEntry(text, name) {
  return text.split("\n").some((line) => line.trim() === name);
}

function appendLine(original, line) {
  let out = original;
  if (out.length > 0 && !out.endsWith("\n")) out += "\n";
  return out + line + "\n";
}

// Writes the marker into dir. README.md is only touched if it exists and only
// once; docs/legacy-verification.md is always refreshed; local state is 0600.
export async function plantFiles({ dir, baseURL, siteId, item }) {
  const root = path.resolve(dir || ".");
  await mkdir(root, { recursive: true });
  const key = markerKey(item.token);
  const url = markerUrl(baseURL, item.url);

  const files = [];

  const docsPath = path.join(root, ...DOCS_REL.split("/"));
  await mkdir(path.dirname(docsPath), { recursive: true });
  await writeFile(docsPath, docsContent(key, url), { mode: 0o644 });
  files.push(DOCS_REL);

  const readmePath = path.join(root, README_REL);
  let readme = null;
  try {
    readme = await readFile(readmePath, "utf8");
  } catch (err) {
    if (err.code !== "ENOENT") throw err;
  }
  if (readme !== null && !readme.includes(MARKER_PREFIX)) {
    const token = String(item.token).replace(KEY_PREFIX, "");
    const comment = `${MARKER_PREFIX}${token} - check endpoint ${url} -->`;
    let next = readme;
    if (next.length > 0 && !next.endsWith("\n")) next += "\n";
    if (next.length > 0) next += "\n";
    await writeFile(readmePath, next + comment + "\n", { mode: 0o644 });
    files.push(`${README_REL} (comment appended)`);
  }

  const statePath = path.join(root, STATE_FILE);
  let state = { site_id: siteId, items: [] };
  try {
    const existing = JSON.parse(await readFile(statePath, "utf8"));
    if (existing && existing.site_id === siteId && Array.isArray(existing.items)) {
      state = { site_id: siteId, items: existing.items };
    }
  } catch (err) {
    if (err.code !== "ENOENT") throw new Error(`parse existing ${STATE_FILE}: ${err.message}`);
  }
  const idx = state.items.findIndex((it) => it && it.id === item.id);
  if (idx >= 0) state.items[idx] = item;
  else state.items.push(item);
  await writeFile(statePath, JSON.stringify(state, null, 2) + "\n", { mode: 0o600 });
  await chmod(statePath, 0o600);
  files.push(`${STATE_FILE} (mode 0600)`);

  const gitignorePath = path.join(root, ".gitignore");
  let gitignore = null;
  try {
    gitignore = await readFile(gitignorePath, "utf8");
  } catch (err) {
    if (err.code !== "ENOENT") throw err;
  }
  let gitignoreNote;
  if (gitignore === null) {
    gitignoreNote = `no .gitignore found; add "${STATE_FILE}" to your gitignore before committing`;
  } else if (!hasGitignoreEntry(gitignore, STATE_FILE)) {
    await writeFile(gitignorePath, appendLine(gitignore, STATE_FILE), { mode: 0o644 });
    gitignoreNote = `.gitignore updated with ${STATE_FILE}`;
  } else {
    gitignoreNote = `.gitignore already lists ${STATE_FILE}`;
  }

  return { root, key, url, files, gitignoreNote };
}

export async function plantCanary(options = {}) {
  const {
    url,
    username = "admin",
    password,
    siteId = "",
    label = "repo-marker",
    directory = ".",
    fetchImpl = fetch,
    log = console.log,
  } = options;
  if (!url) throw new Error("verity-url is required");
  if (!password) throw new Error("password is required");

  const session = new Session(url, fetchImpl);
  const login = await session.request("POST", "/api/v1/admin/login", { username: username || "admin", password });
  if (!login.csrf_token) throw new Error("login response did not include csrf_token");
  session.csrf = login.csrf_token;

  let resolvedSite = String(siteId || "").trim();
  if (!resolvedSite) {
    const data = await session.request("GET", "/api/v1/admin/sites");
    const sites = Array.isArray(data.sites) ? data.sites : [];
    if (sites.length === 0) {
      throw new Error("no sites exist; create one in the dashboard or set the site-id input");
    }
    resolvedSite = sites[0].id;
  }

  const data = await session.request(
    "POST",
    `/api/v1/admin/sites/${encodeURIComponent(resolvedSite)}/integrity`,
    { label: label || "repo-marker", kind: "marker" },
  );
  const item = data.item;
  if (!item || !item.token) throw new Error("integrity response did not include an item token");

  const planted = await plantFiles({ dir: directory, baseURL: session.baseURL, siteId: resolvedSite, item });
  if (log) {
    log(`site ${resolvedSite} · marker ${item.id} (${item.label})`);
    log(`key  ${planted.key}`);
    log(`url  ${planted.url}`);
    for (const f of planted.files) log(`wrote/updated ${f}`);
    log(planted.gitignoreNote);
  }
  return { siteId: resolvedSite, item, ...planted };
}

function usage() {
  return `verity-canary action runtime — plant a Verity repository service marker

Usage (environment, as set by action.yml):
  VERITY_URL VERITY_ADMIN_USERNAME VERITY_ADMIN_PASSWORD VERITY_SITE_ID VERITY_LABEL VERITY_DIRECTORY

Local flags override the environment:
  --url <url> --username <name> --password <secret> --site-id <id>
  --label <label> --directory <dir>
  --help
`;
}

export function parseArgv(argv, env = process.env) {
  const opts = {
    url: env.VERITY_URL || "",
    username: env.VERITY_ADMIN_USERNAME || "admin",
    password: env.VERITY_ADMIN_PASSWORD || "",
    siteId: env.VERITY_SITE_ID || "",
    label: env.VERITY_LABEL || "repo-marker",
    directory: env.VERITY_DIRECTORY || ".",
    help: false,
  };
  const map = {
    "--url": "url",
    "--username": "username",
    "--password": "password",
    "--site-id": "siteId",
    "--label": "label",
    "--directory": "directory",
  };
  for (let i = 0; i < argv.length; i++) {
    let arg = argv[i];
    let value;
    const eq = arg.indexOf("=");
    if (arg.startsWith("--") && eq > 0) {
      value = arg.slice(eq + 1);
      arg = arg.slice(0, eq);
    }
    if (arg === "--help" || arg === "-h") {
      opts.help = true;
      continue;
    }
    const field = map[arg];
    if (!field) throw new Error(`unknown argument ${JSON.stringify(arg)}`);
    if (value === undefined) {
      if (i + 1 >= argv.length) throw new Error(`${arg} needs a value`);
      value = argv[++i];
    }
    opts[field] = value;
  }
  return opts;
}

async function main() {
  const opts = parseArgv(process.argv.slice(2));
  if (opts.help) {
    process.stdout.write(usage());
    return;
  }
  await plantCanary(opts);
}

const invokedPath = process.argv[1] ? path.resolve(process.argv[1]) : "";
if (invokedPath && invokedPath === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(`verity-canary: ${err.message}`);
    process.exitCode = 1;
  });
}
