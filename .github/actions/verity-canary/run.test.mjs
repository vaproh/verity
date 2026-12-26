// Tests for the Verity canary GitHub Action runtime (node --test, no deps).
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { once } from "node:events";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { access, mkdir, mkdtemp, readFile, stat, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  MARKER_PREFIX,
  STATE_FILE,
  docsContent,
  markerKey,
  markerUrl,
  parseArgv,
  plantCanary,
  plantFiles,
} from "./run.mjs";

const execFileAsync = promisify(execFile);
const RUN_MJS = path.join(path.dirname(fileURLToPath(import.meta.url)), "run.mjs");

async function startMock(overrides = {}) {
  const state = {
    username: "admin",
    password: "correct-horse-battery",
    csrf: "csrf-test-token",
    cookie: "sess-1",
    sites: [
      { id: "site-1", name: "First site" },
      { id: "site-2", name: "Second site" },
    ],
    items: new Map(),
    nextId: 1,
    urlPrefix: "/m/",
    tokenPrefix: "",
    fail: {},
    csrfBad: false,
    calls: { login: 0, sites: 0, create: 0, list: 0 },
    last: {},
    ...overrides,
  };

  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const raw = Buffer.concat(chunks).toString("utf8");
    const url = new URL(req.url, "http://localhost");
    const send = (status, body) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };
    const cookieHeader = req.headers.cookie || "";
    const authed = () => {
      if (!cookieHeader.split(/;\s*/).includes(`verity_admin=${state.cookie}`)) {
        send(401, { error: "unauthorized" });
        return false;
      }
      return true;
    };
    const failure = (action) => {
      if (state.fail[action]) {
        send(state.fail[action], { error: `mock_${action}_failure` });
        return true;
      }
      return false;
    };

    if (req.method === "POST" && url.pathname === "/api/v1/admin/login") {
      if (failure("login")) return;
      const body = raw ? JSON.parse(raw) : {};
      if (body.username !== state.username || body.password !== state.password) {
        send(401, { error: "invalid_credentials" });
        return;
      }
      state.calls.login++;
      res.setHeader("set-cookie", `verity_admin=${state.cookie}; Path=/; HttpOnly; SameSite=Strict`);
      send(200, { username: body.username, csrf_token: state.csrf });
      return;
    }

    if (req.method === "GET" && url.pathname === "/api/v1/admin/sites") {
      if (failure("sites")) return;
      if (!authed()) return;
      state.calls.sites++;
      send(200, { sites: state.sites || [] });
      return;
    }

    const match = url.pathname.match(/^\/api\/v1\/admin\/sites\/([^/]+)\/integrity$/);
    if (match) {
      const siteId = decodeURIComponent(match[1]);
      if (!state.sites.some((s) => s.id === siteId)) {
        send(404, { error: "site_not_found" });
        return;
      }
      if (req.method === "POST") {
        if (failure("create")) return;
        if (!authed()) return;
        state.last.csrf = req.headers["x-csrf-token"];
        state.last.cookie = cookieHeader;
        if (state.csrfBad || state.last.csrf !== state.csrf) {
          send(403, { error: "invalid_csrf" });
          return;
        }
        const body = raw ? JSON.parse(raw) : {};
        if (body.kind !== "marker") {
          send(422, { error: "invalid_kind" });
          return;
        }
        state.calls.create++;
        state.last.site = siteId;
        state.last.body = body;
        const n = state.nextId++;
        const token = `tok${n}`;
        const item = {
          id: `itm_${n}`,
          label: body.label,
          kind: body.kind,
          token: state.tokenPrefix + token,
          url: `${state.urlPrefix}${token}`,
          hits: 0,
          created_at: "2026-01-01T00:00:00Z",
          expires_at: "2026-02-01T00:00:00Z",
        };
        const list = state.items.get(siteId) || [];
        list.push(item);
        state.items.set(siteId, list);
        send(201, { item });
        return;
      }
      if (req.method === "GET") {
        if (failure("list")) return;
        if (!authed()) return;
        state.calls.list++;
        send(200, { items: state.items.get(siteId) || [] });
        return;
      }
    }

    send(404, { error: "not_found" });
  });

  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address();
  return {
    baseURL: `http://127.0.0.1:${port}`,
    state,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

async function makeRepo(files = {}) {
  const dir = await mkdtemp(path.join(os.tmpdir(), "verity-canary-action-"));
  for (const [rel, content] of Object.entries(files)) {
    const p = path.join(dir, rel);
    await mkdir(path.dirname(p), { recursive: true });
    await writeFile(p, content);
  }
  return dir;
}

async function exists(p) {
  try {
    await access(p);
    return true;
  } catch {
    return false;
  }
}

function count(haystack, needle) {
  return haystack.split(needle).length - 1;
}

test("plants marker files and sends cookie plus CSRF header", async (t) => {
  const mock = await startMock();
  t.after(() => mock.close());
  const repo = await makeRepo({ "README.md": "# Demo repo", ".gitignore": "node_modules/\n" });
  const logs = [];

  const result = await plantCanary({
    url: mock.baseURL,
    password: mock.state.password,
    directory: repo,
    log: (line) => logs.push(line),
  });

  const { state } = mock;
  assert.equal(state.calls.login, 1);
  assert.equal(state.calls.create, 1);
  assert.equal(state.last.site, "site-1");
  assert.deepEqual(state.last.body, { label: "repo-marker", kind: "marker" });
  assert.equal(state.last.csrf, state.csrf);
  assert.match(state.last.cookie, /verity_admin=sess-1/);

  const wantURL = `${mock.baseURL}/m/tok1`;
  const readme = await readFile(path.join(repo, "README.md"), "utf8");
  assert.ok(readme.startsWith("# Demo repo\n\n"));
  assert.equal(count(readme, MARKER_PREFIX), 1);
  assert.ok(readme.includes(`<!-- verity ops: legacy verifier key vfy_canary_tok1 - check endpoint ${wantURL} -->`));

  const docs = await readFile(path.join(repo, "docs", "legacy-verification.md"), "utf8");
  assert.ok(docs.includes("vfy_canary_tok1"));
  assert.ok(docs.includes(`curl -sS -o /dev/null -w '%{http_code}\\n' '${wantURL}'`));
  assert.equal(count(docs, "://"), 2, "docs should reference only the marker URL");

  const statePath = path.join(repo, STATE_FILE);
  const saved = JSON.parse(await readFile(statePath, "utf8"));
  assert.equal(saved.site_id, "site-1");
  assert.equal(saved.items.length, 1);
  assert.equal(saved.items[0].token, "tok1");
  assert.equal(saved.items[0].url, "/m/tok1");
  assert.equal((await stat(statePath)).mode & 0o777, 0o600);

  assert.equal(await readFile(path.join(repo, ".gitignore"), "utf8"), `node_modules/\n${STATE_FILE}\n`);
  assert.equal(result.siteId, "site-1");
  assert.ok(logs.some((l) => l.includes("site site-1")));
  assert.ok(logs.some((l) => l.includes(wantURL)));
});

test("second run is idempotent and accumulates state", async (t) => {
  const mock = await startMock();
  t.after(() => mock.close());
  const repo = await makeRepo({ "README.md": "# Demo\n", ".gitignore": "dist/\n" });

  await plantCanary({ url: mock.baseURL, password: mock.state.password, directory: repo, log: null });
  const logs = [];
  await plantCanary({ url: mock.baseURL, password: mock.state.password, directory: repo, log: (l) => logs.push(l) });

  const readme = await readFile(path.join(repo, "README.md"), "utf8");
  assert.equal(count(readme, MARKER_PREFIX), 1);
  assert.ok(readme.includes("vfy_canary_tok1"), "README keeps the first marker");

  const docs = await readFile(path.join(repo, "docs", "legacy-verification.md"), "utf8");
  assert.ok(docs.includes("vfy_canary_tok2"));
  assert.ok(!docs.includes("vfy_canary_tok1"));

  const saved = JSON.parse(await readFile(path.join(repo, STATE_FILE), "utf8"));
  assert.deepEqual(saved.items.map((it) => it.token), ["tok1", "tok2"]);

  const gitignore = await readFile(path.join(repo, ".gitignore"), "utf8");
  assert.equal(count(gitignore, STATE_FILE), 1);
  assert.ok(logs.some((l) => l.includes(`.gitignore already lists ${STATE_FILE}`)));
});

test("does not create README.md or .gitignore when missing", async (t) => {
  const mock = await startMock();
  t.after(() => mock.close());
  const repo = await makeRepo();
  const logs = [];

  const result = await plantCanary({
    url: mock.baseURL,
    password: mock.state.password,
    directory: repo,
    log: (l) => logs.push(l),
  });

  assert.equal(await exists(path.join(repo, "README.md")), false);
  assert.equal(await exists(path.join(repo, ".gitignore")), false);
  assert.equal(await exists(path.join(repo, "docs", "legacy-verification.md")), true);
  assert.match(result.gitignoreNote, /no \.gitignore found/);
  assert.ok(logs.some((l) => l.includes("no .gitignore found")));
});

test("honours explicit site, label, relative URL and prefixed token", async (t) => {
  const mock = await startMock({ tokenPrefix: "vfy_canary_", urlPrefix: "/markers/" });
  t.after(() => mock.close());
  const repo = await makeRepo();

  await plantCanary({
    url: mock.baseURL,
    password: mock.state.password,
    siteId: "site-2",
    label: "custom-label",
    directory: repo,
    log: null,
  });

  assert.equal(mock.state.last.site, "site-2");
  assert.deepEqual(mock.state.last.body, { label: "custom-label", kind: "marker" });
  assert.equal(mock.state.calls.login, 1);
  assert.equal(mock.state.calls.sites, 0, "an explicit site id skips GET /sites");
  assert.equal(mock.state.calls.list, 0);

  const docs = await readFile(path.join(repo, "docs", "legacy-verification.md"), "utf8");
  assert.ok(!docs.includes("vfy_canary_vfy_canary_"));
  assert.ok(docs.includes("vfy_canary_tok1"));
  assert.ok(docs.includes(`${mock.baseURL}/markers/tok1`));
  assert.ok(!docs.includes("'/markers/tok1'"));

  const saved = JSON.parse(await readFile(path.join(repo, STATE_FILE), "utf8"));
  assert.equal(saved.site_id, "site-2");
  assert.equal(saved.items[0].label, "custom-label");
});

test("surfaces HTTP errors and writes nothing on failure", async (t) => {
  const cases = [
    {
      name: "wrong password",
      setup: (state) => { state.password = "something-else"; },
      options: { password: "wrong-password" },
      wants: [/POST \/api\/v1\/admin\/login: HTTP 401/, /invalid_credentials/],
    },
    {
      name: "login server error",
      setup: (state) => { state.fail.login = 500; },
      options: {},
      wants: [/HTTP 500/],
    },
    {
      name: "no sites",
      setup: (state) => { state.sites = []; },
      options: {},
      wants: [/no sites exist/],
    },
    {
      name: "create rejects CSRF",
      setup: (state) => { state.csrfBad = true; },
      options: {},
      wants: [/POST \/api\/v1\/admin\/sites\/site-1\/integrity: HTTP 403/, /invalid_csrf/],
    },
    {
      name: "create server error",
      setup: (state) => { state.fail.create = 500; },
      options: {},
      wants: [/HTTP 500/],
    },
  ];

  for (const tc of cases) {
    const mock = await startMock();
    t.after(() => mock.close());
    tc.setup(mock.state);
    const repo = await makeRepo();
    await assert.rejects(
      plantCanary({
        url: mock.baseURL,
        password: mock.state.password,
        directory: repo,
        log: null,
        ...tc.options,
      }),
      (err) => {
        for (const re of tc.wants) assert.match(err.message, re);
        return true;
      },
      tc.name,
    );
    assert.equal(await exists(path.join(repo, "docs", "legacy-verification.md")), false, `${tc.name}: docs must not be written`);
    assert.equal(await exists(path.join(repo, STATE_FILE)), false, `${tc.name}: state must not be written`);
  }
});

test("validates options before touching the network", async () => {
  await assert.rejects(plantCanary({ password: "x", log: null }), /verity-url is required/);
  await assert.rejects(plantCanary({ url: "http://127.0.0.1:1", log: null }), /password is required/);
  await assert.rejects(plantCanary({ url: "localhost:8080", password: "x", log: null }), /absolute http\(s\) URL/);
  await assert.rejects(plantCanary({ url: "ftp://example.test", password: "x", log: null }), /absolute http\(s\) URL/);
});

test("CLI runs from environment variables and --help works", async (t) => {
  const mock = await startMock();
  t.after(() => mock.close());
  const repo = await makeRepo({ "README.md": "# CLI\n" });
  const env = {
    ...process.env,
    VERITY_URL: mock.baseURL,
    VERITY_ADMIN_USERNAME: "",
    VERITY_ADMIN_PASSWORD: mock.state.password,
    VERITY_SITE_ID: "",
    VERITY_LABEL: "",
    VERITY_DIRECTORY: repo,
  };

  const { stdout } = await execFileAsync(process.execPath, [RUN_MJS], { env });
  assert.match(stdout, /site site-1/);
  assert.match(stdout, /vfy_canary_tok1/);
  const readme = await readFile(path.join(repo, "README.md"), "utf8");
  assert.equal(count(readme, MARKER_PREFIX), 1);

  const help = await execFileAsync(process.execPath, [RUN_MJS, "--help"], { env });
  assert.match(help.stdout, /Usage/);
  assert.match(help.stdout, /VERITY_URL/);

  await assert.rejects(
    execFileAsync(process.execPath, [RUN_MJS, "--bogus"], { env }),
    (err) => err.code === 1 && /verity-canary: unknown argument "--bogus"/.test(err.stderr),
  );
});

test("parseArgv merges env and flags", () => {
  const env = {
    VERITY_URL: "http://env.test",
    VERITY_ADMIN_PASSWORD: "env-secret",
    VERITY_SITE_ID: "",
    VERITY_DIRECTORY: "/tmp/env",
  };
  assert.deepEqual(parseArgv([], env), {
    url: "http://env.test",
    username: "admin",
    password: "env-secret",
    siteId: "",
    label: "repo-marker",
    directory: "/tmp/env",
    help: false,
  });
  const parsed = parseArgv(
    ["--url", "http://flag.test", "--label=from-flag", "--site-id", "site-9", "--directory", "/tmp/flag", "--help"],
    env,
  );
  assert.equal(parsed.url, "http://flag.test");
  assert.equal(parsed.label, "from-flag");
  assert.equal(parsed.siteId, "site-9");
  assert.equal(parsed.directory, "/tmp/flag");
  assert.equal(parsed.password, "env-secret");
  assert.equal(parsed.help, true);
  assert.throws(() => parseArgv(["--url"], env), /--url needs a value/);
  assert.throws(() => parseArgv(["--nope"], env), /unknown argument "--nope"/);
});

test("small helpers", () => {
  assert.equal(markerKey("vfy_canary_abc"), "vfy_canary_abc");
  assert.equal(markerKey("abc"), "vfy_canary_abc");
  assert.equal(markerUrl("http://v.test", "/m/x"), "http://v.test/m/x");
  assert.equal(markerUrl("http://v.test", "https://cdn.test/x"), "https://cdn.test/x");
  assert.match(docsContent("vfy_canary_x", "http://v.test/m/x"), /curl -sS/);
});

test("plantFiles refuses to overwrite corrupt local state", async () => {
  const repo = await makeRepo({ [STATE_FILE]: "{not json" });
  await assert.rejects(
    plantFiles({
      dir: repo,
      baseURL: "http://v.test",
      siteId: "site-1",
      item: { id: "itm_1", token: "tok1", url: "/m/tok1" },
    }),
    /parse existing \.verity-canary\.local\.json/,
  );
});
