// Tests for the attack lab runner: no external network, mock servers only.
import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { once } from "node:events";
import { Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import path from "node:path";

import { mkdtemp, mkdir, chmod, rm, writeFile } from "node:fs/promises";
import os from "node:os";

import {
  allocateAttempts,
  classifyResponse,
  findChromiumExecutable,
  findPlaywrightCore,
  main,
  parseArgs,
  renderMarkdown,
  runLab,
  summarizeBackend,
  validateConfig,
} from "./run.mjs";

function cfgFrom(argv) {
  return validateConfig(parseArgs(argv));
}

test("classifyResponse recognises verified, challenge, ticket and blocked responses", () => {
  const headers = (map = {}) => ({ get: (name) => map[name.toLowerCase()] || "" });

  assert.equal(classifyResponse(200, headers(), JSON.stringify({ status: "verified", token: "vfy_x" })), "verified");
  assert.equal(classifyResponse(200, headers(), JSON.stringify({ status: "verified", token: "" })), "unknown");
  assert.equal(classifyResponse(200, headers(), JSON.stringify({ status: "challenge", challenge: { id: "chl_1" } })), "challenge");
  assert.equal(classifyResponse(200, headers(), JSON.stringify({ status: "challenge" })), "challenge");
  assert.equal(classifyResponse(200, headers(), JSON.stringify({ status: "something_else" })), "unknown");
  assert.equal(classifyResponse(200, headers(), "not json"), "unknown");

  assert.equal(classifyResponse(428, headers(), ""), "ticket_required");
  assert.equal(classifyResponse(403, headers(), JSON.stringify({ error: { code: "challenge_required", message: "x" } })), "ticket_required");
  assert.equal(classifyResponse(403, headers(), JSON.stringify({ error: "ticket_required" })), "ticket_required");
  assert.equal(classifyResponse(200, headers(), JSON.stringify({ status: "challenge", ticket_required: true })), "ticket_required");
  assert.equal(classifyResponse(403, headers({ "x-verity-ticket-required": "1" }), ""), "ticket_required");
  assert.equal(classifyResponse(403, headers({ "x-verity-ticket-required": "false" }), ""), "blocked");

  assert.equal(classifyResponse(429, headers(), JSON.stringify({ error: { code: "rate_limited", message: "slow down" } })), "blocked");
  assert.equal(classifyResponse(403, headers(), JSON.stringify({ error: "origin_not_allowed" })), "blocked");
  assert.equal(classifyResponse(500, headers(), ""), "blocked");
});

test("argument parsing and validation", () => {
  const cfg = cfgFrom(["--url", "http://localhost:8080/", "--sitekey", "pub_test", "--max-attempts", "7"]);
  assert.equal(cfg.url, "http://localhost:8080");
  assert.equal(cfg.maxAttempts, 7);
  assert.deepEqual(cfg.backendNames, ["direct"]);

  const all = cfgFrom(["--url", "http://localhost:8080", "--sitekey", "pub_test", "--backends=all", "--json", "--delay-ms", "0"]);
  assert.deepEqual(all.backendNames, ["direct", "lightpanda", "moli", "playwright"]);
  assert.equal(all.json, true);
  assert.equal(all.delayMs, 0);

  assert.throws(() => parseArgs(["--max-attempts", "51"]), /between 1 and 50/);
  assert.throws(() => parseArgs(["--max-attempts", "0"]), /between 1 and 50/);
  assert.throws(() => parseArgs(["--max-attempts", "abc"]), /must be an integer/);
  assert.throws(() => parseArgs(["--bogus"]), /unknown argument/);
  assert.throws(() => parseArgs(["--url"]), /needs a value/);
  assert.throws(() => cfgFrom(["--sitekey", "pub_test"]), /--url is required/);
  assert.throws(() => cfgFrom(["--url", "http://localhost:8080"]), /--sitekey is required/);
  assert.throws(() => cfgFrom(["--url", "ftp://localhost", "--sitekey", "pub_test"]), /absolute http\(s\) URL/);
  assert.throws(() => cfgFrom(["--url", "http://localhost:8080", "--sitekey", "pub_test", "--backends", "direct,nope"]), /unknown backend/);
  assert.throws(() => cfgFrom(["--url", "http://localhost:8080", "--sitekey", "pub_test", "--action", "bad action"]), /--action must match/);

  // Dry runs need neither URL nor sitekey.
  const dry = cfgFrom(["--dry-run"]);
  assert.equal(dry.dryRun, true);
  assert.equal(dry.url, "");
});

test("allocateAttempts never exceeds the budget", () => {
  const names = ["direct", "lightpanda", "moli", "playwright"];
  const alloc = allocateAttempts(names, ["direct", "playwright"], 10);
  assert.equal(alloc.get("direct"), 5);
  assert.equal(alloc.get("playwright"), 5);
  assert.equal(alloc.get("moli"), 0);

  const uneven = allocateAttempts(names, names, 10);
  assert.deepEqual(names.map((n) => uneven.get(n)), [3, 3, 2, 2]);
  assert.equal([...uneven.values()].reduce((a, b) => a + b, 0), 10);

  const small = allocateAttempts(names, names, 2);
  assert.deepEqual(names.map((n) => small.get(n)), [1, 1, 0, 0]);

  const none = allocateAttempts(names, [], 10);
  assert.equal([...none.values()].reduce((a, b) => a + b, 0), 0);
});

test("summarizeBackend and renderMarkdown agree on columns", () => {
  const summary = summarizeBackend("direct", [
    { outcome: "verified", elapsedMs: 10, detail: "token issued" },
    { outcome: "challenge", elapsedMs: 20, detail: "challenge" },
    { outcome: "ticket_required", elapsedMs: 30, detail: "ticket_required" },
    { outcome: "blocked", elapsedMs: 40, detail: "HTTP 429" },
    { outcome: "error", elapsedMs: 50, detail: "direct request failed: boom" },
  ]);
  assert.equal(summary.attempts, 5);
  assert.equal(summary.successes, 1);
  assert.equal(summary.blocked, 1);
  assert.equal(summary.ticket_challenges, 2);
  assert.equal(summary.other, 1);
  assert.equal(summary.elapsed_ms, 150);
  assert.equal(summary.avg_ms, 30);
  assert.equal(summary.samples.length, 5);

  const md = renderMarkdown({
    target: "http://localhost:8080",
    sitekey: "pub_test",
    action: "default",
    dry_run: false,
    generated_at: "2026-01-01T00:00:00.000Z",
    max_attempts: 5,
    delay_ms: 0,
    timeout_ms: 15000,
    caveats: [],
    backends: [summary, { backend: "moli", status: "skipped", attempts: 0, reason: 'binary "moli" not found on PATH' }],
  });
  assert.match(md, /\| Backend \| Status \| Attempts \| Successes \| Blocked \| Ticket challenges \| Other \| Elapsed \(ms\) \| Avg \(ms\) \| Notes \|/);
  assert.match(md, /\| direct \| ok \| 5 \| 1 \| 1 \| 2 \| 1 \| 150 \| 30 \|/);
  assert.match(md, /\| moli \| skipped \| 0 \| 0 \| 0 \| 0 \| 0 \| 0 \| 0 \| .*not found on PATH/);
});

test("dry run makes no network requests and reports the plan", async () => {
  const report = await runLab(cfgFrom(["--dry-run", "--url", "http://127.0.0.1:9", "--sitekey", "pub_test", "--backends", "direct", "--max-attempts", "4"]));
  assert.equal(report.dry_run, true);
  assert.equal(report.backends.length, 1);
  assert.equal(report.backends[0].backend, "direct");
  assert.equal(report.backends[0].status, "planned");
  assert.equal(report.backends[0].attempts, 4);
});

test("direct probe against a local mock classifies outcomes and honours the budget", async (t) => {
  const seen = [];
  const replies = [
    [200, { status: "verified", token: "vfy_mock", expires_in: 120 }],
    [200, { status: "challenge", challenge: { id: "chl_1", type: "arithmetic" } }],
    [428, { error: { code: "ticket_required", message: "solve a challenge first" } }],
    [429, { error: { code: "rate_limited", message: "slow down" } }],
    [500, { error: { code: "internal_error", message: "boom" } }],
    [200, { status: "queued" }],
  ];
  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    seen.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString("utf8") });
    const [status, payload] = replies[Math.min(seen.length - 1, replies.length - 1)];
    res.writeHead(status, { "content-type": "application/json" });
    res.end(JSON.stringify(payload));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const { port } = server.address();

  const cfg = cfgFrom([
    "--url", `http://127.0.0.1:${port}`,
    "--sitekey", "pub_test",
    "--action", "signup",
    "--max-attempts", "6",
    "--delay-ms", "0",
  ]);
  const report = await runLab(cfg);
  const direct = report.backends[0];

  assert.equal(direct.status, "ok");
  assert.equal(direct.attempts, 6);
  assert.equal(seen.length, 6, "no requests beyond the attempt budget");
  assert.equal(direct.successes, 1);
  assert.equal(direct.ticket_challenges, 2);
  assert.equal(direct.blocked, 2);
  assert.equal(direct.other, 1);
  assert.deepEqual(direct.outcomes, { verified: 1, challenge: 1, ticket_required: 1, blocked: 2, unknown: 1, error: 0 });
  assert.equal(direct.samples[0].detail, "token issued");
  assert.equal(direct.samples[2].detail, "ticket_required");
  assert.equal(direct.samples[3].detail, "rate_limited");

  const first = seen[0];
  assert.equal(first.method, "POST");
  assert.equal(first.url, "/api/v1/challenges");
  assert.match(first.headers["content-type"], /application\/json/);
  assert.match(first.headers["user-agent"], /^verity-attack-lab\//);
  const sent = JSON.parse(first.body);
  assert.equal(sent.sitekey, "pub_test");
  assert.equal(sent.action, "signup");
  assert.equal(sent.hostname, "127.0.0.1");
  assert.equal("browser" in sent, false, "direct probe sends no browser telemetry");
});

test("network errors are counted as errors, not successes", async () => {
  const cfg = cfgFrom(["--url", "http://127.0.0.1:1", "--sitekey", "pub_test", "--max-attempts", "1", "--timeout-ms", "1000"]);
  const report = await runLab(cfg);
  const direct = report.backends[0];
  assert.equal(direct.attempts, 1);
  assert.equal(direct.successes, 0);
  assert.equal(direct.errors, 1);
  assert.equal(direct.outcomes.error, 1);
  assert.match(direct.notes, /direct request failed/);
});

test("playwright-core lookup respects an explicit path", async () => {
  const repoRoot = path.resolve(fileURLToPath(new URL("../..", import.meta.url)));
  assert.equal(await findPlaywrightCore(repoRoot), repoRoot);
});

test("findChromiumExecutable picks the newest cached chromium build", async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "attack-lab-pw-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  assert.equal(await findChromiumExecutable(root), null);

  const older = path.join(root, "chromium-1200", "chrome-linux64");
  const newer = path.join(root, "chromium-1260", "chrome-linux64");
  await mkdir(older, { recursive: true });
  await mkdir(newer, { recursive: true });
  await chmod(path.join(older), 0o755);
  await writeFile(path.join(older, "chrome"), "#!/bin/sh\n");
  await chmod(path.join(older, "chrome"), 0o755);
  await writeFile(path.join(newer, "chrome"), "#!/bin/sh\n");
  await chmod(path.join(newer, "chrome"), 0o755);

  assert.equal(await findChromiumExecutable(root), path.join(newer, "chrome"));
});

test("user-agent flag is validated and sent by the direct probe", async (t) => {
  let seenUA = "";
  const server = http.createServer((req, res) => {
    seenUA = req.headers["user-agent"];
    res.writeHead(428, { "content-type": "application/json" });
    res.end(JSON.stringify({ error: { code: "ticket_required", message: "ticket" } }));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const { port } = server.address();

  const cfg = cfgFrom([
    "--url", `http://127.0.0.1:${port}`,
    "--sitekey", "pub_test",
    "--max-attempts", "1",
    "--delay-ms", "0",
    "--user-agent", "Mozilla/5.0 (compatible; GPTBot/1.0)",
  ]);
  assert.equal(cfg.userAgent, "Mozilla/5.0 (compatible; GPTBot/1.0)");
  await runLab(cfg);
  assert.match(seenUA, /GPTBot\/1\.0/);
  assert.throws(() => cfgFrom(["--dry-run", "--user-agent", "bad\nua"]), /printable ASCII/);
});

function sink() {
  let text = "";
  return {
    stream: new Writable({
      write(chunk, _enc, cb) {
        text += chunk.toString();
        cb();
      },
    }),
    text: () => text,
  };
}

test("main returns exit codes for help, dry run and bad flags", async () => {
  const out = sink();
  const err = sink();
  assert.equal(await main(["--help"], out.stream, err.stream), 0);
  assert.match(out.text(), /Usage:/);
  assert.equal(err.text(), "");

  const dryOut = sink();
  const dryErr = sink();
  assert.equal(await main(["--dry-run", "--json"], dryOut.stream, dryErr.stream), 0);
  const parsed = JSON.parse(dryOut.text());
  assert.equal(parsed.dry_run, true);
  assert.equal(parsed.backends[0].backend, "direct");
  assert.equal(parsed.backends[0].status, "planned");
  assert.equal(parsed.backends[0].attempts, 10);

  const badOut = sink();
  const badErr = sink();
  assert.equal(await main(["--max-attempts", "500"], badOut.stream, badErr.stream), 2);
  assert.match(badErr.text(), /between 1 and 50/);

  const missingOut = sink();
  const missingErr = sink();
  assert.equal(await main(["--url", "http://127.0.0.1:9"], missingOut.stream, missingErr.stream), 2);
  assert.match(missingErr.text(), /--sitekey is required/);
});
