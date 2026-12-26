# Attack lab

A small, bounded harness for **cost-to-abuse calibration** of a Verity deployment you own. It answers a practical question: *what does it cost an automated client to get a verification token from this site, and what does it get instead?* Different clients pay very different costs — a bare HTTP script pays almost nothing and is easy to challenge, while a headless browser driven by a vision model pays a lot per attempt. This lab records which outcome each kind of client gets so you can tune risk bands, challenge order and integrity checks with numbers instead of guesses.

> **Safety:** run the lab only against targets you own or are explicitly authorized to test (for example `http://localhost:8080` or your own staging host). Do not point it at third-party sites. The runner is sequential, bounded by `--max-attempts` (default 10, hard cap 50) and spaces attempts by `--delay-ms`; it is a calibration tool, not a load generator.

## Quick start

```sh
# 1. See the plan (no network requests)
node scripts/attack-lab/run.mjs --dry-run --backends all \
  --url http://localhost:8080 --sitekey pub_...

# 2. Direct HTTP probe, 10 attempts against your own target
node scripts/attack-lab/run.mjs --url http://localhost:8080 --sitekey pub_... \
  --max-attempts 10 --delay-ms 250

# 3. Several backends, JSON report saved under results/
node scripts/attack-lab/run.mjs \
  --url http://localhost:8080 --sitekey pub_... \
  --backends direct,lightpanda,playwright --max-attempts 9 --delay-ms 250 \
  --out scripts/attack-lab/results/2026-01-01-local.json
```

Flags are plain `--key value` or `--key=value`; run `--help` for the full list.

The command prints a Markdown table and, with `--json`, the same data as JSON. `--out <file>` writes the JSON report alongside the printed output. Raw results belong in `scripts/attack-lab/results/` (git-ignored except for its README) — do not commit real sitekeys or hostnames.

## What the runner measures

Each attempt is a single `POST /api/v1/challenges` for `{sitekey, action, hostname}` and is classified into one bucket:

| Bucket | Meaning |
|---|---|
| **Success** | HTTP 2xx with `status: "verified"` and a non-empty `token` — the client got through without solving anything. |
| **Ticket challenge** | HTTP 428, `status: "challenge"`, error `ticket_required` / `challenge_required`, body `ticket_required: true`, or an `X-Verity-Ticket-Required` response header — the server demanded an interactive challenge or ticket. |
| **Blocked** | Any other non-2xx response (403, 429, 5xx, risk block, rate limit). |
| **Other** | Unrecognised 2xx bodies and network/timeout errors. |

The table columns are `backend, attempts, successes, blocked, ticket_challenges, other, elapsed_ms, avg_ms, notes`. `elapsed_ms` is the sum of attempt durations; `avg_ms` divides by attempts. The JSON report also carries per-outcome counts and up to five sample details per backend.

Backend notes:

- **direct** — Node `fetch` with a JSON body and no browser telemetry, the cheapest possible script. Always available.
- **lightpanda** / **moli** — runs `<bin> fetch --dump markdown <page>` if the binary is on `PATH`. The probe counts as a ticket challenge when the dumped text shows challenge or verification copy, `unknown` when the page has none, and `error` when the command fails or times out. These tools do not execute a Verity solver; they show what a markdown-first agent *sees*.
- **playwright** — loads `--page` (default `--url`) in headless Chromium and issues the same challenge request from inside the page, so it carries a real browser `Origin` and browser-shaped headers. Reuses an existing `playwright-core` from `node_modules` at the repo root, a sibling `verity` main checkout (for worktrees), `PLAYWRIGHT_CORE_PATH`, or `--playwright-module <dir>`. The Chromium binary comes from `--playwright-executable <path>`, `PLAYWRIGHT_CHROMIUM_EXECUTABLE`, or an auto-detected cached build under `PLAYWRIGHT_BROWSERS_PATH` / `~/.cache/ms-playwright` (newest `chromium-*` or `chromium_headless_shell-*`); otherwise Playwright's bundled resolution is used. If no module or no Chromium build is installed the backend is reported as skipped with the reason. One failed launch consumes no budget beyond what was allocated to it.
- **`--user-agent <ua>`** — overrides the direct backend's default `verity-attack-lab/<version>` User-Agent (printable ASCII, up to 512 chars), for example to simulate a declared bot UA.

The total attempt budget is split round-robin across the backends that are available, so the sum never exceeds `--max-attempts`. A backend that starts but fails (for example a missing browser binary) leaves its share unused rather than handing it to another backend.

## Cost-to-abuse calibration

Cost-to-abuse is the effort an operator must spend per successful automated pass. The lab covers the machine-checkable part; the rest is a worksheet exercise (`report-template.md`).

1. **Pick a representative site.** Use a staging site with production-like thresholds, origins and challenge order. Note whether the Verity challenge is actually embedded on `--page`; a page without the widget only measures raw API behaviour.
2. **Run the cheap backends first.** `direct` gives the floor: if a bare JSON request already receives a token, browser-shaped friction is not doing any work for that site. Then run markdown-dump backends to see what text-only agents get.
3. **Record success, challenge and refusal counts**, plus latency. A backend that is always challenged but answers in 40 ms is cheap to probe; a backend that needs seconds and several tool calls per attempt is expensive.
4. **Repeat after each policy change** (thresholds, challenge order, sign-in protection, canary placement) with the same budget and label so runs are comparable.
5. **Fill in the human/agent-side cost** for tools the runner cannot drive automatically: steps per attempt, tokens or dollars per attempt, wall-clock time, and how often the client trips a canary or decoy objective. A canary hit is not a block by itself — it is an observation that someone or something followed stale internal notes, which feeds sessions and signals on the next pass.
6. **Decide from the curve, not a single number.** The useful output is the shape: cheap clients refused or challenged almost every time, mid-cost clients occasionally passing, expensive clients mostly passing (and therefore rare). If the cheap end is too successful, raise friction there; if the expensive end is failing, the challenge is probably too hard for people too.

## Tools matrix

| Tool / client style | What it exercises | What the lab does with it | How to run |
|---|---|---|---|
| Bare HTTP script (`curl`, `fetch`) | JSON API, no JS, no browser headers | Built in as `direct` | `--backends direct` |
| Moli browser CLI | Markdown-first page reading (`fetch --dump markdown`) | Optional: runs `moli fetch --dump markdown <page>` when `moli` is on `PATH` | `--backends moli` (install separately) |
| [Lightpanda](https://lightpanda.io) | Headless browser built for agents; markdown and semantic-tree dumps | Optional: runs `lightpanda fetch --dump markdown <page>` when `lightpanda` is on `PATH`; use its semantic-tree dump manually for a deeper view | `--backends lightpanda` (install separately) |
| Playwright MCP (accessibility tree) | Browser driven through AX snapshots and tool calls | Not scripted; the `playwright` backend is the closest automated proxy. For a true MCP measurement, drive the MCP server by hand against `--page` and record steps and time in `report-template.md` | Manual with your MCP client |
| Browser Use / Stagehand-style DOM agents | DOM and ARIA-tree reading, selector- or action-based control | Not scripted; run the agent against a page that embeds the widget and record attempts, cost and outcome per run | Manual / external runner |
| Vision-based computer-use agents | Screenshots, coordinates, no DOM assumption | Not scripted; the most expensive client style per step. Record steps, wall-clock and API cost per attempt | Manual / external runner |
| Camoufox / Camoucat | Anti-fingerprinting Firefox builds with patched profiles | Not scripted; a premium disguised-browser probe. Only run against your own target and only if you are prepared to treat a pass as a useful finding | Manual / external runner |

Automated coverage is intentionally narrow: the three built-in probes have no npm dependencies and are safe to run in CI against loopback. The higher-cost clients change quickly; measure them with their own tooling and keep the write-up in the report template so the numbers stay comparable.

## Decoy objectives (canaries)

Adaptive challenges raise the price of a pass, but some automated behaviour is easier to *observe* than to block. Following the Tracebit Research essay [Agents Play Games](https://agentic.tracebit.com/agents-play-games/) — which describes measuring agent behaviour against decoy objectives rather than trying to win an adversarial game outright — a Verity deployment can plant **service markers** that look like useful internal endpoints or stale ops notes but exist only to be watched.

- `cmd/verity-canary` and `.github/actions/verity-canary/` plant repository markers (`docs/legacy-verification.md`, a hidden README comment) and tie them to a Verity integrity item.
- A read or replay of a marker URL is recorded as a hit. A hit does not prove intent; it is evidence that a client read stale internal notes, which is exactly the kind of signal a passive browser never produces.
- In calibration runs, count **canary hits per successful pass**. A client that solves challenges but never touches decoys is expensive and well-behaved; one that trips decoys while getting tokens is cheap *and* observable, and is the best candidate for tighter policy.

## Files

- `run.mjs` — bounded probe runner (Node 20+, built-in `fetch`, optional `playwright-core`).
- `run.test.mjs` — unit and loopback-mock tests: `node --test scripts/attack-lab/run.test.mjs`.
- `report-template.md` — worksheet for a full calibration run including manual tools.
- `results/README.md` — where local JSON/Markdown outputs go (git-ignored).

## References

- Tracebit Research, *Agents Play Games*: <https://agentic.tracebit.com/agents-play-games/>
- Verity API reference (`POST /api/v1/challenges`): [`docs/API.md`](../../docs/API.md)
- Verity security model: [`docs/SECURITY.md`](../../docs/SECURITY.md)
