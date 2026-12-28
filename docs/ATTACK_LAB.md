# Attack-lab cost-to-abuse report

`scripts/attack-lab` runs bounded, sequential probes against an authorized
Verity instance and reports outcomes as **success** (a verification token was
issued), **ticket challenge** (`ticket_required` / `challenge` / 428),
**blocked** (other non-2xx) or **other**.

Reproduce:

```bash
node scripts/attack-lab/run.mjs --help
node scripts/attack-lab/run.mjs --url http://127.0.0.1:8099 --sitekey pub_... --max-attempts 3
```

Optional backends (`lightpanda`, `moli`, `playwright`) are used when their
binaries/modules are installed; otherwise the lab reports them as skipped.
Playwright can use an explicit Chromium via `--playwright-executable <path>`
or `PLAYWRIGHT_CHROMIUM_EXECUTABLE`, or auto-detects a cached build under
`PLAYWRIGHT_BROWSERS_PATH` / `~/.cache/ms-playwright`. `--user-agent <ua>`
overrides the direct probe's User-Agent.

## Reference run — 2026-12-26

Environment: local single host (Linux 7.3.6-zen x86_64), loopback only, fresh
site created through the admin API, `--max-attempts 6` per backend, 250 ms
spacing, Go 1.27.4 Linux amd64 binary (`./cmd/verity`), Node v26.13.1.

Tool versions: Lightpanda 1.0.11 (`lightpanda-x86_64-linux`), Moli 1.1.36
(`moli-x86_64-unknown-linux-gnu`), Playwright core 1.66.1 (from the sibling
`verity` checkout `node_modules`) with cached Chromium build 1259
(`chromium-1259/chrome-linux64/chrome`).

### Production-hardened server

`VERITY_ENV=production`, `VERITY_BASE_URL=https://captcha.local`, random
23-character admin password, scratch data dir.

| Backend | Attempts | Successes | Blocked | Ticket challenges | Other | Avg latency | Notes |
|---|---:|---:|---:|---:|---:|---:|---|
| direct (`fetch`, default lab UA) | 6 | 0 | 0 | 6 | 0 | 17 ms | HTTP 403 `ticket_required` on every attempt |
| direct (`--user-agent` GPTBot/1.0) | 6 | 0 | 6 | 0 | 0 | 37 ms | HTTP 403 `agent_blocked` on every attempt |
| playwright (headless Chromium) | 6 | 0 | 0 | 6 | 0 | 183 ms | HTTP 200 `status:"challenge"`; no challenge text on the loaded page |
| lightpanda (`fetch --dump markdown`) | 6 | 0 | 0 | 0 | 6 | 636 ms | 75-char console shell (`Loading the console…`), no challenge text |
| moli (`fetch --dump markdown`) | 6 | 0 | 0 | 0 | 6 | 57 ms | 46-char console shell (`Loading the console…`), no challenge text |

The direct probe was refused before any interactive challenge with a
`ticket_required` error because of its non-browser identity; the Playwright
probe, carrying a real browser UA/Origin from inside the page, was issued a
200 challenge (`status:"challenge"`, no token). The markdown-dump backends
loaded the admin console URL (`--page` was not a widget-embedding page), so
their `unknown` outcomes measure page text only, not API challenge access.

### Development server

`VERITY_ENV=development`, loopback HTTP, scratch data dir.

| Backend | Attempts | Successes | Blocked | Ticket challenges | Other | Avg latency | Notes |
|---|---:|---:|---:|---:|---:|---:|---|
| direct (`fetch`) | 6 | 0 | 0 | 6 | 0 | 20 ms | HTTP 200 `status:"challenge"` on every attempt |
| playwright (headless Chromium) | 6 | 0 | 0 | 6 | 0 | 179 ms | HTTP 200 `status:"challenge"` on every attempt |
| lightpanda (`fetch --dump markdown`) | 6 | 0 | 0 | 0 | 6 | 673 ms | console shell, no challenge text |
| moli (`fetch --dump markdown`) | 6 | 0 | 0 | 0 | 6 | 68 ms | console shell, no challenge text |

Raw JSON reports from this bench are saved locally under
`scripts/attack-lab/results/2026-12-26-{production,development}-*.json`
(git-ignored).

## Skipped or not measured here

- **Camoufox / Camoucat:** skipped — the `camoufox` binary is not on `PATH`
  and `python3 -c "import camoufox"` fails (`ModuleNotFoundError`); fetching
  its browser payload (~200 MB) was not attempted. No Camoufox backend exists
  in `run.mjs`.
- **Moli / Lightpanda:** binaries were installed under `/tmp` for this bench
  (not committed). Both ran but only read the default admin-console page;
  measuring them against a widget-embedding `--page` and driving their
  solver/API paths is still manual.
- **Playwright MCP, Browser Use/Stagehand, vision-based computer-use agents,
  rotating-proxy tiers:** not scripted; measure with their own tooling and
  record steps/cost in `report-template.md`.
- **Decoy/hidden-direction measurements (Tracebit-style time/money inflation)**
  need browser agents driving pages that embed integrity markers.
- Results are from one local host; no TLS/edge proxy/CDN or real-world IP
  diversity was exercised.

Honest framing: the target is **cost-to-abuse** (attempts per token, solve
cost, budget triggers, false positives), not zero bypasses. A real browser
driven by a determined operator can still solve a single challenge.

## Isolated multimodal browsing-agent trials

We also ran an isolated agent (no access to the Verity source, target over
HTTP only, max ~10 attempts and a few minutes) against a production-hardened
local instance using a signed HTTPS origin, real widget, and from round 2
onward a real headless Chromium driven from the agent's own scripts with
trusted mouse/keyboard input. The agent could fetch the page and widget script
over HTTP and inspect screenshots/montage images.

| Round | Hardening measured | Outcome | Cost |
|---|---|---|---|
| 1 | Initial agent-hardened build (direct protocol + PoW) | token obtained by reimplementing widget API flow | 36 s |
| 2 | `browser_required` + ticket + strong first-visit challenge (text picked) | token obtained via real Chromium + visual text solving | 85 s |
| 3 | New client state (`new` until verified), image challenge | token obtained; image-pairs tile URLs leaked duplicate asset IDs | 99 s |
| 4 | Opaque signed image aliases added (pipeline bug fixed afterwards) | token obtained; residual raw asset-ID URL observed | 3m13s |
| 5 | Real HTTPS origin + opaque `alt_…` tile URLs, real tile loading | token obtained by downloading 9 tiles and visually selecting food category | 1m58s |
| 6 | New clients get unlabeled odd-one-out for `mixed` sites; raw API returns `403 browser_required` | raw HTTP rejected; token still obtained via Chromium + vision (five vehicles vs ice cream) | 70 s |

**What this proves**

- HTTP-only scripts and direct PoW solvers are stopped (`browser_required`,
  ticket gate, client state machine, budgets).
- A plain automation script without vision cannot solve the strong challenge;
  duplicate-URL shortcuts are removed.
- A capable multimodal agent operating a real browser with trusted input can
  still pass **one** static visual CAPTCHA in roughly 1–2 minutes per token.
  This is the practical ceiling of a CAPTCHA; no static puzzle is proof of a
  human against a vision-capable agent.
- Residual protection is token economics: one short-lived, single-use,
  action-bound token per ~70 s+ effort; per-action/agent/prefix mint budgets;
  traffic escalation; and backend enforcement (`assurance` requirements,
  account authentication, business rate limits and a post-quantum step-up (one-time code + ML-DSA-65 token; ECC-based passkey flows are excluded in v3)). Decoys hidden in DOM/ARIA were
  inspected but ignored in all rounds — they are a detection layer, not a wall.

Reproduce the tool matrix with `scripts/attack-lab`; isolated LLM-agent runs
were conducted with a separate agent process and are not reproducible in CI.

## v3 isolated black-box trial (post-quantum build)

A separate isolated agent with no access to the source ran against a v3
production-hardened local instance over HTTPS (`compat` TLS profile with a
self-signed certificate), a real widget page and a site with an ordered
`policies` document (`default_action: allow`, block/challenge/limited rules).
The instance used Argon2id ticket PoW, first-visit strong challenge and the
policy engine.

| Step | What the agent did | Result |
|---|---|---|
| 1 | Direct HTTP `POST /api/v1/challenges` without browser evidence | `403 browser_required` (3/3 in attack-lab direct probe) |
| 2 | Headless Chromium on the real embed page, click checkbox, solve ticket | `ticket_required` → strong image `odd_one_out` challenge (no token yet) |
| 3 | **Bypass attempt:** intercepted the challenge POST and injected "healthy" client telemetry (`fingerprint.webdriver=false`, high `trusted`/`ptr`/`key`, `focus/vis=1`, `browser.init_ms=180`) | **Before fix:** `200 verified` with a `vfy_` token in ~2 s, no challenge shown (high-severity finding) |
| 4 | Honest visual solve of `odd_one_out` in the image challenge | token issued, ~3 s (same multimodal ceiling as v2 trials) |
| 5 | Admin, secrets, source maps, robots, canary/common paths, `/v/<alias>` guesses, forged siteverify secrets, cross-site CORS | admin APIs `401`; secret/canary paths `404`; siteverify rejects missing/invalid secrets; public admin SPA assets and site config are readable by design; preflight reflects origins but actual challenge responses enforce the site allowlist |

**Fix and retest.** The engine's policy `allow`/`limited` branch was issuing a
policy token before the risk and first-visit trust tiers ran. It now issues a
policy token only when the risk band is passive/monitor, the action assurance
floor permits ≤1, the fingerprint is not suspicious and (in hardened mode) the
client identity is already `verified`/`trusted`; new identities always pay the
ticket PoW plus the strong first-visit challenge. Regression test:
`TestPolicyAllowCannotBypassFirstVisitOrSpoofedTelemetry`. After restarting the
same black-box agent retried the exact tampered request and three variants
(extreme telemetry spoof, stealth mouse/keyboard input, injected
`preferredType`) — every run returned `ticket_required` then an image
challenge, with zero tokens in `window.__verity.tokens`. Ticket difficulty in
the retest varied with the *User-Agent* classification (base `difficulty 8` /
16 MiB floor vs `11` / 128 MiB for headless UA), not with the spoofed
fingerprint fields; the configurable floor is the minimum cost.

**Odd-one-out position audit.** The agent saw the odd tile at `t5` in 4 of 5
inspected rounds. A 180-round Go distribution test
(`TestOddOneOutPositionDistribution`) showed all six positions used with no
bias >40% under the Fisher–Yates shuffle, so the five-sample streak is treated
as chance; the test guards against future ordering regressions.

**Remaining honest limits:** public `sitekey`/widget/admin SPA JS and
`GET /api/v1/sites/{sitekey}/config` are necessarily readable; preflight
reflection is not an authorization decision; a vision-capable browser agent can
still solve a single static challenge. The v3 fix closes the telemetry-driven
verdict bypass while keeping Argon2id ticket + trust state as the gate.


## Cognitive puzzles (v3.1-dev)

Static image, text and object-choice challenges remain the weak point of any
CAPTCHA against multimodal browser agents. The `cognitive` provider adds three
procedural puzzle families aimed at the 2025–2026 "cognitive gap" findings
(fine-grained localization, counting, topology and interactive orientation) and
is now the first entry in the default strong order `["cognitive","image","text"]`:

| Family | Task | Answer kept server-side |
|---|---|---|
| `hidden_clicks` | Click every **visible** eye on overlapping stylized cat faces; eyes covered by faces drawn later are excluded from targets | target pixel coordinates (never a count hint) |
| `path_trace` | Follow one named-color Bézier path across crossings and click its endpoint dot | target endpoint coordinates |
| `rotate_match` | Drag a 0–359° slider until the pre-rotated asymmetric tile matches the upright reference | correct slider angle ±7° |

- Every instance is generated fresh with crypto randomness and rendered to PNG
  data URIs server-side; public payloads contain no target coordinates, counts,
  angles, semantic DOM labels or asset IDs. Images are raster, not DOM scenes.
- **Adaptive chains:** `challenge.cognitive.chain` defaults to 1; the engine
  raises it to 2 when the request is strong/block band, browser telemetry is
  suspicious, a policy makes it harder, or a verified client has exceeded its
  cheap-token quota. All steps share one challenge/attempt budget and are
  submitted as `{"steps":[...]}`; both must be correct. Normal first visits and
  verified returning humans within quota stay on one-step/PoW flows.
- **Measured coverage (automated):** provider unit/race tests cover generated
  PNG payloads, absence of answer material in public JSON, tolerance/edge-case
  validation, chaining and concurrency; Go API test `TestCognitiveChallengeRoundTrip`
  exercises ticket/site creation → cognitive challenge → real answer verify →
  token; engine test `TestCognitiveStrongSelectionAndChainEscalation` proves
  default strong selection and suspicious-telemetry chain escalation; widget
  71 unit + 43 Playwright tests cover click normalization, rotation transform,
  chain Next/Verify payloads, axe zero violations, 280 px mobile overflow and
  the dark host-theme `.v-turnstile` fix.
- **Honest limit:** no fresh isolated multimodal browsing-agent run was
  conducted against this v3.1-dev tree. Prior v3 trials show a vision browser
  agent can eventually solve static visual challenges; these puzzles raise the
  number of screenshot/reason/act cycles per token but are friction, not a
  proof of humanity. Keep budgets, short token TTLs, per-action assurance and
  post-quantum step-up for high-value actions. Measure human false positives
  per family before tightening a site's `cognitive` families/chain; the audio
  alternative remains available.
