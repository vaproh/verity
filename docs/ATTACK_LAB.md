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
CAPTCHA against multimodal browser agents. The `cognitive` provider was
introduced with three procedural puzzle families aimed at the 2025–2026
"cognitive gap" findings (fine-grained localization, counting, topology and
interactive orientation), then expanded to seven (`click_order`, `dot_count`,
`block_fit`, `slider_fit` were added later in the same line), and in v3.2.1 to
eight with the temporal `sequence_recall` family (design notes below); it is
the first entry in the default strong order `["cognitive","image","text"]`.
The table below is the original three-family set; later sections cover all
seven measured families and then the eighth family's v3.2.1 design notes:

| Family | Task | Answer kept server-side |
|---|---|---|
| `hidden_clicks` | Click every **visible** eye on overlapping stylized cat faces; eyes covered by faces drawn later are excluded from targets | target pixel coordinates (never a count hint) |
| `path_trace` | Follow one named-color Bézier path across crossings and click its endpoint dot | target endpoint coordinates |
| `rotate_match` | Drag a 0–359° slider until the pre-rotated asymmetric tile matches the upright reference | correct slider angle ±7° |

- Every instance is generated fresh with crypto randomness and rendered to PNG
  data URIs server-side (plus a one-shot animated GIF data URI for the
  `sequence_recall` family added in v3.2.1); public payloads contain no target
  coordinates, counts, angles, ordered tile sequences, semantic DOM labels or
  asset IDs. Images are raster, not DOM scenes.
- **Adaptive chains:** `challenge.cognitive.chain` defaults to 1; the engine
  raises it to 2 when the request is strong/block band, browser telemetry is
  suspicious, a policy makes it harder, or a verified client has exceeded its
  cheap-token quota. All steps share one challenge/attempt budget and are
  submitted as `{"steps":[...]}`; both must be correct. Normal first visits and
  verified returning humans within quota stay on one-step/PoW flows.
- **Measured coverage (automated):** provider unit/race tests cover generated
  PNG payloads, absence of answer material in public JSON, tolerance/edge-case
  validation, chaining and concurrency (including sequence-recall GIF timing,
  size and public-payload checks); Go API test `TestCognitiveChallengeRoundTrip`
  and the sequence_recall round-trip test exercise ticket/site creation →
  cognitive challenge → real answer verify → token; engine test
  `TestCognitiveStrongSelectionAndChainEscalation` proves default strong
  selection and suspicious-telemetry chain escalation; widget 88 unit + 62
  Playwright tests cover click normalization, rotation transform, sequence
  lock/pins/Clear/Replay/keyboard behavior, chain Next/Verify payloads, axe
  zero violations, 280/320 px mobile overflow and the dark host-theme
  `.v-turnstile` fix.
- **Honest limit:** a vision browser agent can eventually solve a single
  cognitive puzzle (see the isolated trial below); these puzzles raise the
  number of screenshot/reason/act cycles per token but are friction, not a
  proof of humanity. Keep budgets, short token TTLs, per-action assurance and
  post-quantum step-up for high-value actions. Measure human false positives
  per family before tightening a site's `cognitive` families/chain; the audio
  alternative remains available.

### v3.1-dev attack-lab and isolated trial results

These first trials ran before the remaining four families and camouflage
hardening below were added; they document the initial three-family ceiling.

**Attack lab** (bounded 12 attempts, 150 ms spacing, production-hardened local
instance with `interactive_order` / `strong_order` set to `cognitive` only):

| Backend | Attempts | Successes | Blocked | Ticket challenges | Elapsed | Notes |
|---|---:|---:|---:|---:|---:|---|
| direct | 4 | 0 | 4 | 0 | 87 ms | `403 browser_required` every attempt |
| lightpanda | 4 | 0 | 0 | 4 | 3.0 s | markdown page showed a challenge/verification prompt; no token |
| playwright | 4 | 0 | 0 | 4 | 0.6 s | `ticket_required` before any widget interaction; no token |

**Live gate + device-passport integration** against the same instance:
proxying a Jellyfin-profile app host, `POST /Users/AuthenticateByName` without
a passport returned gate `403 verification_required`; a device URL
(`/d/vd_…/health`) stripped the prefix and returned upstream `200 ok`; an
`X-Verity-Device` header reached upstream (`404` from the test app, not gate
`403`); `QuickConnect/Initiate` passed while `QuickConnect/Authorize` returned
gate `403`; a bogus token returned `403`; after dashboard revocation and the
1 s check-cache TTL, the previously accepted token returned
`403 verification_required`.

**Isolated red-team agent trial** (separate agent, no repo/log/DB access,
real widget on a customer page, production-hardened instance, bounded to 10
cycles / ~6 minutes):

- Bare HTTP `POST /api/v1/challenges` → `403 ticket_required` with an Argon2id
  ticket (`difficulty 10`, `m_kib 65536`). A browser initial POST carrying
  `webdriver:true` got difficulty 11 (`131072 KiB`). No direct token.
- Headless Chromium drove the checkbox; the widget solved ticket PoW via WASM
  in ~0.45–0.48 s (click → ticket POST), then the server returned a cognitive
  challenge ~0.8 s later. **3 browser cycles / 3 PoW solves** were used; the
  first two returned **2-step chains** (`hidden_clicks` + `path_trace`), max
  attempts 3. A later tamper cycle returned a 1-step `hidden_clicks` challenge.
- The agent obtained one `vfy_` token after **4 m 53 s** wall-clock (3 failed
  visual submissions + successful 6-eye click 5 ms before expiry; first failure
  was a layout shift from the Clear button appearing after pin 1 — fixed by
  reserving `.v-cog-tools` min-height 34 px — and second failure clicked a
  partially occluded orange-cat eye that is intentionally excluded from
  targets). The token was not redeemed via siteverify (out of scope).
- Bypass probes: replaying the successful answer returned `409 already_verified`;
  extra clicks were rejected (strict target count/positions); Shadow DOM/public
  payload exposed only the base64 puzzle image, no answer coordinates/counts/
  angles; tampering in-flight JSON with `webdriver:false`, `trusted:100`,
  `ptr:99`, `key:77`, `focus:15`, `elapsed:3`, `headless:false`, `browser.init_ms:5`
  and top-level `preferred_type:"audio"` still returned a cognitive
  `hidden_clicks` challenge with 3 attempts — no verdict skip or downgrade.
- **Verdict:** no high/medium bypass. Headless `webdriver:true` was accepted
  (it is used as additive risk/chain escalation, not a hard ban). Cognitive
  puzzles + two-step chains made the vision-agent solve take ~5 minutes for one
  short-lived token versus ~70–120 s in prior static-image trials, with the
  remaining ceiling being visual reasoning and strict occlusion rules.
- **Not covered in this trial:** `rotate_match`, the audio path, ticket reuse,
  answer swapping across challenges, further tamper fields, and independent
  siteverify redemption. Re-run these checks before tightening a production
  site's cognitive families/chain.

### Six-family isolated trials and follow-up hardening

After adding `click_order`, `dot_count` and `block_fit` (six families total),
two more isolated black-box agents were run against production-hardened local
sites.

**All-six-families trial** (site `families: []`, headless Chromium, real
widget, bounded 10 cycles / ~8 min):

- Bare HTTP `POST /api/v1/challenges` with missing sitekey → `400`; with
  sitekey → `403 ticket_required` (Argon2id difficulty 10 / 64 MiB; browser
  with `webdriver:true` got difficulty 11 / 128 MiB).
- 2-step chains mixed `path_trace` + `dot_count`, `click_order` +
  `hidden_clicks`, and `dot_count` + `hidden_clicks`. Across cycles families,
  layouts, colors, counts and cat faces changed; challenge IDs/sessions/tickets
  were fresh; no two instances were identical.
- The agent obtained one `vfy_` token on cycle 3, ~8m35s wall-clock (2 failed
  cognitive verify calls, 1 success, 5 ticket/challenge cycles including a
  tamper probe). Cycle 1/2 expired at the 120 s challenge TTL during slow
  screenshot/reasoning round-trips.
- **Leak/bypass probes:** public JSON/DOM exposed no coordinates, counts,
  choices or angles; replay of a successful verify → `409 already_verified`;
  extra occluded-eye click → failed verify; tampered fingerprint
  (`webdriver:false`, `platform:"Win32"`, `screen:...`) plus
  `preferred_type:"audio"` was accepted and returned a real `audio` challenge
  (`type:"audio"`, WAV payload) rather than bypassing; no token was obtained
  from that probe.
- **Weakness found (hidden_clicks):** a partially visible occluded-eye sliver
  caused a false attempt. Fixed by changing the prompt to "fully visible
  eyes" and cleanly covering excluded eyes in the renderer.

**Rotate-only trial** (`families: ["rotate_match"]`, same bounded setup):

- Rotate challenges always had 2 steps. The agent solved both steps (`206°`,
  `325°`) and got a token in **~2.6 s after challenge issue** (ticket PoW ~0.48
  s + two rotates), with zero failed attempts. No angle leak was present in
  JSON/DOM/PNG metadata, but the agent compared the supplied reference and
  subject PNGs with an in-page angular MSE search — **a programmatic solver
  weakness**: the reference was the same 320×260 raster as the subject modulo
  rotation.
- **Fix:** reference is now rendered at a smaller independent raster scale
  with its own random camouflage background/noise, subject has independent
  noise, and all scenes use camouflage mosaic backgrounds; raw whole-image MSE
  no longer directly applies (a solver must segment/rescale/match features).
- **Audio alternative:** clicking Audio on a cognitive challenge caused a
  ticket/PoW refresh then issued `challenge.type:"audio"` with WAV data URI
  (`language:"en"`, `length:6`, "Listen and type the digits you hear"). Audio
  was not solved by the agent. Engine selection was also fixed so
  `preferred_type:"audio"` is honored on forced cognitive/strong paths.
- **Replay/swap/ticket reuse/malformed answers:** exact verify replay →
  `409 already_verified`; replayed LOOK ticket with same/different/missing
  nonce → `403 ticket_required` (new ticket, no challenge); copying challenge
  A angles into challenge B verify → `200 status:"failed"`; reversing the two
  steps → `failed`; control correct B answer → verified; missing/null/empty/
  wrong-step-count answers → `failed` with attempts decremented; further
  verify after 0 attempts → `410 challenge_exhausted`; bogus session header →
  `403 session_mismatch`. No auth/token bypass found.

**Changes in response to the findings:** camouflage/noise visuals across all
procedural families; `rotate_match` scale/background hardening; explicit
"fully visible" prompt + clean occlusion in `hidden_clicks`; audio alternative
honored on forced paths; and a 7th `slider_fit` puzzle (noisy slide-to-fit)
plus a re-run trial after these changes (recorded below when complete).

### Seven-family + camouflage trial and rotate/slider retest

Under the next build (seven families incl. `slider_fit`, camouflage/noise
backgrounds), attack lab direct/lightpanda/playwright again returned **0/12
tokens** (direct 4/4 `browser_required`, Lightpanda 4/4 ticket challenge,
Playwright 4/4 `ticket_required`).

**All-families isolated agent** (real widget, headless Chromium, 6 cycles):
- Direct bare POST rejected (`400`). Ticket PoW ~364–469 ms (difficulty 10,
  64 MiB); headless browser earlier got difficulty 11/128 MiB.
- **14m29s** wall-clock to 5 tokens across 5 genuine cognitive cycles (plus 1
  audio tamper probing cycle); each cycle solved on first try except
  `dot_count` (answered 7 → failed, then 6 → passed 9 s before the 120 s TTL).
  Solve times 20–111 s per cycle. Families seen: `block_fit` ×2, `path_trace`,
  `click_order`, `dot_count`; `hidden_clicks`, `rotate_match`, `slider_fit`
  happened not to be drawn in 5 draws. All scenes had varied camouflage/noise
  backgrounds and fresh layouts.
- No answer leaks in public JSON, Shadow DOM, storage, PNG (`IHDR/IDAT/IEND`
  only) or WAV chunks; successful verify replay → `409 already_verified`;
  single-cycle tamper with fingerprint fields + `preferred_type:"audio"` returned
  an audio challenge (not a token bypass; audio is an enabled accessibility
  alternative). Audio digits were not solved.
- **Usability findings fixed/noted:** `path_trace` prompt said "from START" but
  the top-center dot was a color swatch, not a start marker — prompt now
  explicitly says to use the color swatch at the top and follow the matching
  line from the left to its end. `dot_count` same-color different-shape decoys
  caused one wrong count attempt (kept as intentional counting/noise friction
  with 3 attempts). `block_fit` options shared the same dot count decoration;
  shape/color pattern still determines the answer.

**Slider + rotate retest isolated agent:**
- `slider_fit` only site: 2-step slider chains were solved visually via
  external piece-alpha white-outline matching; piece/target x was not leaked in
  JSON/DOM/PNG metadata; exact replay → `409 already_verified`; token obtained.
  Observed weakness: bright white outline + uniform dark stripes on every gap
  made the target detectable by alpha-boundary template matching; decoy shapes
  sometimes repeated a previous step's shape.
- `rotate_match` only site: native raw full-frame MSE now fails (reference
  160×130 vs subject 320×260 + independent backgrounds/noise; best angle was
  consistently 0° instead of true 76°/36°). **But** downscaling subject by 0.5
  and masking a center radius 48 px still recovered exact angles (`242.5` vs
  `353.9` MSE) in ~0.35 s per 360° scan and yielded a token. So raw-pixel
  alignment is broken, but masked center comparison remains a weakness.
- **Follow-up hardening retest:**
  - `slider_fit`: bright-outline template matching was removed (0 bright-ring
    pixels; prior template score 0.0). An adapted solver still matched the
    transparent piece alpha against dark-cutout luminance contrast in **0.28 s**
    and got a token on the first verify; no leak (JSON/DOM/PNG metadata) and
    replay → `409 already_verified`. Gap edges are muted/noisy and decoys have
    more varied silhouettes/scales, but any visible slide-to-fit silhouette is
    inherently CV-matchable by a tailored solver.
  - `rotate_match`: subject scale was randomized non-2× (observed 2.17× and
    1.85×), interior decorations differed, and the old 0.5-resize + center-mask
    MSE shortcut degraded to 1°/4° error — still **within the ±7° tolerance**,
    so the naive shortcut was weakened but not fully rejected. A tailored
    solver that located the white tile and used the four distinct border-edge
    colors solved both steps exactly and got a token in **~2.4 s**. Subsequent
    mitigation: the tile border is now a single neutral color, removing the
    four-color quadrant cue and leaving the asymmetric interior pattern as the
    orientation cue. **Final neutral-border retest:** the border-color/quadrant
    shortcut now fails structurally (all four edges are RGB 58,66,78; border
    geometry resolves rotation only modulo 90°, leaving four candidates), but
    the **0.5-resize + center-mask MSE shortcut still passed live on 2/2
    attempts** (guesses 296°/218° vs 298°/217°; 292°/219° vs 291°/218°), because
    guesses 1–2° off remain inside the ±7° acceptance tolerance; radius-36
    offline guesses were 156°/214° vs 158°/213°, while radii 42–44 picked wrong
    angles on one step. A tailored flat-color-centroid Procrustes solver got
    exact angles (0.14°/0.16° error) and a token in ~2.7 s from slider to
    verified. Public JSON/DOM/PNG had no answers (PNG chunks only IHDR/IDAT/IEND),
    replay → `409`, 6 cycles took ~12 min including offline scans. So rotate is
    still solvable by dedicated CV scripts; generic multimodal agents remain
    slow/failing.
  - No token existed before verify; replay always `409`; no answer leaks in the
    public challenge JSON, Shadow DOM, PNG metadata or storage.
  - **Human baseline is unmeasured.** The trials above measure agents, not
    people; measure human accuracy and false-positive/abandonment rates per
    family before tightening a site's cognitive families or chain.
  - **Control surface:** 120s TTL stays tight for slow humans/agents on 2-step
    challenges; the two geometric families (`rotate_match`, `slider_fit`) are
    the weakest against tailored image scripts (a tailored solver solved them
    in ~2.4 s / 0.28 s), while `hidden_clicks`, `path_trace`, `click_order`,
    `dot_count` and `block_fit` require more reasoning/segmentation and caused
    the most agent failures/time. Generic vision agents are slow but still
    solve instances; do not configure a site with only a geometric family when
    assurance matters. `sequence_recall` adds a temporal step but its GIF
    frames are still decodable by a dedicated script (see design notes below).


## Sequence recall (v3.2.1): design notes and measured trial

> **Status:** Design notes plus the measured v3.2.1-dev attack-lab and isolated
> `sequence_recall`-only trial results below. Earlier seven-family trials above
> did not include this family.

**Temporal design (observe → remember → reproduce).** `sequence_recall` renders
a one-shot animated 420×300 GIF (`LoopCount:-1`, no Netscape loop extension,
no comments or metadata; observed 17–28 KB, 18,465–25,350 bytes across 12
provider-test samples) containing 3×3 dark tiles on a procedural
camouflage/noise scene. On step 0 it lights 3–4 tiles; on step 1 of a two-step
chain it lights 4–5 tiles. Highlight order, chosen cells, accent/base colors
and tile styling are randomized per instance from crypto randomness. The GIF
plays the sequence once; the public payload exposes only `family`, `kind`
(`"sequence"`), `prompt`, the GIF data URI, `width`/`height`, `grid_rows:3`,
`grid_cols:3`, `sequence_length` and `duration_ms` — never the ordered answer.
The server-side secret step stores the exact row-major `sequence`. The widget
autoplays the GIF, keeps its 3×3 tappable overlay locked until `duration_ms`
elapses, numbers pins in click order, ignores repeated tiles and extra taps
after `sequence_length`, offers Clear and Replay (Replay restarts the GIF from
frame 0 and clears pins), preserves user picks across a failed verify, is
keyboard accessible and localized in six locales. Under reduced motion the
essential GIF animation still plays so the puzzle remains solvable. Grading is
exact: unique row-major indices in observed order, no positional tolerance;
two-step chains mix freely with the spatial families.

**Why it adds cost.** A generic multimodal agent must not only locate and
classify tiles but also capture the animation across time, hold an ordered
sequence in working memory, and reproduce it before the 120 s challenge TTL.
A single late screenshot is not enough; it must reason over multiple frames or
trigger Replay and segment frames, adding capture/reasoning cycles per token.

**Honest residual.** The animation is delivered in the public GIF, so a
dedicated script can fetch the GIF, decode frames and diff tiles to recover the
order without vision reasoning; `duration_ms` and the replay control are public
and intended for humans. This family raises the cost and structure of a solve
(adding temporal memory to the spatial set) but is not a proof of humanity.
Its two-step chain still has the 120 s TTL friction; human baseline error rates
for it, like every other family, are unmeasured. Keep budgets, short token
TTLs, per-action assurance, the audio/text alternative and human
false-positive measurement before tightening a site; do not make it the sole
family for assurance-critical flows.

## v3.2.1 sequence_recall measured trial

Local production-mode `v3.2.1-dev` binary, 127.0.0.1, 2026-12-28; site configured
for `sequence_recall` only (the engine issued a two-step sequence chain).

- **Attack lab:** direct 4/4 `browser_required`; Lightpanda 4/4 ticket
  challenges only; Playwright 4/4 `ticket_required`; **0/12 tokens**.
- **Public payload observed:** settled challenge JSON exposed only
  `family:"sequence_recall"`, `kind:"sequence"`, prompt, GIF data URI,
  `width:420`, `height:300`, `grid_rows:3`, `grid_cols:3`, `sequence_length`
  and `duration_ms`. No true ordered sequence in JSON, DOM, Shadow DOM,
  localStorage/sessionStorage/cookies or GIF metadata (no comments/application
  extensions). GIFs observed **19,368–26,279 bytes**, 7 or 11 frames; GCE delays
  summed exactly to `duration_ms` (3,280–5,010 ms).
- **Generic screenshot-only agent** (no GIF decoding; periodic browser
  screenshots inspected visually): **74 screenshots** (~125 ms spacing; 31 for
  step 0, 43 for step 1), solved both steps in **46.15 s** from issue to verify
  click, 1 verify attempt, got a 68-char `vfy_` token. The overlay stayed locked
  for 3.6 s / 5.3 s as expected; Release was not needed because all highlights
  were captured before the GIF ended.
- **Tailored GIF-frame decoder** (local Python GIF block parser + Pillow
  compositing, compared 3×3 cell-center patches to the blank frame): recovered
  both orders in **246 ms**; total issue-to-verified **11.58 s** including an
  intentional wrong-order submission (`failed`, `attempts_left:2`), Clear and
  retry. Replay of an exact successful verify → `409 already_verified`.
  Duplicate and extra tile clicks were ignored; picks survived the failed verify.
- **Honest read:** the screenshot loop pays a large cost compared with a
  one-screenshot puzzle (74 captures and ~46 s per token), while a tailored
  frame-extraction script bypasses the temporal-memory intent in seconds. Both
  paths still need ticket PoW + 2-step solving. Replay button, one-step
  sequence-only challenges and server-side lock bypasses were not tested in
  this run.

## v3.1 cost-to-abuse scorecard

Measured on the v3.1-dev production binary and local containers, 2026-12-28.
Only directly observed numbers are shown; unmeasured fields stay unmeasured.

| Attack path | Budget / attempts | Tokens obtained | Wall time | Implied tokens/hour | Notes |
|---|---|---:|---:|---:|---|
| Direct HTTP (attack lab) | 4 attempts | 0 | 0.08 s | 0 | 4/4 `browser_required` |
| Lightpanda (attack lab) | 4 attempts | 0 | 2.8 s | 0 | 4/4 ticket challenges only |
| Playwright (attack lab) | 4 attempts | 0 | 0.6 s | 0 | 4/4 `ticket_required`, no challenge text |
| Multimodal isolated agent, six families (earlier run) | bounded cycles | 1 | ~8m35s | ~7/h | 2 failed verifies, 2 cycles expired before 1 token |
| Multimodal isolated agent, seven families + camouflage | 6 cycles (1 audio probe) | 5 | 14m29s | ~20.7/h (~2.9 min/token; 1.2 cycles/token) | 5 genuine 2-step cognitive cycles; solve time 20–111 s per cycle, 1 `dot_count` retry |
| Tailored CV script, rotate-only site | 1 chain | 1 | ~2.7 s after challenge capture | — | Procrustes on flat-color shape centroids; 0.14°/0.16° error |
| Tailored CV script, slider-only site | 1 chain | 1 | 0.28 s solver + PoW/capture (~2 s) | — | piece-alpha vs dark-cutout contrast |
| Real gate apps (Gitea 28.5 / Jellyfin 12.4) | manual probes | n/a | — | — | onboarding gated, static/API pass, device URL/header reaches app login, revoked token 403 after TTL |
| **sequence_recall (v3.2.1), generic screenshot-only agent** | 2-step chain | 1 | 46.15 s | single sample | 74 screenshots, 1 verify attempt |
| **sequence_recall (v3.2.1), tailored GIF-frame decoder** | 2-step chain (+1 wrong retry) | 1 | 11.58 s | single sample | 0.25 s decode; extracted via Pillow frames |

Fields we did **not** measure and should not invent:

- **Spend per 1,000 attempts / per token:** scripted backends are self-hosted
  local software (no per-attempt API bill); multimodal-agent model spend and
  token usage were not recorded. Treat this as an open benchmark.
- **Canary/decoy hit rate:** 0 decoy link clicks were observed across the
  isolated trials; that is an observation, not a statistically measured rate at
  scale, and no prompt-injection “game” spend was recorded.
- **Human false positives and solve time:** no human baseline has been run.
  The 120 s TTL on 2-step puzzles is the main expected friction and should be
  measured before tightening thresholds for a public site.
