# Cost-to-abuse calibration report

> Copy this file into `scripts/attack-lab/results/` (git-ignored), fill it in, and keep it with the JSON output of the same run. Authorized targets only.

## Run metadata

| Field | Value |
|---|---|
| Date (UTC) | |
| Operator | |
| Target URL | |
| Site id / label | |
| Environment | local / staging / production-like |
| Widget embedded on `--page`? | yes / no / n/a |
| Relevant policy (thresholds, interactive order, sign-in protection, integrity checks) | |
| Command | `node scripts/attack-lab/run.mjs ...` |
| JSON report file | `results/....json` |

## Automated probes

Paste the Markdown table printed by `run.mjs`:

| Backend | Status | Attempts | Successes | Blocked | Ticket challenges | Other | Elapsed (ms) | Avg (ms) | Notes |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| | | | | | | | | | |

Interpretation notes:

- Which backends were skipped and why (missing binary, no `playwright-core`, no Chromium build)?
- Did the outcome mix match the intended bands? If `direct` succeeds, note which signals were absent and whether that is acceptable.

## Manual probes (agent-style clients)

Repeat one row per client and configuration. "Pass" means a verification token was obtained and accepted by the protected route.

| Client / tool | Interface | Attempts | Passes | Ticket challenges | Blocked | Steps per pass | Wall-clock per pass | Token/API cost per pass | Notes |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| Playwright MCP (AX tree) | AX snapshot + tool calls | | | | | | | | |
| Browser Use / Stagehand-style DOM agent | DOM / ARIA tree | | | | | | | | |
| Vision computer-use agent | screenshots + coordinates | | | | | | | | |
| Camoufox / Camoucat | patched Firefox profile | | | | | | | | |
| Other: | | | | | | | | | |

## Decoy objectives / integrity checks

| Marker (label) | Planted where | Attempts | Hits | Trips per successful pass | Notes |
|---|---|---|---:|---:|---|
| repo-marker | `docs/legacy-verification.md`, README comment | | | | |

Notes on decoy observations:

- Did any client read or replay a marker URL? If so, did the session record the hit, and did a later request from that session get more friction?
- Any false positives (for example a human reviewer following the stale doc)?

## Cost-to-abuse summary

| Client style | Approx. cost per pass | Success rate | Comment |
|---|---|---|---|
| Bare HTTP | seconds of scripting | | |
| Markdown fetch agent | one tool call | | |
| Headless browser | browser launch + page load | | |
| DOM agent | model calls per step | | |
| Vision agent | screenshot + model calls per step | | |

One-paragraph conclusion: what changed or should change (thresholds, challenge order, canary placement, rate limits), and what was intentionally left alone.

## Follow-ups

- [ ] Policy change:
- [ ] Re-run with the same command and compare:
- [ ] Remove local results that contain real hostnames before sharing:
