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

## Reference run — direct HTTP against production-hardened Verity

Environment: local loopback, `env=production` with the agent-hardened default
profile, fresh site, Go 1.27 binary, 2026-12-26.

| Backend | Attempts | Successes | Blocked | Ticket challenges | Avg latency | Notes |
|---|---:|---:|---:|---:|---:|---|
| direct (`fetch`) | 3 | 0 | 0 | 3 | 28 ms | `ticket_required` on every attempt |

The direct handler cannot obtain a token without solving the pre-challenge
ticket; a ticket costs a real SHA-256 prefix search and is single-use and
budgeted. The same run with the simulator returned
`ai_training/gptbot → block` for the balanced agent policy.

## Not yet measured here

- Moli, Lightpanda, Playwright MCP, Browser Use/Stagehand, Camoufox/Camoucat
  and rotating-proxy tiers require their runtimes to be installed; the lab
  supports direct + optional backends and is meant to be run on a bench
  machine per release.
- Decoy/hidden-direction measurements (Tracebit-style time/money inflation)
  need those browser agents driving pages that embed integrity markers.

Honest framing: the target is **cost-to-abuse** (attempts per token, solve
cost, budget triggers, false positives), not zero bypasses. A real browser
driven by a determined operator can still solve a single challenge.
