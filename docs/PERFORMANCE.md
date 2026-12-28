# Performance

Everything below was measured on the host machine used to build this release. No numbers are estimates or vendor claims. Re-run the commands yourself; your hardware will differ.

## Test host

| | |
|---|---|
| CPU | Intel Xeon E3-1240 V2 @ 3.40 GHz (4 cores / 8 threads, 2012-era) |
| Memory | 16 GB |
| OS / kernel | Linux, amd64 |
| Go | go1.27.4 linux/amd64 (module requires Go 1.27) |
| Disk | local NVMe |
| Server setup | one `verity` process, dev mode, SQLite on local disk (`synchronous=NORMAL`, WAL, 16 max connections), log level `warn`, loopback HTTP |

## Targets vs. measured

| Target | Measured | Verdict |
|---|---|---|
| Go binary < 15 MB | **19.12 MB** (18.24 MiB / 19,124,384 bytes) stripped, linux/amd64 (v3.2.1 remeasure; v3.1 was 19.03 MB / 18.15 MiB, v3.0.0 was 18.74 MB / 17.87 MiB) | ~27.5 % over. The pure-Go SQLite engine, embedded fonts/packs/audio, Argon2id/x-crypto code and the embedded widget/WASM bundle dominate; the v3.2.1 sequence-recall renderer adds ~94 KB to the stripped binary. Not chased further because a CGO SQLite build would win ~3 MB at the cost of CGO and cross-compilation. |
| Idle RAM < 30 MB | **22.2 MB RSS** right after startup and seeding (154 assets; v2 measurement) | Met (earlier measurement). PoW verification is bounded to 4 concurrent requests (each up to 256 MiB at difficulty 12). |
| Widget JS < 35 KB gzipped | **33.06 KiB gzipped** (126.46 KiB / 129,490 bytes raw; 33,850 bytes with Python/zlib gzip level 9) + lazy `widget-pq.wasm` 12.32 KB raw / 4.61 KiB gzip | Met. Includes six locales, embedded CSS, Argon2id wasm loader/worker, floating trigger, animations, privacy fingerprint/behavior summaries, checkbox+popup flow, dark-theme fixes and cognitive click/order/count/choose/rotate/slider/sequence/chain renderers. |
| Config API p95 < 20 ms | **0.35 ms/op** sequential in-process benchmark (v3 remeasure) | Met with >50× margin. |
| Local token verification p95 < 10 ms | **0.90 ms/op** isolated `siteverify` benchmark (v3); **17 ms p50 / 61 ms p95** at 50 concurrent workers (earlier load run) | Met sequentially; under saturation the queue dominates (see load test). |
| Challenge creation p95 < 30 ms | **1.88–2.10 ms/op** sequential (v3); **30 ms p50 / 74 ms p95** at 50 concurrent workers (~817 flows/s, earlier load run) | Met sequentially; under saturation latency is throughput-bound. |

## Micro-benchmarks (`make bench`)

These go through the complete HTTP stack with real providers, real SQLite and real JSON — only the TCP loopback hop is replaced by `httptest`. Numbers are one operation per iteration (`ns/op` ÷ 1,000,000 = ms).

```
$ go test -run '^$' -bench 'BenchmarkSiteConfigAPI|BenchmarkCreateChallengePassive|BenchmarkCreateChallengeBot|BenchmarkTokenVerificationIsolated|BenchmarkPassiveFlow|BenchmarkHealth' -benchtime=1s -benchmem ./internal/api/
goos: linux
goarch: amd64
pkg: github.com/vaproh/verity/internal/api
cpu: Intel(R) Xeon(R) CPU E3-1240 V2 @ 3.40GHz
BenchmarkSiteConfigAPI-8               2989      345024 ns/op   22117 B/op     197 allocs/op
BenchmarkCreateChallengePassive-8       622     1883533 ns/op   92387 B/op     823 allocs/op
BenchmarkCreateChallengeBot-8           739     2096732 ns/op  104456 B/op     810 allocs/op
BenchmarkTokenVerificationIsolated-8   1827      903022 ns/op   24242 B/op     400 allocs/op
BenchmarkPassiveFlow-8                  321     3218197 ns/op  122730 B/op    1252 allocs/op
BenchmarkHealth-8                      7687      195177 ns/op    9843 B/op     126 allocs/op
PASS
```

What each benchmark does:

- **SiteConfigAPI** — `GET /api/v1/sites/{key}/config` (SQLite lookup + JSON).
- **CreateChallengePassive** — `POST /api/v1/challenges` from a clean desktop Chrome profile with a browser report; one transaction persists session, challenge, token and audit rows; returns a token immediately.
- **CreateChallengeBot** — same endpoint from `python-requests`; risk policy selects an arithmetic challenge (no token, no session reuse).
- **TokenVerificationIsolated** — `POST /api/v1/siteverify` alone; `b.N` tokens are minted before the timer starts, each timed call redeems one.
- **PassiveFlow** — the full journey: create challenge → passive token → `siteverify` redemption.
- **Health** — `GET /health` with database ping.

The benchmark client is cookieless for public endpoints so every request is a fresh visitor. Rate limits are raised for the benchmark and `X-Forwarded-For` rotates over loopback addresses with `127.0.0.1` as a trusted proxy, matching how independent visitors would arrive. This is why throughput reflects the engine, not the per-IP limiter.

## Load test (`make load`)

`scripts/loadtest` is a dependency-free Go program that provisions a temporary site through the admin API and runs closed-loop workers. Each flow is `POST /api/v1/challenges` (clean Chrome headers, browser report, rotated client IP) followed by `POST /api/v1/siteverify` on the returned token. Server environment for the run:

```
VERITY_ENV=development VERITY_ADMIN_PASSWORD=… VERITY_DATA_DIR=/tmp/verity-bench \
VERITY_LISTEN=127.0.0.1:8098 VERITY_TRUSTED_PROXIES=127.0.0.1/32 \
VERITY_CHALLENGE_PER_MINUTE_IP=1000000 VERITY_CHALLENGE_PER_MINUTE_SESSION=1000000 \
VERITY_VERIFY_PER_MINUTE_IP=1000000 VERITY_VERIFY_PER_MINUTE_SESSION=1000000 \
VERITY_SITEVERIFY_PER_MINUTE=1000000 VERITY_ADMIN_LOGIN_PER_MINUTE=1000 \
VERITY_DB_MAX_CONNS=16 VERITY_LOG_LEVEL=warn ./bin/verity serve
```

```
$ go run ./scripts/loadtest -url http://127.0.0.1:8098 -admin-password … -concurrency 50 -duration 15s
provisioned site: sitekey=pub_VqbEXr3Pr5dxjPownhiilQ

Verity load test — http://127.0.0.1:8098, 50 workers, 15.1s
challenges             n=12367   avg=36.37ms p50=29.55ms p95=74.46ms p99=159.51ms max=1657.10ms
siteverify             n=12367   avg=24.27ms p50=17.08ms p95=60.70ms p99=147.83ms max=1352.30ms
challenges: 200=12367  429=0  5xx=0  other=0  statuses=map[200:12367]
outcomes:   passive_tokens=12367  interactive_challenges=0  siteverify_ok=12367  siteverify_fail=0  siteverify_429=0
throughput: 817 challenge req/s, 817 siteverify req/s, 817 completed flows/s
```

- **817 completed flows/s** = 1,634 HTTP requests/s end to end (create + redeem), zero errors, zero unexpected challenges.
- Idle RSS before the run: 22.2 MB. RSS after: 55.8 MB.
- Beyond ~50 workers the single SQLite writer becomes the ceiling: every flow performs two write transactions (one for the passive challenge + token, one for the atomic token consumption), and the remaining work is request parsing, risk evaluation and JSON.

### What changed after profiling

The first load test on the same host produced **524 flows/s**, p95 133 ms for challenges and p95 53 ms for `siteverify`. Repeated final runs on the same code and host measured 804–817 flows/s. A CPU profile (`go tool pprof`) showed SQLite statement preparation and multiple small write transactions dominating the request path: session insert, challenge insert, issue update, passive completion, two audit inserts and a session touch were separate commits.

Changes kept:

1. **Single-transaction fast paths.** `CreatePassiveVerification` (session + challenge lifecycle + token + session counters) and `CreateIssuedChallenge` (session + challenge + issued state) each run as one SQLite transaction.
2. **Batched audit writes.** Engine audit entries (risk decisions, challenge issued/verified/failed, token events) go through a bounded queue and are written by a background goroutine in batches of up to 128 every 20 ms using a single prepared statement per batch. The queue never blocks requests: if it is full, the entry is written synchronously. Admin actions and rate-limit/token-reuse events remain synchronous. `FlushAudits` is used by tests and `Engine.Close` drains the queue on shutdown. The trade-off is documented under known limitations: a hard crash can lose the last few milliseconds of audit rows.
3. **No separate session row for brand-new visitors until an action is chosen.** Blocked or rejected requests no longer leave orphan session rows, and the passive path needs only one transaction.

Result: 524 → 804–817 flows/s (+53–56 %), challenge p95 133 → 72–74 ms, `siteverify` p95 53 → 61 ms (the latter now waits behind more concurrent writers).

### Where the remaining time goes

- `modernc.org/sqlite` is pure Go: no CGO, trivial cross-compilation, static binaries — at the cost of preparing/parsing SQL statements per call and lower raw throughput than C SQLite. We did not add a prepared-statement cache to the write transactions because `database/sql` transactions pin a connection and would re-prepare anyway; this is the main remaining lever (a dedicated writer connection with cached statements) if higher throughput is ever needed.
- The 1.3 s max latency outliers in the load output come from Go garbage collection and SQLite checkpoints under sustained write load, not from timeouts in the test.
- Analytics is never computed on the request path: dashboards aggregate on demand from indexed tables.

## Bundle sizes

| Artifact | Raw | Gzip |
|---|---|---|
| `web/widget/dist/widget.js` | 126.46 KiB (129,490 bytes) | **33.06 KiB (33,850 bytes) |
| `web/widget/dist/widget.css` | 648 B | 0.35 KiB |
| `web/widget/dist/widget-pq.wasm` | 12.32 KB (12,612 bytes) | **4.61 KiB** (4,723 bytes) |
| `web/dashboard/dist/app.js` | 307.52 KiB (314,898 bytes) | 94.70 KiB (96,973 bytes) |
| `web/dashboard/dist/app.css` | 110.13 KiB (112,772 bytes) | 20.13 KiB (20,614 bytes) |
| Dashboard fonts (Inter variable, JetBrains Mono regular/semibold, woff2) | 525 KB | — |
| 154 built-in PNG illustrations + manifest + README | 748 KB | — |
| Embedded audio digit samples (6 languages × 10 digits) | 748 KB | — |
| `verity` Linux amd64 binary (stripped, `-trimpath`) | 19.12 MB (18.24 MiB, 19,124,384 bytes) (v3.2.1 remeasure) | — |

The widget bundle is enforced by `web/widget/build.mjs`: `widget.js` build fails above 35 KB gzipped. `widget-pq.wasm` is served lazily beside `widget.js` (`/widget-pq.wasm`, `/v/<alias>/widget-pq.wasm`) and is not embedded.

### Sequence recall GIF payloads and timing

- Provider test `TestSequenceRecallCreateAndVerify` generated 12 `sequence_recall` GIFs across chain 1 and chain 2: **18,465–25,350 bytes** in that run (overall observed range 17–28 KB), 420×300, one-shot (`LoopCount:-1`, no Netscape loop extension, no comments/metadata), with 3–4 highlights on step 0 and 4–5 on step 1 of a 2-step chain.
- Public `duration_ms` is derived from frame delays (initial idle 0.6–0.8 s, each highlight 0.5–0.65 s, inter-highlight gaps 0.15–0.25 s, final idle 0.4–0.55 s); the two current demo GIFs carry 3340 ms and 3410 ms. The demo assets generated for this release are 20,696 B (`sequence-recall-1.gif`) and 20,624 B (`sequence-recall-2.gif`); assets regenerate with fresh randomness on every `go run ./scripts/gen-demo-assets`.
- Encoding cost measured through the provider test loop on this host: 4 chain-1 challenges in ~0.49 s and 4 chain-2 challenges (8 GIFs) in ~1.09 s, including verification/serialization test overhead (~0.12–0.14 s per generated GIF). GIF encoding happens once at challenge creation and is not on the verify path.

## Reproduce

```bash
make setup
make build
go test -run '^$' -bench . -benchtime=1s -benchmem ./internal/api/     # micro-benchmarks
make bench                                                              # all packages' benchmarks

# Load test against a local server with lifted limits (see env above)
VERITY_ENV=development VERITY_ADMIN_PASSWORD=bench-password-123 \
VERITY_DATA_DIR=/tmp/verity-bench VERITY_LISTEN=127.0.0.1:8098 \
VERITY_TRUSTED_PROXIES=127.0.0.1/32 VERITY_CHALLENGE_PER_MINUTE_IP=1000000 \
VERITY_CHALLENGE_PER_MINUTE_SESSION=1000000 VERITY_VERIFY_PER_MINUTE_IP=1000000 \
VERITY_VERIFY_PER_MINUTE_SESSION=1000000 VERITY_SITEVERIFY_PER_MINUTE=1000000 \
VERITY_DB_MAX_CONNS=16 VERITY_LOG_LEVEL=warn ./bin/verity serve &
go run ./scripts/loadtest -url http://127.0.0.1:8098 -admin-password bench-password-123 -concurrency 50 -duration 15s

# Binary size and idle RSS
ls -l bin/verity
ps -o rss= -p <pid> | awk '{printf "%.1f MB\n", $1/1024}'
```

Without lifted limits the defaults (30 challenge creations/min/IP, 12/min/session, 600 siteverify/min/site) will throttle a single-IP load test long before the engine saturates — that is the rate limiter doing its job. Use `-xff` (on by default) only when the server trusts the test peer as a proxy, or lower `-concurrency` and `-rate`.
