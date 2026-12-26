# internal/netrep

Self-contained, offline network reputation and crawler classification package.
All data is embedded in `netrep_gen.go`; lookups never perform DNS or network
requests at runtime.

## API

```go
func Hosting(ip string) (provider string, ok bool)
func Proxy(ip string) (kind string, ok bool)
func Crawler(ua string) (id, role string, ok bool)
func VerifiedCrawler(id, ip string) bool
```

- `Hosting` matches IPv4 and IPv6 addresses (IPv4-mapped IPv6 is normalized)
  against merged, sorted provider ranges using binary search. Providers:
  `aws`, `gcp`, `azure`, `digitalocean`, `hetzner`, `ovh`, `oracle`, `linode`,
  `vultr`, `contabo`, `cloudflare`.
- `Proxy` currently reports `"tor"` for Tor exit nodes. Hosting prefixes cover
  most VPS/datacenter proxy sources; no separate VPN list is embedded.
- `Crawler` matches User-Agent strings ASCII case-insensitively (no allocation)
  against a curated token table ordered by descending token length, so more
  specific tokens win (`Googlebot-Image` before `Googlebot`,
  `Applebot-Extended` before `Applebot`, `OAI-SearchBot`/`Claude-SearchBot`
  before generic tokens). Roles: `ai_search`, `ai_training`,
  `search_engine`, `ai_crawler_other`.
- `VerifiedCrawler` checks an IP against the embedded published ranges for a
  crawler id (lowercase, as returned by `Crawler`). Only embedded lists are
  trusted; unknown ids and invalid IPs return `false`. `googlebot-image`,
  `googlebot-news` and `googlebot-video` share Googlebot's ranges.

## Data provenance

Generated (UTC): 2026-12-26 by `node scripts/gen-netrep.mjs` (live feeds).
Prefix counts are after merging adjacent/overlapping ranges per source; the
committed `netrep_gen.go` is ~170 KB.

| Group | Name | Prefixes (v4 + v6) | Source | Status |
|---|---|---|---|---|
| hosting | aws | 1771 + 2368 = 4139 | https://ip-ranges.amazonaws.com/ip-ranges.json | live |
| hosting | gcp | 473 + 28 = 501 | https://www.gstatic.com/ipranges/cloud.json | live |
| hosting | azure | 888 + 1302 = 2190 | https://www.microsoft.com/en-us/download/details.aspx?id=56519 (`AzureCloud` tag) | live |
| hosting | digitalocean | 190 + 54 = 244 | https://digitalocean.com/geo/google.csv | live |
| hosting | hetzner | 5 + 1 = 6 | curated (no free public feed) | fallback |
| hosting | ovh | 5 + 1 = 6 | curated (no free public feed) | fallback |
| hosting | oracle | 868 + 0 = 868 | https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json | live |
| hosting | linode | 241 + 42 = 283 | https://geoip.linode.com/ | live |
| hosting | vultr | 3 + 1 = 4 | curated (no free public feed) | fallback |
| hosting | contabo | 4 + 1 = 5 | curated (no free public feed) | fallback |
| hosting | cloudflare | 15 + 7 = 22 | https://www.cloudflare.com/ips-v4 + ips-v6 | live |
| proxy | tor | 736 + 0 = 736 | https://check.torproject.org/torbulkexitlist | live |
| verified | googlebot | 37 + 22 = 59 | https://developers.google.com/static/search/apis/ipranges/googlebot.json | live |
| verified | bingbot | 29 + 0 = 29 | https://www.bing.com/toolbox/bingbot.json | live |
| verified | gptbot | 15 + 0 = 15 | https://openai.com/gptbot.json | live |
| verified | oai-searchbot | 36 + 0 = 36 | https://openai.com/searchbot.json | live |
| verified | chatgpt-user | 338 + 0 = 338 | https://openai.com/chatgpt-user.json | live |
| verified | perplexitybot | 7 + 0 = 7 | https://www.perplexity.ai/perplexitybot.json | live |

The exact per-source status for the committed file is also recorded in the
header comment of `netrep_gen.go`.

### Regenerating

```sh
node scripts/gen-netrep.mjs            # fetch public feeds, fall back per source on failure
node scripts/gen-netrep.mjs --offline  # curated static fallback lists only
gofmt -w internal/netrep/netrep_gen.go
go test ./internal/netrep/
```

The script uses only Node built-ins (`fetch`). Each remote source has a curated
fallback list inside the script, so generation always succeeds offline and the
output is deterministic for the same inputs and UTC date.

## Known limitations

- **ClaudeBot / Anthropic ranges are not embedded.** Anthropic did not expose a
  machine-readable IP feed at generation time, so `VerifiedCrawler("claudebot",
  ...)` returns `false`. Live lookups for those ranges are not done at runtime
  by design.
- **Hetzner, OVH, Vultr and Contabo hosting ranges are curated fallbacks**, not
  complete provider allocations, because no free public machine-readable feed
  was available. Major prefixes are covered; smaller allocations may be missed.
- **Proxy data is Tor exit nodes only** (IPv4, as published by the Tor
  Project). No general VPN/proxy feed is embedded.
- **Crawler classification is User-Agent based** and therefore spoofable on
  its own; pair it with `VerifiedCrawler` and IP reputation (`Hosting`,
  `Proxy`) before trusting a client. `Crawler` substring matching can in
  principle match a token embedded in an unrelated UA.
- `Hosting` returns the first provider whose range matches in generated order
  (the order listed above); provider allocations are assumed disjoint.
