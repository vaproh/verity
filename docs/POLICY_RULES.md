# Policy Rules

`internal/policy` is a standalone, stdlib-only Go package that implements an
ordered first-match policy rules engine for Verity v3. It turns a `Request`
(what the gate knows about a visitor) plus a `Policy` (ordered rules, shared
lists, optional signal weights) into a deterministic `Decision` with an
explanation `Trace`.

The rule model borrows ideas from Anubis (challenge automation and weighted
friction), Cap (lightweight proofs and ordered policies), PrivateCaptcha
(privacy-preserving signals) and iocaine (deterministic maze/poison decisions).
Nothing is shared at runtime; the package has no external dependencies.

## Public API

```go
package policy

type Request struct {
    SiteID, Action, Hostname, Path, Method, UserAgent, Browser, OS, Device, Origin, Language, Country, ASN, Network, IP string
    TrustState string // new | verified | trusted
    AgentClass string // human | search_engine | ai_search | ai_training | browser_automation | scanner | http_library | unknown_agent
    AgentVerified bool
    Risk int
    SolveMS int
    ChallengesPerMin int
    VisitorID string
    Headers map[string]string
    Now time.Time
}

type Limits struct { PerMinute, PerHour, PerDay int }
type Rule struct {
    ID string `json:"id"`
    Description string `json:"description,omitempty"`
    Priority int `json:"priority,omitempty"`
    Enabled bool `json:"enabled"`
    Expression string `json:"expression"`
    Action string `json:"action"`
    Weight int `json:"weight,omitempty"`
    ChallengeProvider string `json:"challenge_provider,omitempty"`
    Harder int `json:"harder,omitempty"`
    Limits Limits `json:"limits,omitempty"`
    Reason string `json:"reason,omitempty"`
}
type Policy struct {
    Version int `json:"version"`
    DefaultAction string `json:"default_action"`
    Rules []Rule `json:"rules"`
    SharedLists map[string][]string `json:"shared_lists,omitempty"`
    Weights map[string]int `json:"weights,omitempty"`
}
type Match struct { /* single-rule shape for previews */ }
type Decision struct {
    Action string
    Matched bool
    RuleID string
    ChallengeProvider string
    Harder int
    Limits Limits
    Trace []string
    Score int
}

func DefaultPolicy() Policy
func Preset(name string) (Policy, error) // balanced, strict, privacy, permissive
func Validate(p Policy) error
func Evaluate(req Request, p Policy) Decision
func EvalExpression(expr string, req Request, lists map[string][]string) (bool, error)
func Parse(expr string) (Expr, error) // AST for dashboard preview/simulation
func Eval(expr Expr, req Request, lists map[string][]string) (bool, error)
```

Rules also accept `yaml` tags matching the JSON names. `ErrUnknownPreset`
wraps `Preset` failures so callers can test with `errors.Is`.

## Evaluation order

`Evaluate` is pure and does not mutate the policy. It walks rules in this order:

1. **Evaluation order.** Rules are sorted by `Priority` ascending (a lower
   number runs earlier; default `0`). Equal priorities keep their slice order,
   so with default priorities rules run in slice order. `Evaluate` sorts an
   index copy, never `Policy.Rules`.
2. **Enabled check.** Disabled rules (`Enabled: false`) are skipped and noted
   in `Trace`. `Enabled` is a plain `bool`: in JSON a missing `"enabled"` field
   decodes as `false`, so policy authors must write `"enabled": true`.
3. **Expression.** The rule expression is parsed, statically checked and
   evaluated against the request. If parsing or evaluation fails, the rule is
   skipped (with the error in `Trace`), never panics. Call `Validate` before
   enforcing a policy so these failures are caught at configuration time.
4. **Weighted rules.** If the expression matched and `Action == "weigh"`, the
   rule contributes to `Decision.Score` and evaluation continues. The
   contribution is `Rule.Weight`; when `Rule.Weight` is `0`,
   `Policy.Weights[Rule.ID]` is used if present (otherwise it contributes `0`).
   Weights are added as-is, so negative weights are allowed.
5. **First match wins.** The first matching enabled non-`weigh` rule with a
   valid action immediately produces the decision: `Matched: true`, `RuleID`,
   `Action`, `ChallengeProvider`, `Harder`, `Limits`, the accumulated `Score`,
   and a `Trace`. Rules after the winner are not evaluated. In particular, a
   `weigh` rule placed after the winning rule does not affect that decision;
   use a lower `Priority` value or an earlier slice position for weights that
   should apply to later rules.
6. **Default.** If no rule wins (including a policy where only `weigh` rules
   matched), the decision uses `DefaultAction` (`allow`, `challenge`, `block`,
   or `flag`) with `Matched: false`, `RuleID: ""`, `Harder: 0`, zero `Limits`,
   and the accumulated `Score`. An empty or invalid `DefaultAction` falls back
   to `challenge`. `Trace` ends with `default: <action>`.

`Trace` is non-nil and contains one line per evaluated rule (`skip ...`,
`weigh ...`, `match ...`) plus the final decision line. `Rule.Reason` is
included on the matching trace line; `Match` carries the same fields for
callers that build per-rule previews.

## Request fields

Expression field names map to `Request` fields as follows:

| Expression | Type | `Request` field | Notes |
|---|---|---|---|
| `req.site_id` | string | `SiteID` | |
| `req.action` | string | `Action` | |
| `req.hostname` | string | `Hostname` | |
| `req.path` | string | `Path` | |
| `req.method` | string | `Method` | |
| `req.user_agent` | string | `UserAgent` | `req.ua` is an alias |
| `req.ua` | string | `UserAgent` | synonym for `req.user_agent` |
| `req.browser` | string | `Browser` | |
| `req.os` | string | `OS` | |
| `req.device` | string | `Device` | |
| `req.origin` | string | `Origin` | |
| `req.language` | string | `Language` | |
| `req.country` | string | `Country` | |
| `req.asn` | string | `ASN` | |
| `req.network` | string | `Network` | |
| `req.ip` | string | `IP` | |
| `req.trust_state` | string | `TrustState` | `new`, `verified`, `trusted` |
| `req.agent_class` | string | `AgentClass` | see `Request` comment for values |
| `req.agent_verified` | boolean | `AgentVerified` | |
| `req.risk` | integer | `Risk` | server-observed risk score |
| `req.solve_ms` | integer | `SolveMS` | |
| `req.challenges_per_min` | integer | `ChallengesPerMin` | |
| `req.visitor_id` | string | `VisitorID` | |
| `req.time` | integer | `Now` | Unix seconds; `0` if `Now` is zero |

`Headers` is carried on `Request` for future/audit use but is not addressable
in the v1 expression subset. Unknown field names are rejected.

## Expression language

Expressions are a small CEL-like subset with no external dependency. Parsing
and static type checking happen at `Parse` time, before any request is
evaluated. The expression length limit is **1024 bytes**; empty expressions
are invalid.

### Literals

- Strings: `"..."` or `'...'` with escapes `\\`, `\"`, `\'`, `\n`, `\t`, `\r`.
  Raw newlines inside a string are rejected.
- Integers: decimal digits only (non-negative, must fit in `int`). Unary minus
  and arithmetic are not part of the subset.
- Booleans: `true`, `false`.
- Null: `null` (useful with `==`/`!=`; request fields are never null).

### Operators and precedence

From highest to lowest precedence:

1. Parentheses `(...)`, literals, field access, function and method calls.
2. Unary `!` (boolean only, right-associative).
3. Ordering: `<`, `<=`, `>`, `>=` on two integers or two strings
   (lexicographic).
4. Equality: `==`, `!=` on two values of the same type, or either side `null`.
5. Logical AND: `&&` (boolean operands, short-circuit).
6. Logical OR: `||` (boolean operands, short-circuit).

Comparisons do not chain: `1 < 2 < 3` and `req.risk == 1 == 1` are syntax
errors; use parentheses. The top-level expression must evaluate to a boolean.
Mixing types such as `req.risk == "10"` is a parse/validation error.

### String methods

Methods require a string receiver and exactly one string argument. `contains`,
`startsWith`, and `endsWith` are **case-sensitive** (Go `strings` semantics).

| Method | Meaning |
|---|---|
| `s.contains("x")` | substring test |
| `s.startsWith("x")` | prefix test |
| `s.endsWith("x")` | suffix test |
| `s.matches("regex")` | Go `regexp` match anywhere in the string |

`matches` requires a **string literal** pattern so it can be compiled during
`Parse`. The pattern is limited to **512 bytes**, must be a valid Go regular
expression, and is case-sensitive unless written with `(?i)`. Matching uses
Go's RE2 engine and is safe on arbitrary request input.

### Functions

- `cidr(ipExpr, "prefix")` — true when the string `ipExpr` (normally
  `req.ip`) falls inside the literal CIDR prefix. The prefix is parsed with
  `net/netip` at `Parse` time (`10.0.0.0/33` is rejected). At evaluation time
  the request IP is trimmed and parsed with `netip`; IPv4-mapped IPv6
  addresses are normalized to IPv4. An empty or invalid request IP yields
  `false`, not an error. The prefix argument must be a string literal.
- `in_list(expr, "name")` — true when the string value of `expr` matches an
  entry in `Policy.SharedLists["name"]`. The list name must be a non-empty
  string literal and the list must exist (checked by `Validate`; a direct
  `EvalExpression` call with a missing list returns an error even in a
  short-circuited branch).

There is no `in` operator, no arithmetic, no ternary, no indexing, and no
user-defined functions. `in_list` covers shared-list membership.

### Shared list matching

Entries are used verbatim (empty entries are rejected by `Validate`):

- **UA fields** (`req.user_agent`, `req.ua`, `req.browser`, `req.os`,
  `req.device`): each entry is matched as a **case-insensitive substring** of
  the field value.
- **`req.ip`**: entries that parse as CIDR prefixes use prefix membership;
  entries that parse as a single IP use exact address equality; both normalize
  IPv4-mapped IPv6 addresses. Other entries fall back to exact string
  equality.
- **All other fields** (`req.country`, `req.asn`, `req.path`, `req.agent_class`,
  etc.): **exact, case-sensitive** equality with an entry.

This lets one list hold UA fragments or IP/CIDR ranges without a separate
type declaration:

```json
{
  "shared_lists": {
    "ai_crawlers": ["GPTBot", "CCBot", "ClaudeBot"],
    "blocked_ips": ["203.0.113.0/24", "198.51.100.7", "2001:db8::/32"]
  }
}
```

```text
in_list(req.user_agent, "ai_crawlers")
in_list(req.ip, "blocked_ips")
```

## Rule actions

| Action | Meaning |
|---|---|
| `allow` | Let the request through |
| `challenge` | Present a challenge; uses `challenge_provider` |
| `block` | Reject the request |
| `flag` | Record/flag the request (for review or analytics) |
| `harder` | Challenge with increased difficulty; uses `harder` and provider |
| `limited` | Allow only within `limits` (per minute/hour/day) |
| `maze` | Send the client into a deterministic maze/tarpit decision |
| `weigh` | Add `weight` to `Decision.Score`; does not win by itself |

`DefaultAction` may only be `allow`, `challenge`, `block`, or `flag`.

`ChallengeProvider` is one of `""`, `auto`, `pow`, `image`, `text`,
`arithmetic`, `audio`. For `challenge` and `harder` rules, an empty provider is
normalized to `"auto"` in the decision; a matching default `challenge` also
returns `"auto"`. Explicit providers are passed through unchanged.

`Harder` is an extra difficulty exponent and must be between `0` and `4`
inclusive.

`Limits` values must be non-negative. When both the adjacent values are
non-zero, `per_minute <= per_hour` and `per_hour <= per_day` must hold; zero
means "not set". The limiter wiring can ignore individual zero fields.

`Weight` is the additive score for `weigh` rules. If a `weigh` rule has
`Weight == 0`, `Policy.Weights[rule.ID]` is looked up as a named signal
weight. The `weight` already on a non-`weigh` rule is informational and does
not change `Decision.Score`.

## Validation

`Validate(p)` is the configuration gate. It returns an error for:

- Version other than `0` (treated as current) or `1`.
- Invalid `default_action`, rule action, or `challenge_provider`.
- Empty/blank or duplicate rule IDs, including disabled rules.
- `harder` outside `0..4`, negative limits, or inconsistent limit ordering.
- Empty expressions, expressions over 1024 bytes, unknown fields/functions/
  methods, wrong argument counts/types, non-boolean top-level expressions,
  comparison type mismatches, invalid or over-long regular expressions,
  invalid CIDR literals, and `in_list` references to lists not present in
  `SharedLists`.
- Empty shared-list names or empty entries.

All rules are validated, even `Enabled: false` ones, so they are safe to enable
later. `Validate` has no side effects and does not reorder `Rules`.

## Defaults and presets

All presets return independent, validated policies with `Version: 1`.

| Preset | Default action | Summary |
|---|---|---|
| `balanced` | `challenge` | Identical to `DefaultPolicy()` |
| `strict` | `challenge` | Blocks training/scanners, allows low-risk humans, limits verified crawlers, challenges unverified non-humans with `Harder: 1`, challenges the rest |
| `privacy` | `challenge` | Balanced behavior but uses no `country`, `asn`, `ip`, `network`, `cidr`, or `in_list` data; flags only `risk >= 80` |
| `permissive` | `allow` | No rules; everything is allowed |

### Default (balanced) policy

Rules in slice order (all `Priority: 0`, all enabled):

| # | Rule ID | Expression | Action |
|---|---|---|---|
| 1 | `block-ai-training` | `req.agent_class == "ai_training"` | `block` |
| 2 | `challenge-scanner` | `req.agent_class == "scanner"` | `challenge` (`auto`) |
| 3 | `challenge-http-library` | `req.agent_class == "http_library"` | `challenge` (`auto`) |
| 4 | `challenge-unverified-crawler` | `(req.agent_class == "search_engine" \|\| req.agent_class == "ai_search") && !req.agent_verified` | `challenge` (`auto`) |
| 5 | `limited-verified-crawler` | `(req.agent_class == "search_engine" \|\| req.agent_class == "ai_search") && req.agent_verified` | `limited` (60/min, 1200/hour, 20000/day) |
| 6 | `allow-human` | `req.agent_class == "human" && req.risk < 50` | `allow` |
| 7 | `flag-high-risk` | `req.risk >= 70` | `flag` |
| — | default | (no match) | `challenge` (`auto`, `Matched: false`) |

Consequences: humans with risk below 50 are allowed; humans with risk 50–69
fall through to the default challenge; humans with risk 70+ are flagged.
Unverified crawlers are challenged before the risk flag can catch them, while
verified crawlers are limited. Automated classes without a specific rule
(browser automation, unknown agents) fall through to challenge unless their
risk reaches 70.

### Strict policy

Rules in order: `block-ai-training`, `block-scanner`, `allow-human`
(`req.agent_class == "human" && req.risk < 50`), `limited-verified-crawler`
(30/min, 600/hour, 10000/day), `challenge-unverified`
(`req.agent_class != "human" && !req.agent_verified`, provider `auto`,
`Harder: 1`), default `challenge`. Human visitors at risk 50+ fall through to
the default challenge; verified non-human agents that are not crawlers also
fall through to the default challenge.

### Privacy policy

The privacy preset intentionally has no rules referencing `req.country`,
`req.asn`, `req.ip`, `req.network`, or shared lists, and no `in_list`/`cidr`
calls. It uses only `req.agent_class`, `req.agent_verified`, and the
server-observed `req.risk`. Its rules mirror balanced except the risk flag is
`req.risk >= 80`.

### Permissive policy

`DefaultAction: "allow"` with no rules; `Evaluate` returns `allow`,
`Matched: false`, and trace `default: allow`.

## Examples

Limited verified crawler:

```json
{
  "id": "limited-verified-crawler",
  "enabled": true,
  "expression": "(req.agent_class == \"search_engine\" || req.agent_class == \"ai_search\") && req.agent_verified",
  "action": "limited",
  "limits": {"per_minute": 60, "per_hour": 1200, "per_day": 20000},
  "reason": "verified crawler"
}
```

Challenge headless browsers with harder proof and regex:

```json
{
  "id": "harder-headless",
  "enabled": true,
  "expression": "req.user_agent.matches(\"(?i)(headlesschrome|phantomjs)\")",
  "action": "harder",
  "challenge_provider": "pow",
  "harder": 2,
  "reason": "headless browser fingerprint"
}
```

Weighted signal before a challenge:

```json
{
  "version": 1,
  "default_action": "challenge",
  "weights": {"risky-visitor": 25},
  "rules": [
    {
      "id": "risky-visitor",
      "enabled": true,
      "expression": "req.risk >= 60",
      "action": "weigh"
    },
    {
      "id": "challenge-risky",
      "enabled": true,
      "priority": 1,
      "expression": "req.risk >= 60",
      "action": "challenge",
      "challenge_provider": "pow",
      "harder": 1
    }
  ]
}
```

Here `Decision.Score` is `25` on the challenge decision. (If both had the same
priority, slice order would also place the weigh rule first; explicit priority
makes the intent independent of rule reordering.)

Shared lists and CIDRs:

```json
{
  "shared_lists": {
    "ai_crawlers": ["GPTBot", "CCBot", "ClaudeBot"],
    "office_ips": ["203.0.113.0/24", "198.51.100.7"]
  },
  "rules": [
    {
      "id": "block-ai-crawlers",
      "enabled": true,
      "expression": "in_list(req.user_agent, \"ai_crawlers\")",
      "action": "block"
    },
    {
      "id": "allow-office",
      "enabled": true,
      "expression": "cidr(req.ip, \"203.0.113.0/24\") && req.risk < 30",
      "action": "allow"
    }
  ]
}
```

More expressions:

```text
!req.agent_verified && req.agent_class != "human"
in_list(req.country, "sanctioned_countries")
req.method == "POST" && req.path.startsWith("/api/") && req.challenges_per_min > 20
req.solve_ms > 0 && req.solve_ms < 200 && req.agent_class == "browser_automation"
```

## Dashboard preview and simulation

`Parse` returns the exported AST (`*LiteralExpr`, `*FieldExpr`, `*UnaryExpr`,
`*BinaryExpr`, `*CallExpr`, `*MethodExpr`) for an editor to inspect or
simulate without re-parsing. `EvalExpression` is the quick path for a single
expression, and `Evaluate` returns the full ordered decision with `Trace` and
`Score`.

The wired v3 admin endpoints are authenticated, same-origin/CSRF-protected
(read-only) routes:

```text
POST /api/v1/admin/sites/{id}/policies/evaluate
GET  /api/v1/admin/policies/presets
```

Evaluate request body:
`{"policy": <optional draft Policy>, "request": <Request>, "expression": "<optional single expression>"}`
(site id from the path overrides `request.site_id`). With an `expression` the
response is `{"expression", "matched", "expression_error"?}` from
`EvalExpression`; otherwise `{"decision": <Decision>}` from `Evaluate`. Invalid
policies return `422 validation_failed` with the `Validate` error. Presets are
returned as `{"presets": {"balanced": …, "strict": …, "privacy": …,
"permissive": …}}`. The handlers are pure (no storage writes, no challenge
issuance, no rate-limit consumption).

A site stores rules in its site config under `policies` (same JSON shape as
`Policy` above: `version`, `default_action`, `rules`, `shared_lists`, `weights`).
Version `0`/absent disables the rules engine. Wiring validates on save via
`domain.Validate`/`policy.Validate`, builds `Request` from server-observed
values, and the **risk block band still wins before policy evaluation**: a
request in the block band is blocked with `429 risk_blocked` regardless of a
policy `allow`. A policy `allow`/`limited` rule also cannot downgrade a risk
challenge/strong band or the hardened first-visit tier: the engine only issues
a policy token when risk is in the passive/monitor band, the action assurance
floor permits ≤1, the fingerprint is not suspicious, and (in production) the
client identity is already verified/trusted. New or unknown clients still pay
the ticket PoW plus the strong first-visit visual challenge, regardless of
client-reported browser/fingerprint telemetry. Preview must never drive enforcement: preview results and
client-supplied request fields are for editors only; do not let an unvalidated
draft policy or client-reported risk bypass live gating.

## Wiring notes

- Build `Request` at the gate from trusted request context; set `Now` from the
  server clock. Keep `Risk` and `AgentVerified` server-derived (see
  `AGENTS.md` guardrails).
- Map `Decision.Action` to the engine action enum, `Decision.ChallengeProvider`
  (empty/`auto` means site default), `Decision.Harder` as the extra difficulty
  exponent, and `Decision.Limits` for the rate limiter.
- Site config `policies` stores the policy with `Version: 1` (absent/0 disables it); call `Validate` on every save/import and
  fail closed (reject the update) on validation errors.
- `DefaultPolicy()` and `Preset(...)` return fresh values; treat policies as
  immutable once enforced since `Evaluate` may run concurrently on one value.
- Keep the package free of HTTP, SQLite, or template imports; it is pure data
  and logic.
