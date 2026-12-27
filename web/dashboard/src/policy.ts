// Pure expression-based policy evaluator, presets and shared-list parsing.
// Used by the Access rule preview as a local fallback when the API is down,
// and unit-tested directly. No DOM or network access.

import { POLICY_ACTIONS, clone, type PolicyAction, type PolicyConfig, type PolicyEvaluation, type PolicyRule, type PolicyRuleTrace } from "./data";

// ---------------------------------------------------------------------------
// Presets
// ---------------------------------------------------------------------------

export type PolicyPresetId = "balanced" | "strict" | "privacy" | "permissive";

export function newRule(id: string, partial: Partial<PolicyRule> = {}, priority = 1): PolicyRule {
  const { limits: partialLimits, ...rest } = partial;
  return {
    id,
    description: "",
    priority,
    enabled: true,
    expression: "",
    action: "challenge",
    weight: 1,
    challenge_provider: "",
    harder: 1,
    reason: "",
    ...rest,
    limits: { per_minute: 60, per_hour: 1000, per_day: 10000, ...(partialLimits ?? {}) },
  };
}

function preset(id: PolicyPresetId, ruleIds: string[], defaultAction: PolicyAction, rules: Partial<PolicyRule>[], shared: Record<string, string[]> = {}): PolicyConfig {
  void id;
  return {
    version: 1,
    default_action: defaultAction,
    rules: rules.map((r, i) => newRule(ruleIds[i] ?? `rule_${i + 1}`, r, i + 1)),
    shared_lists: shared,
    weights: {},
  };
}

export const POLICY_PRESETS: { id: PolicyPresetId; label: string; description: string; build: () => PolicyConfig }[] = [
  {
    id: "balanced",
    label: "Balanced",
    description: "Approve quiet traffic, challenge mid-risk and block obvious automation.",
    build: () =>
      preset(
        "balanced",
        ["allow_low_risk", "allow_verified", "block_automation", "step_up_high_risk"],
        "challenge",
        [
          { id: "allow_low_risk", description: "Low-risk visitors pass without friction", expression: 'risk < 20 && agent_class == ""', action: "allow", reason: "low risk human" },
          { id: "limit_verified", description: "Rate-limit verified crawlers instead of blocking them", expression: 'agent_class == "search_engine" && agent_verified == true', action: "limited", reason: "verified crawler", limits: { per_minute: 60, per_hour: 1000, per_day: 10000 } },
          { id: "block_automation", description: "Block high risk and AI training crawlers", expression: 'risk >= 80 || agent_class == "ai_training"', action: "block", reason: "automated client" },
          { id: "step_up_high_risk", description: "Harder challenge for elevated risk", expression: "risk >= 60", action: "harder", challenge_provider: "auto", harder: 2, reason: "elevated risk score" },
        ],
        { allow_countries: ["IN", "DE", "US", "GB"], trusted_networks: ["10.0.0.0/8"] },
      ),
  },
  {
    id: "strict",
    label: "Strict",
    description: "Challenge almost everyone, block elevated risk and automation.",
    build: () =>
      preset(
        "strict",
        ["block_high_risk", "challenge_automation", "harder_new_sessions"],
        "challenge",
        [
          { id: "block_high_risk", description: "Block high risk or proxied traffic", expression: 'risk >= 60 || network == "proxy"', action: "block", reason: "high risk score" },
          { id: "maze_automation", description: "Maze suspected browser automation", expression: 'agent_class == "browser_automation"', action: "maze", reason: "automation suspected" },
          { id: "harder_elevated", description: "Raise difficulty whenever risk is elevated", expression: "risk >= 25", action: "harder", harder: 3, reason: "elevated risk score" },
        ],
        { block_countries: [], deny_networks: [] },
      ),
  },
  {
    id: "privacy",
    label: "Privacy-first",
    description: "Avoid tracking; rely on request-local signals and step up only when needed.",
    build: () =>
      preset(
        "privacy",
        ["allow_quiet", "flag_tracking", "step_up_login"],
        "challenge",
        [
          { id: "allow_quiet", description: "Allow low-risk traffic without history", expression: "risk < 30", action: "allow", reason: "low request-local risk" },
          { id: "flag_network", description: "Flag anonymizing networks instead of blocking", expression: 'network == "vpn" && risk >= 40', action: "flag", reason: "privacy signal" },
          { id: "step_up_login", description: "Harder verification on sensitive routes", expression: 'path == "/login" && risk >= 40', action: "harder", challenge_provider: "pow", harder: 2, reason: "sensitive route" },
        ],
        { allow_countries: ["DE", "FR", "NL", "CA"], do_not_track: ["*"] },
      ),
  },
  {
    id: "permissive",
    label: "Permissive",
    description: "Mostly allow traffic and only block the clearest abuse.",
    build: () =>
      preset(
        "permissive",
        ["block_clear_abuse", "limit_bursts"],
        "allow",
        [
          { id: "block_clear_abuse", description: "Block clear abuse", expression: "risk >= 90", action: "block", reason: "clear abuse" },
          { id: "limit_bursts", description: "Limit bursts from one network", expression: "challenges_per_min >= 30", action: "limited", reason: "burst rate" },
        ],
        { allow_countries: [], trusted_networks: [] },
      ),
  },
];

export function policyPreset(id: string): PolicyConfig | null {
  const found = POLICY_PRESETS.find((p) => p.id === id);
  return found ? clone(found.build()) : null;
}

// ---------------------------------------------------------------------------
// Shared list parsing
// ---------------------------------------------------------------------------

export function parseSharedLists(text: string): { ok: true; value: Record<string, string[]> } | { ok: false; message: string } {
  const trimmed = text.trim();
  if (!trimmed) return { ok: true, value: {} };
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { ok: false, message: "Shared lists must be valid JSON, e.g. {\"allow_countries\":[\"IN\",\"DE\"]}." };
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, message: "Shared lists must be a JSON object mapping list names to arrays of strings." };
  }
  const out: Record<string, string[]> = {};
  for (const [name, value] of Object.entries(parsed as Record<string, unknown>)) {
    if (!/^[A-Za-z0-9_.-]{1,40}$/.test(name)) return { ok: false, message: `List name “${name}” must be 1–40 letters, digits or _ . - characters.` };
    if (!Array.isArray(value) || !value.every((v) => typeof v === "string")) return { ok: false, message: `List “${name}” must be an array of strings.` };
    if (value.length > 500) return { ok: false, message: `List “${name}” must have at most 500 entries.` };
    out[name] = value.map((v) => v.trim()).filter((v) => v !== "");
  }
  if (Object.keys(out).length > 40) return { ok: false, message: "Use at most 40 shared lists." };
  return { ok: true, value: out };
}

export function formatSharedLists(lists: Record<string, string[]>): string {
  return Object.keys(lists).length === 0 ? "{}" : JSON.stringify(lists, null, 2);
}

export function parseWeights(text: string): { ok: true; value: Record<string, number> } | { ok: false; message: string } {
  const trimmed = text.trim();
  if (!trimmed) return { ok: true, value: {} };
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { ok: false, message: "Weights must be valid JSON, e.g. {\"risk.score\": 1.5}." };
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, message: "Weights must be a JSON object mapping signal names to numbers." };
  }
  const out: Record<string, number> = {};
  for (const [name, value] of Object.entries(parsed as Record<string, unknown>)) {
    if (!/^[A-Za-z0-9_.:-]{1,64}$/.test(name)) return { ok: false, message: `Weight key “${name}” must be 1–64 letters, digits or _ . : - characters.` };
    if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || value > 10) return { ok: false, message: `Weight “${name}” must be a number between 0 and 10.` };
    out[name] = value;
  }
  return { ok: true, value: out };
}

export function formatWeights(weights: Record<string, number>): string {
  return Object.keys(weights).length === 0 ? "{}" : JSON.stringify(weights, null, 2);
}

// ---------------------------------------------------------------------------
// Expression evaluator
// ---------------------------------------------------------------------------

type Token = { kind: "ident" | "number" | "string" | "op" | "lparen" | "rparen" | "comma"; value: string };

function tokenize(input: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  while (i < input.length) {
    const ch = input[i]!;
    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }
    if (ch === "(") {
      tokens.push({ kind: "lparen", value: ch });
      i += 1;
      continue;
    }
    if (ch === ")") {
      tokens.push({ kind: "rparen", value: ch });
      i += 1;
      continue;
    }
    if (ch === ",") {
      tokens.push({ kind: "comma", value: ch });
      i += 1;
      continue;
    }
    const two = input.slice(i, i + 2);
    if (["==", "!=", ">=", "<=", "&&", "||"].includes(two)) {
      tokens.push({ kind: "op", value: two });
      i += 2;
      continue;
    }
    if ("!<>".includes(ch)) {
      tokens.push({ kind: "op", value: ch });
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const quote = ch;
      let j = i + 1;
      let out = "";
      while (j < input.length && input[j] !== quote) {
        if (input[j] === "\\" && j + 1 < input.length) {
          out += input[j + 1];
          j += 2;
        } else {
          out += input[j];
          j += 1;
        }
      }
      if (j >= input.length) throw new Error("Unterminated string literal");
      tokens.push({ kind: "string", value: out });
      i = j + 1;
      continue;
    }
    if (/[0-9]/.test(ch)) {
      let j = i;
      while (j < input.length && /[0-9.]/.test(input[j]!)) j += 1;
      tokens.push({ kind: "number", value: input.slice(i, j) });
      i = j;
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      let j = i;
      while (j < input.length && /[A-Za-z0-9_.-]/.test(input[j]!)) j += 1;
      tokens.push({ kind: "ident", value: input.slice(i, j) });
      i = j;
      continue;
    }
    throw new Error(`Unexpected character “${ch}” at position ${i + 1}`);
  }
  return tokens;
}

type Value = string | number | boolean | null | undefined;

function lookup(context: Record<string, unknown>, path: string): Value {
  if (path === "true") return true;
  if (path === "false") return false;
  if (path === "null") return null;
  const parts = path.split(".");
  let cur: unknown = context;
  for (const part of parts) {
    if (cur === null || typeof cur !== "object" || !(part in (cur as Record<string, unknown>))) return undefined;
    cur = (cur as Record<string, unknown>)[part];
  }
  if (typeof cur === "string" || typeof cur === "number" || typeof cur === "boolean") return cur;
  return cur === null ? null : undefined;
}

function truthy(v: Value): boolean {
  return Boolean(v);
}

class Parser {
  private pos = 0;
  constructor(
    private tokens: Token[],
    private context: Record<string, unknown>,
  ) {}

  private peek(): Token | undefined {
    return this.tokens[this.pos];
  }
  private take(): Token | undefined {
    return this.tokens[this.pos++];
  }
  private matchOp(value: string): boolean {
    const t = this.peek();
    if (t && t.kind === "op" && t.value === value) {
      this.pos += 1;
      return true;
    }
    return false;
  }

  parse(): Value {
    const v = this.parseOr();
    if (this.pos < this.tokens.length) throw new Error(`Unexpected token “${this.tokens[this.pos]!.value}”`);
    return v;
  }

  private parseOr(): Value {
    let left = this.parseAnd();
    while (this.matchOp("||")) {
      const right = this.parseAnd();
      left = truthy(left) || truthy(right);
    }
    return left;
  }

  private parseAnd(): Value {
    let left = this.parseNot();
    while (this.matchOp("&&")) {
      const right = this.parseNot();
      left = truthy(left) && truthy(right);
    }
    return left;
  }

  private parseNot(): Value {
    if (this.matchOp("!")) return !truthy(this.parseNot());
    return this.parseCompare();
  }

  private parseCompare(): Value {
    const left = this.parsePrimary();
    const t = this.peek();
    if (t && t.kind === "op" && ["==", "!=", ">", "<", ">=", "<="].includes(t.value)) {
      this.pos += 1;
      const right = this.parsePrimary();
      return compare(left, right, t.value);
    }
    return left;
  }

  private parsePrimary(): Value {
    const t = this.take();
    if (!t) throw new Error("Unexpected end of expression");
    if (t.kind === "lparen") {
      const v = this.parseOr();
      const close = this.take();
      if (!close || close.kind !== "rparen") throw new Error("Missing closing parenthesis");
      return v;
    }
    if (t.kind === "number") return Number(t.value);
    if (t.kind === "string") return t.value;
    if (t.kind === "ident") return lookup(this.context, t.value);
    throw new Error(`Unexpected token “${t.value}”`);
  }
}

function compare(a: Value, b: Value, op: string): boolean {
  if (op === "==") return a === b || (a === undefined && b === null) || (a === null && b === undefined);
  if (op === "!=") return !(a === b || (a === undefined && b === null) || (a === null && b === undefined));
  if (typeof a === "number" && typeof b === "number") {
    if (op === ">") return a > b;
    if (op === "<") return a < b;
    if (op === ">=") return a >= b;
    if (op === "<=") return a <= b;
  } else if (typeof a === "string" && typeof b === "string") {
    if (op === ">") return a > b;
    if (op === "<") return a < b;
    if (op === ">=") return a >= b;
    if (op === "<=") return a <= b;
  }
  return false;
}

/** Evaluate one expression against a context object. Throws on syntax errors. */
export function evaluateExpression(expression: string, context: Record<string, unknown>): Value {
  const tokens = tokenize(expression);
  if (tokens.length === 0) return false;
  return new Parser(tokens, context).parse();
}

const ACTION_SET = new Set<string>(POLICY_ACTIONS.map((a) => a.value));

/**
 * Evaluate policies in order. Disabled rules are skipped; the first enabled
 * rule whose expression evaluates truthy decides the action. Invalid
 * expressions never match and are surfaced in the trace with an error.
 */
export function evaluatePolicy(policies: PolicyConfig, context: Record<string, unknown>): PolicyEvaluation {
  const trace: PolicyRuleTrace[] = [];
  let decision: PolicyEvaluation = {
    action: policies.default_action,
    matched: false,
    rule_id: "",
    reason: "No rule matched — default action applied.",
    challenge_provider: "",
    harder: 0,
    score: 0,
    trace,
    default_action: policies.default_action,
  };
  for (let i = 0; i < policies.rules.length; i++) {
    const rule = policies.rules[i]!;
    let matched = false;
    let error = "";
    if (rule.enabled) {
      if (!rule.expression.trim()) {
        error = "Expression is empty";
      } else {
        try {
          matched = truthy(evaluateExpression(rule.expression, context));
        } catch (err) {
          error = err instanceof Error ? err.message : "Invalid expression";
        }
      }
    }
    trace.push({
      index: i,
      id: rule.id,
      description: rule.description,
      enabled: rule.enabled,
      expression: rule.expression,
      matched,
      action: rule.action,
      reason: rule.reason,
      error,
    });
    if (matched && rule.enabled && !decision.rule_id) {
      const action = ACTION_SET.has(rule.action) ? rule.action : policies.default_action;
      decision = {
        action,
        matched: true,
        rule_id: rule.id,
        reason: rule.reason || rule.description || `Matched rule ${rule.id}.`,
        challenge_provider: rule.challenge_provider,
        harder: rule.harder,
        score: Number(context.risk && typeof (context.risk as Record<string, unknown>).score === "number" ? (context.risk as Record<string, unknown>).score : 0),
        trace,
        default_action: policies.default_action,
      };
    }
    if (matched && rule.enabled) break;
  }
  return decision;
}

/** Preset the rule preview textarea starts with. */
export const SAMPLE_POLICY_CONTEXT = JSON.stringify(
  {
    site_id: "site_nimbus",
    action: "login",
    hostname: "app.example.com",
    path: "/login",
    method: "POST",
    user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
    browser: "Chrome",
    os: "Windows",
    device: "desktop",
    origin: "https://app.example.com",
    language: "en-US",
    country: "IN",
    asn: 64512,
    network: "residential",
    ip: "203.0.113.10",
    trust_state: "untrusted",
    agent_class: "",
    agent_verified: false,
    risk: 42,
    solve_ms: 2400,
    challenges_per_min: 4,
    visitor_id: "vis_7f3a9c21",
    headers: { accept_language: "en-US", sec_fetch_site: "same-origin" },
  },
  null,
  2,
);
