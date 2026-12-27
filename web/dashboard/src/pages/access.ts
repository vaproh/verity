// Access: action policies, agent policy, traffic mode and integrity checks.
// Action + agent policies share one save bar and PATCH only dirty sections.

import { api, errorMessage } from "../api";
import {
  AGENT_ACTIONS,
  AGENT_CATEGORIES,
  BIND_REMOTEIP_OPTIONS,
  CHALLENGE_PROVIDERS,
  INTEGRITY_KINDS,
  MIN_ASSURANCE_OPTIONS,
  POLICY_ACTIONS,
  POLICY_DEFAULT_ACTIONS,
  POLICY_PROVIDERS,
  TRAFFIC_MODES,
  clone,
  defaultActionPolicy,
  defaultAgentPolicy,
  defaultPolicyConfig,
  type PolicyConfig as PolicyConfigType,
  type ActionPolicies,
  type ActionPolicy,
  type AgentPolicy,
  type AgentRule,
  type AgentSimulation,
  type AgentSummary,
  type IntegrityItem,
  type IntegrityKind,
  type PolicyAction,
  type PolicyEvaluation,
  type TrafficMode,
  type TrafficState,
} from "../data";
import { POLICY_PRESETS, SAMPLE_POLICY_CONTEXT, evaluateExpression, evaluatePolicy, formatSharedLists, formatWeights, parseSharedLists, parseWeights, policyPreset } from "../policy";
import { fmtDate, fmtNumber, isValidIp, parseFloatStrict, parseIntStrict, truncateMiddle } from "../format";
import { store } from "../store";
import type { PageCtx } from "../types";
import {
  btn,
  callout,
  card,
  copyButton,
  errorState,
  field,
  h,
  iconBtn,
  input,
  loadingBlock,
  pageHead,
  pill,
  replace,
  segmented,
  selectBox,
  setBusy,
  setFieldError,
  textarea,
  toast,
  toggle,
} from "../ui";
import { noSiteState } from "./shared";

interface PolicyDraft {
  min_assurance: string;
  token_ttl_seconds: string;
  bind_remoteip: string;
  max_per_minute: string;
  max_per_hour: string;
  max_per_day: string;
}

interface ActionOverrideDraft {
  name: string;
  policy: PolicyDraft;
}

interface ActionPolicyDraft {
  default: PolicyDraft;
  actions: ActionOverrideDraft[];
}

interface RuleDraft {
  category: string;
  crawler: string;
  verified: string;
  action: string;
  per_minute: string;
  per_day: string;
  challenge_provider: string;
}

interface AgentPolicyDraft {
  enabled: boolean;
  default_action: string;
  default_challenge_provider: string;
  rules: RuleDraft[];
}

interface PolicyRuleDraft {
  id: string;
  description: string;
  enabled: boolean;
  expression: string;
  action: string;
  weight: string;
  challenge_provider: string;
  harder: string;
  per_minute: string;
  per_hour: string;
  per_day: string;
  reason: string;
}

interface PoliciesDraft {
  default_action: string;
  rules: PolicyRuleDraft[];
  shared_text: string;
  weights_text: string;
}

interface AccessDraft {
  action: ActionPolicyDraft;
  agent: AgentPolicyDraft;
  policies: PoliciesDraft;
}

const POLICY_TONES: Record<string, "ok" | "accent" | "warn" | "danger" | "teal" | "neutral"> = {
  allow: "ok",
  challenge: "warn",
  block: "danger",
  flag: "teal",
  harder: "accent",
  limited: "accent",
  maze: "warn",
  weigh: "teal",
};

const ACTION_NAME_RE = /^[A-Za-z0-9_.:-]{1,64}$/;
const SAMPLE_CHROME_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const AGENT_ACTION_TONES: Record<string, "ok" | "accent" | "warn" | "danger"> = {
  allow: "ok",
  limited: "accent",
  challenge: "warn",
  block: "danger",
};
const ACTION_CATEGORY_LABELS: Record<string, string> = {
  ai_search: "AI search",
  ai_training: "AI training",
  ai_crawler_other: "AI crawler (other)",
  search_engine: "Search engine",
  browser_automation: "Browser automation",
  scanner: "Scanner",
  http_library: "HTTP library",
  unknown_agent: "Unknown agent",
};

function policyDraft(p: ActionPolicy): PolicyDraft {
  return {
    min_assurance: p.min_assurance,
    token_ttl_seconds: String(p.token_ttl_seconds),
    bind_remoteip: p.bind_remoteip,
    max_per_minute: String(p.max_per_minute),
    max_per_hour: String(p.max_per_hour),
    max_per_day: String(p.max_per_day),
  };
}

function actionDraft(ap: ActionPolicies): ActionPolicyDraft {
  return {
    default: policyDraft(ap.default),
    actions: Object.entries(ap.actions).map(([name, p]) => ({ name, policy: policyDraft(p) })),
  };
}

function ruleDraft(r: AgentRule): RuleDraft {
  return {
    category: r.match.category ?? "",
    crawler: r.match.crawler ?? "",
    verified: r.match.verified === true ? "true" : r.match.verified === false ? "false" : "",
    action: r.action,
    per_minute: r.limits?.per_minute !== undefined ? String(r.limits.per_minute) : "60",
    per_day: r.limits?.per_day !== undefined ? String(r.limits.per_day) : "10000",
    challenge_provider: r.challenge_provider ?? "pow",
  };
}

function agentDraft(ap: AgentPolicy): AgentPolicyDraft {
  return {
    enabled: ap.enabled,
    default_action: ap.default_action,
    default_challenge_provider: ap.default_challenge_provider,
    rules: ap.rules.map(ruleDraft),
  };
}

function policyDraftFromConfig(p: PolicyConfigType): PoliciesDraft {
  return {
    default_action: p.default_action,
    rules: p.rules.map((r) => ({
      id: r.id,
      description: r.description,
      enabled: r.enabled,
      expression: r.expression,
      action: r.action,
      weight: String(r.weight),
      challenge_provider: r.challenge_provider,
      harder: String(r.harder),
      per_minute: String(r.limits.per_minute),
      per_hour: String(r.limits.per_hour),
      per_day: String(r.limits.per_day),
      reason: r.reason,
    })),
    shared_text: formatSharedLists(p.shared_lists),
    weights_text: formatWeights(p.weights),
  };
}

function newPolicyRuleDraft(index: number): PolicyRuleDraft {
  return {
    id: `rule_${Date.now().toString(36)}_${index}`,
    description: "",
    enabled: true,
    expression: "",
    action: "challenge",
    weight: "1",
    challenge_provider: "",
    harder: "1",
    per_minute: "60",
    per_hour: "1000",
    per_day: "10000",
    reason: "",
  };
}

function policiesCompareKey(p: PoliciesDraft): string {
  return JSON.stringify(p);
}

function policyConfigFromDraft(d: PoliciesDraft): PolicyConfigType {
  const shared = parseSharedLists(d.shared_text);
  const weights = parseWeights(d.weights_text);
  const int = (raw: string, fallback: number): number => {
    const n = parseIntStrict(raw);
    return Number.isNaN(n) ? fallback : Math.max(0, Math.min(1_000_000, n));
  };
  return {
    version: 1,
    default_action: d.default_action as PolicyAction,
    rules: d.rules.map((r, i) => {
      const weight = parseFloatStrict(r.weight);
      const harder = parseIntStrict(r.harder);
      return {
        id: r.id,
        description: r.description.trim(),
        priority: i + 1,
        enabled: r.enabled,
        expression: r.expression.trim(),
        action: r.action as PolicyAction,
        weight: Number.isNaN(weight) ? 1 : Math.min(10, Math.max(0, weight)),
        challenge_provider: r.challenge_provider,
        harder: Number.isNaN(harder) ? 0 : Math.min(5, Math.max(0, harder)),
        limits: {
          per_minute: int(r.per_minute, 60),
          per_hour: int(r.per_hour, 1000),
          per_day: int(r.per_day, 10000),
        },
        reason: r.reason.trim(),
      };
    }),
    shared_lists: shared.ok ? shared.value : {},
    weights: weights.ok ? weights.value : {},
  };
}

function validatePolicies(d: PoliciesDraft, errors: Record<string, string>): void {
  if (!POLICY_DEFAULT_ACTIONS.some((a) => a.value === d.default_action)) errors["policy.default_action"] = "Choose a valid default action.";
  if (d.rules.length > 50) errors["policy.rules"] = "Use at most 50 policy rules.";
  const seen = new Set<string>();
  d.rules.forEach((r, i) => {
    const prefix = `policy.rule.${i}`;
    if (!r.id || seen.has(r.id)) errors[`${prefix}.id`] = "Rule ids must be unique.";
    seen.add(r.id);
    const expr = r.expression.trim();
    if (!expr) errors[`${prefix}.expression`] = "Enter an expression for this rule.";
    else {
      try {
        evaluateExpression(expr, { risk: 0, agent_class: "", agent_verified: false, path: "/", headers: {} });
      } catch (err) {
        errors[`${prefix}.expression`] = err instanceof Error ? `Invalid expression: ${err.message}` : "Invalid expression.";
      }
    }
    if (!POLICY_ACTIONS.some((a) => a.value === r.action)) errors[`${prefix}.action`] = "Choose a valid action.";
    if (!POLICY_PROVIDERS.some((p) => p.value === r.challenge_provider)) errors[`${prefix}.challenge_provider`] = "Choose a valid challenge provider.";
    const harder = parseIntStrict(r.harder);
    if (Number.isNaN(harder) || harder < 0 || harder > 5) errors[`${prefix}.harder`] = "Enter a whole number from 0 to 5.";
    const weight = parseFloatStrict(r.weight);
    if (Number.isNaN(weight) || weight < 0 || weight > 10) errors[`${prefix}.weight`] = "Enter a number from 0 to 10.";
    for (const key of ["per_minute", "per_hour", "per_day"] as const) {
      const n = parseIntStrict(r[key]);
      if (Number.isNaN(n) || n < 0 || n > 1_000_000) errors[`${prefix}.${key}`] = "Enter a whole number from 0 to 1000000.";
    }
    if (r.description.length > 120) errors[`${prefix}.description`] = "Use at most 120 characters.";
    if (r.reason.length > 160) errors[`${prefix}.reason`] = "Use at most 160 characters.";
  });
  const shared = parseSharedLists(d.shared_text);
  if (!shared.ok) errors["policy.shared_lists"] = shared.message;
  const weights = parseWeights(d.weights_text);
  if (!weights.ok) errors["policy.weights"] = weights.message;
}

function policyFromDraft(d: PolicyDraft): ActionPolicy {
  return {
    min_assurance: d.min_assurance as ActionPolicy["min_assurance"],
    token_ttl_seconds: parseIntStrict(d.token_ttl_seconds),
    bind_remoteip: d.bind_remoteip as ActionPolicy["bind_remoteip"],
    max_per_minute: parseIntStrict(d.max_per_minute),
    max_per_hour: parseIntStrict(d.max_per_hour),
    max_per_day: parseIntStrict(d.max_per_day),
  };
}

function actionFromDraft(d: ActionPolicyDraft): ActionPolicies {
  const actions: Record<string, ActionPolicy> = {};
  for (const row of d.actions) actions[row.name.trim()] = policyFromDraft(row.policy);
  return { default: policyFromDraft(d.default), actions };
}

function agentFromDraft(d: AgentPolicyDraft): AgentPolicy {
  return {
    enabled: d.enabled,
    default_action: d.default_action as AgentPolicy["default_action"],
    default_challenge_provider: d.default_challenge_provider as AgentPolicy["default_challenge_provider"],
    rules: d.rules.map((r) => {
      const match: AgentRule["match"] = {};
      if (r.category) match.category = r.category;
      const crawler = r.crawler.trim();
      if (crawler) match.crawler = crawler;
      if (r.verified === "true") match.verified = true;
      else if (r.verified === "false") match.verified = false;
      const rule: AgentRule = { match, action: r.action as AgentRule["action"] };
      if (r.action === "limited") {
        rule.limits = { per_minute: parseIntStrict(r.per_minute), per_day: parseIntStrict(r.per_day) };
      }
      if (r.action === "challenge") rule.challenge_provider = r.challenge_provider as AgentRule["challenge_provider"];
      return rule;
    }),
  };
}

function validatePolicy(prefix: string, p: PolicyDraft, errors: Record<string, string>): void {
  if (!MIN_ASSURANCE_OPTIONS.some((o) => o.value === p.min_assurance)) errors[`${prefix}.min_assurance`] = "Choose a valid minimum assurance.";
  const ttl = parseIntStrict(p.token_ttl_seconds);
  if (Number.isNaN(ttl) || ttl < 5 || ttl > 900) errors[`${prefix}.token_ttl_seconds`] = "Enter a whole number from 5 to 900 seconds.";
  if (!BIND_REMOTEIP_OPTIONS.some((o) => o.value === p.bind_remoteip)) errors[`${prefix}.bind_remoteip`] = "Choose a valid client IP binding.";
  for (const key of ["max_per_minute", "max_per_hour", "max_per_day"] as const) {
    const n = parseIntStrict(p[key]);
    if (Number.isNaN(n) || n < 0 || n > 1_000_000) errors[`${prefix}.${key}`] = "Enter a whole number from 0 to 1000000 (0 = unlimited).";
  }
}

function validateDraft(draft: AccessDraft): Record<string, string> {
  const errors: Record<string, string> = {};
  const action = draft.action;
  const agent = draft.agent;
  validatePolicies(draft.policies, errors);

  validatePolicy("default", action.default, errors);
  const seen = new Set<string>();
  action.actions.forEach((row, i) => {
    const prefix = `action.${i}`;
    const name = row.name.trim();
    if (!name) errors[`${prefix}.name`] = "Enter an action name.";
    else if (!ACTION_NAME_RE.test(name)) errors[`${prefix}.name`] = "Use 1–64 letters, digits or _ . : -.";
    else if (seen.has(name)) errors[`${prefix}.name`] = "This action already has an override.";
    if (name) seen.add(name);
    validatePolicy(prefix, row.policy, errors);
  });

  if (!AGENT_ACTIONS.some((o) => o.value === agent.default_action)) errors["agent.default_action"] = "Choose a valid default action.";
  if (!CHALLENGE_PROVIDERS.some((o) => o.value === agent.default_challenge_provider)) {
    errors["agent.default_challenge_provider"] = "Choose a valid challenge provider.";
  }
  if (agent.rules.length > 50) errors["agent.rules"] = "Use at most 50 rules.";
  const categories: readonly string[] = AGENT_CATEGORIES;
  agent.rules.forEach((r, i) => {
    const prefix = `rule.${i}`;
    if (r.category && !categories.includes(r.category)) errors[`${prefix}.category`] = "Choose a valid category.";
    const crawler = r.crawler.trim();
    if (!r.category && !crawler && !r.verified) errors[`${prefix}.category`] = "Choose a category, crawler pattern or verified state.";
    if (crawler.length > 64) errors[`${prefix}.crawler`] = "Use at most 64 characters.";
    else if (crawler && !/^[a-zA-Z0-9_.-]+$/.test(crawler)) errors[`${prefix}.crawler`] = "Use letters, digits or _ . - only.";
    if (!["", "true", "false"].includes(r.verified)) errors[`${prefix}.verified`] = "Choose a valid verification filter.";
    if (!AGENT_ACTIONS.some((o) => o.value === r.action)) errors[`${prefix}.action`] = "Choose a valid action.";
    if (r.action === "limited") {
      for (const key of ["per_minute", "per_day"] as const) {
        const n = parseIntStrict(r[key]);
        if (Number.isNaN(n) || n < 0 || n > 1_000_000) errors[`${prefix}.${key}`] = "Enter a whole number from 0 to 1000000.";
      }
    }
    if (r.action === "challenge" && !CHALLENGE_PROVIDERS.some((o) => o.value === r.challenge_provider)) {
      errors[`${prefix}.challenge_provider`] = "Choose a valid challenge provider.";
    }
  });

  return errors;
}

function newRuleDraft(): RuleDraft {
  return { category: "", crawler: "", verified: "", action: "challenge", per_minute: "60", per_day: "10000", challenge_provider: "pow" };
}

export function mount(ctx: PageCtx): void {
  const page = h("div", { class: "page" });
  ctx.root.append(page);
  const selected = store.selectedSite();
  const head = pageHead({
    overline: "Configure · Access",
    title: "Access",
    lede: selected
      ? `Verification requirements, agent policy, traffic mode and integrity checks for ${selected.name}.`
      : "Set verification requirements, agent policy, traffic mode and integrity checks for a site.",
  });
  if (!selected) {
    page.append(head, noSiteState(ctx.navigate, "access settings"));
    return;
  }
  const siteId = selected.id;

  const alertHost = h("div");
  const formHost = h("div", { class: "stack" });
  const trafficHost = h("div");
  const integrityHost = h("div");
  const summaryHost = h("div");
  const simulatorHost = h("div");

  const statusDot = h("span", { class: "save-bar__dot" });
  const statusText = h("span", { text: "All changes saved" });
  const statusEl = h("div", { class: "save-bar__status save-bar__status--saved" }, statusDot, statusText);
  const discardBtn = btn("Discard", { variant: "ghost", icon: "refresh", disabled: true });
  const saveBtn = btn("Save changes", { variant: "primary", icon: "check", disabled: true });
  const saveBar = h(
    "div",
    { class: "save-bar", attrs: { role: "region", "aria-label": "Save access settings" } },
    statusEl,
    h("div", { class: "save-bar__actions" }, discardBtn, saveBtn),
  );
  const topSave = btn("Save changes", { variant: "primary", disabled: true });
  ctx.setTopAction(topSave);

  let draft: AccessDraft = {
    action: actionDraft({ default: defaultActionPolicy(), actions: {} }),
    agent: agentDraft(defaultAgentPolicy()),
    policies: policyDraftFromConfig(defaultPolicyConfig()),
  };
  let remotePresets: Record<string, PolicyConfigType> | null = null;
  let saved: AccessDraft = clone(draft);
  let errors: Record<string, string> = {};
  let serverError: string | null = null;
  let saving = false;
  let traffic: TrafficState = { mode: "normal", auto: true };
  let trafficBusy = false;
  let integrityItems: IntegrityItem[] = [];
  let integrityError: string | null = null;
  let integrityLoading = true;
  let lastCreated: IntegrityItem | null = null;
  let formLabel = "";
  let formKind: IntegrityKind = "field";
  let createError: string | null = null;
  let creating = false;
  let deletingId: string | null = null;
  let agentSummary: AgentSummary | null = null;
  let summaryLoading = true;
  let summaryError: string | null = null;
  let simUa = SAMPLE_CHROME_UA;
  let simIp = "203.0.113.10";
  let simErrors: { ua?: string; ip?: string } = {};
  let simResult: AgentSimulation | null = null;
  let simServerError: string | null = null;
  let simBusy = false;
  let evalContextText = SAMPLE_POLICY_CONTEXT;
  let evalResult: PolicyEvaluation | null = null;
  let evalSource: "api" | "local" | null = null;
  let evalError: string | null = null;
  let evalBusy = false;
  let evalNote = "";

  const fieldRefs = new Map<string, HTMLElement>();

  const actionDirty = (): boolean => JSON.stringify(draft.action) !== JSON.stringify(saved.action);
  const agentDirty = (): boolean => JSON.stringify(draft.agent) !== JSON.stringify(saved.agent);
  const policyDirty = (): boolean => policiesCompareKey(draft.policies) !== policiesCompareKey(saved.policies);
  const isDirty = (): boolean => actionDirty() || agentDirty() || policyDirty();

  const updateBar = (): void => {
    const dirty = isDirty();
    const blocked = saving || !dirty;
    saveBtn.disabled = blocked;
    topSave.disabled = blocked;
    discardBtn.disabled = blocked;
    const errorCount = Object.keys(errors).length;
    if (saving) {
      statusEl.className = "save-bar__status";
      statusText.textContent = "Saving changes…";
    } else if (serverError) {
      statusEl.className = "save-bar__status save-bar__status--error";
      statusText.textContent = "Couldn’t save — see the message above";
    } else if (errorCount > 0) {
      statusEl.className = "save-bar__status save-bar__status--error";
      const first = Object.values(errors)[0] ?? "Fix the highlighted settings";
      statusText.textContent = errorCount === 1 ? first : `Fix ${errorCount} highlighted settings`;
    } else if (dirty) {
      statusEl.className = "save-bar__status save-bar__status--dirty";
      statusText.textContent = "Unsaved changes";
    } else {
      statusEl.className = "save-bar__status save-bar__status--saved";
      statusText.textContent = "All changes saved";
    }
  };

  const onEdit = (key: string): void => {
    if (key in errors) {
      delete errors[key];
      const ref = fieldRefs.get(key);
      if (ref) setFieldError(ref, null);
    }
    if (serverError) serverError = null;
    alertHost.replaceChildren();
    updateBar();
  };

  const clearPrefixErrors = (prefix: string): void => {
    for (const key of Object.keys(errors)) if (key.startsWith(prefix)) delete errors[key];
  };

  const showAlert = (kind: "danger" | "warn", title: string, lines: string[]): void => {
    const body =
      lines.length === 1
        ? lines[0]!
        : h("ul", { style: { margin: "0", paddingLeft: "18px" } }, lines.map((l) => h("li", { text: l })));
    replace(alertHost, callout(kind, title, body));
    alertHost.scrollIntoView({ block: "nearest" });
  };

  // ---- Render action + agent policy cards ------------------------------------

  const renderForm = (focusKey?: string): void => {
    fieldRefs.clear();
    const action = draft.action;
    const agent = draft.agent;

    const attachError = (key: string, el: HTMLElement): HTMLElement => {
      fieldRefs.set(key, el);
      if (errors[key]) setFieldError(el, errors[key]!);
      return el;
    };

    const numberInput = (opts: {
      value: string;
      min: number;
      max: number;
      step?: number;
      onInput: (value: string) => void;
    }): HTMLInputElement =>
      input({
        type: "number",
        value: opts.value,
        min: opts.min,
        max: opts.max,
        step: opts.step ?? 1,
        inputmode: opts.step !== undefined && opts.step !== 1 ? "decimal" : "numeric",
        onInput: (ev) => opts.onInput((ev.target as HTMLInputElement).value),
      });

    const segField = (key: string, label: string, options: { value: string; label: string }[], value: string, onChange: (v: string) => void, hint?: string): HTMLElement => {
      const handle = segmented<string>({
        options,
        value,
        ariaLabel: label,
        onChange: (v) => {
          onChange(v);
          onEdit(key);
        },
      });
      const el = h(
        "div",
        { class: "field" },
        h("span", { class: "field__label", text: label }),
        handle.el,
        hint ? h("p", { class: "field__hint", text: hint }) : null,
        h("p", { class: "field__error", hidden: true }),
      );
      return attachError(key, el);
    };

    const selectField = (
      key: string,
      label: string,
      value: string,
      options: { value: string; label: string }[],
      onChange: (v: string, select: HTMLSelectElement) => void,
      hint?: string,
      disabled = false,
    ): HTMLElement => {
      let select!: HTMLSelectElement;
      select = selectBox({
        value,
        options,
        disabled,
        onChange: () => onChange(select.value, select),
      });
      return attachError(key, field({ label, control: select, hint }));
    };

    const policyEditor = (prefix: string, p: PolicyDraft, segmentedControls: boolean): HTMLElement[] => {
      const minOptions = MIN_ASSURANCE_OPTIONS.map((o) => ({ value: o.value as string, label: o.label }));
      const bindOptions = BIND_REMOTEIP_OPTIONS.map((o) => ({ value: o.value as string, label: o.label }));
      const minKey = `${prefix}.min_assurance`;
      const bindKey = `${prefix}.bind_remoteip`;

      const minControl = segmentedControls
        ? segField(minKey, "Minimum assurance", minOptions, p.min_assurance, (v) => (p.min_assurance = v), "Lowest verification accepted before a token is issued.")
        : selectField(minKey, "Minimum assurance", p.min_assurance, minOptions, (v) => {
            p.min_assurance = v;
            onEdit(minKey);
          });
      const bindControl = segmentedControls
        ? segField(bindKey, "Client IP binding", bindOptions, p.bind_remoteip, (v) => (p.bind_remoteip = v), "Off accepts a token from any address. Exact binds it to one IP; Subnet to the client’s network.")
        : selectField(bindKey, "Client IP binding", p.bind_remoteip, bindOptions, (v) => {
            p.bind_remoteip = v;
            onEdit(bindKey);
          });

      const ttlKey = `${prefix}.token_ttl_seconds`;
      const ttlField = attachError(
        ttlKey,
        field({
          label: "Token TTL (seconds)",
          control: numberInput({
            value: p.token_ttl_seconds,
            min: 5,
            max: 900,
            onInput: (v) => {
              p.token_ttl_seconds = v;
              onEdit(ttlKey);
            },
          }),
          hint: "5–900 seconds. How long an issued token stays valid.",
        }),
      );

      const maxFields = (
        [
          ["max_per_minute", "Max tokens per minute", "60", "0 = unlimited."],
          ["max_per_hour", "Max tokens per hour", "1000", "0 = unlimited."],
          ["max_per_day", "Max tokens per day", "10000", "0 = unlimited."],
        ] as const
      ).map(([key, label, placeholder]) => {
        const fieldKey = `${prefix}.${key}`;
        const control = numberInput({
          value: p[key],
          min: 0,
          max: 1_000_000,
          onInput: (v) => {
            p[key] = v;
            onEdit(fieldKey);
          },
        });
        control.placeholder = placeholder;
        return attachError(fieldKey, field({ label, control, hint: "0 = unlimited." }));
      });

      return [minControl, ttlField, bindControl, ...maxFields];
    };

    // ---- Card 1: Action policies ----
    const actionOverridesHost = h("div", { class: "stack" });
    action.actions.forEach((row, i) => {
      const prefix = `action.${i}`;
      const nameInput = input({
        value: row.name,
        placeholder: "checkout",
        onInput: (ev) => {
          row.name = (ev.target as HTMLInputElement).value;
          onEdit(`${prefix}.name`);
        },
      });
      const nameField = attachError(
        `${prefix}.name`,
        field({
          label: "Action name",
          control: nameInput,
          hint: "1–64 letters, digits or _ . : -; unique.",
        }),
      );
      const remove = btn("Remove", {
        variant: "quiet-danger",
        size: "sm",
        icon: "trash",
        attrs: { "aria-label": `Remove action override ${i + 1}` },
        onClick: () => {
          action.actions.splice(i, 1);
          clearPrefixErrors("action.");
          renderForm();
          updateBar();
        },
      });
      const fs = h(
        "fieldset",
        { class: "fieldset policy-override" },
        h("legend", { class: "sr-only", text: `Action override ${i + 1}` }),
        h("div", { class: "policy-override__head" }, h("span", { class: "overline", text: `Action override ${i + 1}` }), remove),
        h("div", { class: "form-grid" }, nameField, policyEditor(prefix, row.policy, false)),
      );
      actionOverridesHost.append(fs);
    });

    const addActionBtn = btn("Add action override", {
      variant: "secondary",
      icon: "plus",
      onClick: () => {
        action.actions.push({ name: "", policy: policyDraft(defaultActionPolicy()) });
        renderForm(`action.${action.actions.length - 1}.name`);
        updateBar();
      },
    });

    const actionCard = card({
      overline: "01 · Verification requirements",
      title: "Action policies",
      icon: "shield",
      sub: "Set the minimum verification, token lifetime, address binding and token limits required before each protected action is accepted.",
      body: h(
        "div",
        { class: "stack" },
        h("div", { class: "policy-block stack" }, h("div", { class: "overline", text: "Default policy" }), h("div", { class: "form-grid" }, policyEditor("default", action.default, true))),
        h(
          "div",
          { class: "policy-block stack" },
          h(
            "div",
            { class: "row row--between" },
            h("div", null, h("div", { class: "overline", text: "Per-action overrides" }), h("p", { class: "field__hint", text: "Override the default for a named action, such as checkout." })),
            addActionBtn,
          ),
          action.actions.length > 0 ? actionOverridesHost : h("p", { class: "muted small", text: "No per-action overrides. Every action uses the default policy." }),
        ),
      ),
    });

    // ---- Card 2: Agent policy ----
    const enabledToggle = toggle({
      checked: agent.enabled,
      label: "Enable agent policy",
      description: "Apply these rules to detected crawlers and automation clients.",
      id: "agent-policy-enabled",
      onChange: (v) => {
        agent.enabled = v;
        onEdit("agent.enabled");
      },
    });

    const rulesHost = h("div", { class: "stack" });
    const addRuleDisabled = agent.rules.length >= 50;
    agent.rules.forEach((r, i) => {
      const prefix = `rule.${i}`;
      const categoryField = selectField(
        `${prefix}.category`,
        "Category",
        r.category,
        [{ value: "", label: "Any category" }, ...AGENT_CATEGORIES.map((c) => ({ value: c, label: ACTION_CATEGORY_LABELS[c] ?? c }))],
        (v) => {
          r.category = v;
          onEdit(`${prefix}.category`);
        },
      );
      const clearMatchError = (): void => {
        const key = `${prefix}.category`;
        if (!(key in errors)) return;
        delete errors[key];
        const ref = fieldRefs.get(key);
        if (ref) setFieldError(ref, null);
      };
      const crawlerField = attachError(
        `${prefix}.crawler`,
        field({
          label: "Crawler pattern",
          control: input({
            value: r.crawler,
            placeholder: "Optional",
            onInput: (ev) => {
              r.crawler = (ev.target as HTMLInputElement).value;
              onEdit(`${prefix}.crawler`);
              clearMatchError();
            },
          }),
          hint: "Optional crawler name or token (letters, digits or _ . -, max 64). Leave blank to match any crawler.",
        }),
      );
      const verifiedField = selectField(
        `${prefix}.verified`,
        "Verified",
        r.verified,
        [
          { value: "", label: "Any" },
          { value: "true", label: "Verified" },
          { value: "false", label: "Unverified" },
        ],
        (v) => {
          r.verified = v;
          onEdit(`${prefix}.verified`);
          clearMatchError();
        },
      );
      let providerSelect: HTMLSelectElement | null = null;
      const actionField = selectField(
        `${prefix}.action`,
        "Action",
        r.action,
        AGENT_ACTIONS.map((o) => ({ value: o.value as string, label: o.label })),
        (v) => {
          r.action = v;
          if (providerSelect) providerSelect.disabled = r.action !== "challenge";
          onEdit(`${prefix}.action`);
        },
      );
      const perMinuteInput = numberInput({
        value: r.per_minute,
        min: 0,
        max: 1_000_000,
        onInput: (v) => {
          r.per_minute = v;
          onEdit(`${prefix}.per_minute`);
        },
      });
      perMinuteInput.placeholder = "60";
      const perMinuteField = attachError(
        `${prefix}.per_minute`,
        field({
          label: "Per minute",
          control: perMinuteInput,
          hint: "Used when the action is Limited. 0 = default (60/min).",
        }),
      );
      const perDayInput = numberInput({
        value: r.per_day,
        min: 0,
        max: 1_000_000,
        onInput: (v) => {
          r.per_day = v;
          onEdit(`${prefix}.per_day`);
        },
      });
      perDayInput.placeholder = "10000";
      const perDayField = attachError(
        `${prefix}.per_day`,
        field({
          label: "Per day",
          control: perDayInput,
          hint: "Used when the action is Limited. 0 = default (10,000/day).",
        }),
      );
      const providerField = selectField(
        `${prefix}.challenge_provider`,
        "Challenge provider",
        r.challenge_provider,
        CHALLENGE_PROVIDERS.map((o) => ({ value: o.value as string, label: o.label })),
        (v) => {
          r.challenge_provider = v;
          onEdit(`${prefix}.challenge_provider`);
        },
        "Used when the action is Challenge.",
        r.action !== "challenge",
      );
      providerSelect = providerField.querySelector<HTMLSelectElement>("select");

      const remove = btn("Remove rule", {
        variant: "quiet-danger",
        size: "sm",
        icon: "trash",
        attrs: { "aria-label": `Remove rule ${i + 1}` },
        onClick: () => {
          agent.rules.splice(i, 1);
          clearPrefixErrors("rule.");
          renderForm();
          updateBar();
        },
      });
      const fs = h(
        "fieldset",
        { class: "fieldset policy-override" },
        h("legend", { class: "sr-only", text: `Rule ${i + 1}` }),
        h("div", { class: "policy-override__head" }, h("span", { class: "overline", text: `Rule ${i + 1}` }), remove),
        h(
          "div",
          { class: "form-grid" },
          categoryField,
          crawlerField,
          verifiedField,
          actionField,
          perMinuteField,
          perDayField,
          providerField,
        ),
      );
      rulesHost.append(fs);
    });

    const addRuleBtn = btn("Add rule", {
      variant: "secondary",
      icon: "plus",
      disabled: addRuleDisabled,
      onClick: () => {
        if (agent.rules.length >= 50) return;
        agent.rules.push(newRuleDraft());
        renderForm(`rule.${agent.rules.length - 1}.category`);
        updateBar();
      },
    });
    const presetBtn = btn("Balanced preset", {
      variant: "secondary",
      icon: "refresh",
      onClick: () => {
        draft.agent = agentDraft(defaultAgentPolicy());
        clearPrefixErrors("agent.");
        clearPrefixErrors("rule.");
        renderForm();
        updateBar();
        toast("Balanced preset loaded. Save changes to apply.", "info", { duration: 2600 });
      },
    });

    const agentCard = card({
      overline: "02 · Service agents",
      title: "Agent policy",
      icon: "intelligence",
      actions: presetBtn,
      sub: "Choose how detected crawlers and automation clients are treated. Rules are evaluated top to bottom; the first match wins.",
      body: h(
        "div",
        { class: "stack" },
        enabledToggle.el,
        h(
          "div",
          { class: "form-grid" },
          segField(
            "agent.default_action",
            "Default action",
            AGENT_ACTIONS.map((o) => ({ value: o.value as string, label: o.label })),
            agent.default_action,
            (v) => (agent.default_action = v),
            "Applied when no rule matches.",
          ),
          segField(
            "agent.default_challenge_provider",
            "Default challenge provider",
            CHALLENGE_PROVIDERS.map((o) => ({ value: o.value as string, label: o.label })),
            agent.default_challenge_provider,
            (v) => (agent.default_challenge_provider = v),
          ),
        ),
        errors["agent.rules"] ? h("p", { class: "inline-error", attrs: { role: "alert" }, text: errors["agent.rules"] }) : null,
        h("div", { class: "policy-block stack" }, h("div", { class: "row row--between" }, h("div", { class: "overline", text: "Rules" }), addRuleBtn), agent.rules.length > 0 ? rulesHost : h("p", { class: "muted small", text: "No rules yet. The default action applies to every agent." })),
      ),
    });

    // ---- Card 3: v3 policy rules -------------------------------------------
    const policies = draft.policies;

    const policyRuleNodes = policies.rules.map((r, i) => {
      const prefix = `policy.rule.${i}`;
      const enableTg = toggle({
        checked: r.enabled,
        ariaLabel: `Enable rule ${i + 1}`,
        id: `policy-rule-enabled-${i}`,
        onChange: (v) => {
          r.enabled = v;
          onEdit(`${prefix}.enabled`);
        },
      });
      const descriptionField = attachError(
        `${prefix}.description`,
        field({
          label: "Rule description",
          control: input({
            value: r.description,
            placeholder: "Why this rule exists",
            attrs: { maxlength: "120" },
            onInput: (ev) => {
              r.description = (ev.target as HTMLInputElement).value;
              onEdit(`${prefix}.description`);
            },
          }),
          optional: true,
        }),
      );
      const expressionField = attachError(
        `${prefix}.expression`,
        field({
          label: "Expression",
          control: textarea({
            value: r.expression,
            rows: 2,
            mono: true,
            placeholder: 'risk >= 60 && agent_class == "ai_search"',
            onInput: (ev) => {
              r.expression = (ev.target as HTMLTextAreaElement).value;
              onEdit(`${prefix}.expression`);
            },
          }),
          hint: "Compare request fields with == != > < >= <=, combine with && || and !. Example: risk >= 60 && agent_class == \"ai_training\"",
        }),
      );
      const actionField = selectField(
        `${prefix}.action`,
        "Action",
        r.action,
        POLICY_ACTIONS.map((a) => ({ value: a.value as string, label: a.label })),
        (v) => {
          r.action = v;
          onEdit(`${prefix}.action`);
        },
        POLICY_ACTIONS.find((a) => a.value === r.action)?.description,
      );
      const providerField = selectField(
        `${prefix}.challenge_provider`,
        "Challenge provider",
        r.challenge_provider,
        POLICY_PROVIDERS,
        (v) => {
          r.challenge_provider = v;
          onEdit(`${prefix}.challenge_provider`);
        },
        "Optional override for Challenge and Harder actions.",
      );
      const harderField = attachError(
        `${prefix}.harder`,
        field({
          label: "Harder level",
          control: numberInput({
            value: r.harder,
            min: 0,
            max: 5,
            onInput: (v) => {
              r.harder = v;
              onEdit(`${prefix}.harder`);
            },
          }),
          hint: "Optional difficulty bump (0–5) when the action is Harder.",
        }),
      );
      const weightField = attachError(
        `${prefix}.weight`,
        field({
          label: "Weight",
          control: numberInput({
            value: r.weight,
            min: 0,
            max: 10,
            step: 0.1,
            onInput: (v) => {
              r.weight = v;
              onEdit(`${prefix}.weight`);
            },
          }),
          hint: "0–10 · used by the weigh action.",
        }),
      );
      const reasonField = attachError(
        `${prefix}.reason`,
        field({
          label: "Reason",
          control: input({
            value: r.reason,
            placeholder: "Shown in the decision log",
            attrs: { maxlength: "160" },
            onInput: (ev) => {
              r.reason = (ev.target as HTMLInputElement).value;
              onEdit(`${prefix}.reason`);
            },
          }),
          optional: true,
        }),
      );
      const limitInput = (key: "per_minute" | "per_hour" | "per_day", label: string): HTMLElement => {
        const fieldKey = `${prefix}.${key}`;
        return attachError(
          fieldKey,
          field({
            label,
            control: numberInput({
              value: r[key],
              min: 0,
              max: 1_000_000,
              onInput: (v) => {
                r[key] = v;
                onEdit(fieldKey);
              },
            }),
            hint: "0 = unlimited.",
          }),
        );
      };
      const limitsRow = h("div", { class: "form-grid form-grid--3" }, limitInput("per_minute", "Limit per minute"), limitInput("per_hour", "Limit per hour"), limitInput("per_day", "Limit per day"));
      const moveUp = iconBtn(
        "arrowUp",
        `Move rule ${i + 1} up`,
        () => {
          if (i === 0) return;
          const [item] = policies.rules.splice(i, 1);
          policies.rules.splice(i - 1, 0, item!);
          clearPrefixErrors("policy.");
          renderForm();
          updateBar();
        },
        { class: "icon-btn--sm", disabled: i === 0, title: "Move up" },
      );
      const moveDown = iconBtn(
        "arrowDown",
        `Move rule ${i + 1} down`,
        () => {
          if (i >= policies.rules.length - 1) return;
          const [item] = policies.rules.splice(i, 1);
          policies.rules.splice(i + 1, 0, item!);
          clearPrefixErrors("policy.");
          renderForm();
          updateBar();
        },
        { class: "icon-btn--sm", disabled: i === policies.rules.length - 1, title: "Move down" },
      );
      const removeBtn = btn("Remove", {
        variant: "quiet-danger",
        size: "sm",
        icon: "trash",
        attrs: { "aria-label": `Remove policy rule ${i + 1}` },
        onClick: () => {
          policies.rules.splice(i, 1);
          clearPrefixErrors("policy.");
          renderForm();
          updateBar();
        },
      });
      return h(
        "fieldset",
        { class: "fieldset policy-override policy-rule", dataset: { policyRule: r.id } },
        h("legend", { class: "sr-only", text: `Policy rule ${i + 1}` }),
        h(
          "div",
          { class: "policy-rule__head" },
          h(
            "div",
            { class: "policy-rule__title" },
            h("span", { class: "overline", text: `Rule ${i + 1} · ${r.id}` }),
            h("span", { class: "policy-rule__state" }, enableTg.control, h("span", { class: "small muted", text: r.enabled ? "Enabled" : "Disabled" })),
          ),
          h("div", { class: "policy-rule__actions" }, moveUp, moveDown, removeBtn),
        ),
        h("div", { class: "form-grid form-grid--wide" }, descriptionField, actionField, providerField, weightField, harderField, reasonField),
        expressionField,
        limitsRow,
      );
    });

    const policyRulesHost = h("div", { class: "stack" }, policyRuleNodes);
    const addPolicyRuleBtn = btn("Add rule", {
      variant: "secondary",
      icon: "plus",
      disabled: policies.rules.length >= 50,
      onClick: () => {
        if (policies.rules.length >= 50) return;
        policies.rules.push(newPolicyRuleDraft(policies.rules.length));
        clearPrefixErrors("policy.");
        renderForm();
        updateBar();
      },
    });
    const policyDefaultField = selectField(
      "policy.default_action",
      "Default action",
      policies.default_action,
      POLICY_DEFAULT_ACTIONS.map((a) => ({ value: a.value as string, label: a.label })),
      (v) => {
        policies.default_action = v;
        onEdit("policy.default_action");
      },
      "Applied when no rule matches.",
    );
    const presetMeta = h("p", { class: "field__hint", dataset: { policyPresetMeta: "true" }, text: "Start from Balanced, Strict, Privacy-first or Permissive, then tune rules and shared lists." });
    let sharedField!: HTMLElement;
    sharedField = attachError(
      "policy.shared_lists",
      field({
        label: "Shared lists (JSON)",
        control: textarea({
          value: policies.shared_text,
          rows: 3,
          mono: true,
          placeholder: '{"allow_countries":["IN","DE"]}',
          onInput: (ev) => {
            policies.shared_text = (ev.target as HTMLTextAreaElement).value;
            const res = parseSharedLists(policies.shared_text);
            if (res.ok) {
              delete errors["policy.shared_lists"];
              setFieldError(sharedField, null);
            } else {
              errors["policy.shared_lists"] = res.message;
              setFieldError(sharedField, res.message);
            }
            updateBar();
          },
        }),
        hint: 'Named string lists referenced by expressions, e.g. {"allow_countries":["IN","DE"]}.',
      }),
    );
    let weightsField!: HTMLElement;
    weightsField = attachError(
      "policy.weights",
      field({
        label: "Rule weights (JSON)",
        control: textarea({
          value: policies.weights_text,
          rows: 3,
          mono: true,
          placeholder: '{"risk.score": 1.5}',
          onInput: (ev) => {
            policies.weights_text = (ev.target as HTMLTextAreaElement).value;
            const res = parseWeights(policies.weights_text);
            if (res.ok) {
              delete errors["policy.weights"];
              setFieldError(weightsField, null);
            } else {
              errors["policy.weights"] = res.message;
              setFieldError(weightsField, res.message);
            }
            updateBar();
          },
        }),
        hint: 'Optional numeric weights used by weigh rules, e.g. {"risk.score": 1.5}. Stored with the policy.',
      }),
    );
    const presetSelect = selectBox({
      value: "",
      options: [{ value: "", label: "Load a preset…" }, ...POLICY_PRESETS.map((pr) => ({ value: pr.id, label: pr.label }))],
      attrs: { "aria-label": "Policy preset" },
      onChange: () => {
        const id = presetSelect.value;
        presetSelect.value = "";
        const next = remotePresets?.[id] ?? policyPreset(id);
        if (!next) return;
        const meta = POLICY_PRESETS.find((pr) => pr.id === id);
        draft.policies = policyDraftFromConfig(next);
        clearPrefixErrors("policy.");
        renderForm();
        updateBar();
        toast(`${meta?.label ?? "Policy"} preset loaded — save to apply.`, "info", { duration: 2600 });
      },
    });

    const policyCard = card({
      overline: "07 · v3 policy rules",
      title: "Policy rules",
      icon: "code",
      sub: "Ordered expression rules evaluated top to bottom. The first enabled match wins; otherwise the default action applies. Rules run before the adaptive risk engine.",
      actions: h("div", { class: "policy-toolbar" }, presetSelect),
      body: h(
        "div",
        { class: "stack" },
        h("div", { class: "form-grid" }, policyDefaultField, presetMeta),
        h("div", { class: "policy-block stack" }, h("div", { class: "row row--between" }, h("div", { class: "overline", text: "Rules" }), addPolicyRuleBtn), errors["policy.rules"] ? h("p", { class: "inline-error", attrs: { role: "alert" }, text: errors["policy.rules"] }) : null, policies.rules.length > 0 ? policyRulesHost : h("p", { class: "muted small", text: "No policy rules yet. Every request gets the default action." })),
        h("div", { class: "policy-block stack" }, h("div", { class: "overline", text: "Shared lists & weights" }), h("div", { class: "form-grid form-grid--even" }, sharedField, weightsField)),
      ),
    });

    // ---- Rule preview card ---------------------------------------------------
    const previewResultHost = h("div", { class: "policy-preview__result", attrs: { "aria-live": "polite" }, dataset: { policyPreview: "true" } });

    const renderPreviewResult = (): void => {
      delete previewResultHost.dataset.decision;
      if (evalBusy) {
        replace(previewResultHost, loadingBlock("Evaluating rules…"));
        return;
      }
      if (evalError) {
        replace(previewResultHost, callout("danger", "Couldn’t evaluate policy", evalError));
        return;
      }
      if (!evalResult) {
        replace(previewResultHost, h("p", { class: "muted small", text: "Run an evaluation to see which rule fires and the full decision trace. Nothing is sent to the site." }));
        return;
      }
      const result = evalResult;
      previewResultHost.dataset.decision = result.action;
      const actionMeta = POLICY_ACTIONS.find((a) => a.value === result.action);
      const traceRows = result.trace.map((t) => {
        const label = t.matched ? "Matched" : !t.enabled ? "Disabled" : t.error ? "Error" : "No match";
        const tone: "ok" | "neutral" | "warn" | "danger" = t.matched ? "ok" : t.error ? "danger" : "neutral";
        return h(
          "li",
          { class: `policy-trace__row${t.matched ? " is-matched" : ""}${!t.enabled ? " is-disabled" : ""}${t.error ? " is-error" : ""}`, dataset: { traceMatched: String(t.matched) } },
          h(
            "div",
            { class: "policy-trace__head" },
            h("span", { class: "policy-trace__idx", text: String(t.index + 1).padStart(2, "0") }),
            h("span", { class: "policy-trace__id" }, h("code", { text: t.id || `rule_${t.index + 1}` }), t.description ? h("span", { class: "muted small", text: ` · ${t.description}` }) : null),
            pill(label, tone, t.matched),
          ),
          h("code", { class: "policy-trace__expr", text: t.expression || "(empty)" }),
          t.error ? h("p", { class: "inline-error", text: t.error }) : null,
        );
      });
      replace(
        previewResultHost,
        h(
          "div",
          { class: "policy-decision" },
          h("div", { class: "policy-decision__main" }, h("span", { class: "overline", text: "Decision" }), h("div", { class: "policy-decision__action" }, pill(actionMeta?.label ?? result.action, POLICY_TONES[result.action] ?? "accent", true), h("span", { class: "small muted", text: evalSource === "local" ? "Evaluated locally (fallback)" : "Evaluated by the server" }))),
          h(
            "div",
            { class: "policy-decision__meta" },
            h("div", {}, h("span", { class: "overline", text: result.matched ? "Matched rule" : "Fallback" }), h("code", { text: result.matched ? result.rule_id || "default" : "default" })),
            h("div", {}, h("span", { class: "overline", text: "Reason" }), h("span", { class: "small", text: result.reason || "—" })),
            h("div", {}, h("span", { class: "overline", text: "Score / harder" }), h("span", { class: "small", text: `${fmtNumber(result.score)}${result.harder ? ` · harder +${result.harder}` : ""}${result.challenge_provider ? ` · ${result.challenge_provider}` : ""}` })),
          ),
        ),
        evalNote ? callout("info", "Local fallback", evalNote) : null,
        h("div", { class: "policy-trace" }, h("div", { class: "overline", text: `Trace · ${result.trace.length} rule${result.trace.length === 1 ? "" : "s"} evaluated` }), traceRows.length > 0 ? h("ol", { class: "policy-trace__list" }, traceRows) : h("p", { class: "muted small", text: "No rules to evaluate — the default action applies." })),
      );
    };
    renderPreviewResult();

    const contextInput = textarea({
      value: evalContextText,
      rows: 7,
      mono: true,
      attrs: { "aria-label": "Evaluation context (JSON)", "data-policy-context": "true", spellcheck: "false" },
      onInput: (ev) => {
        evalContextText = (ev.target as HTMLTextAreaElement).value;
      },
    });
    const evaluateBtn = btn("Evaluate rules", { variant: "primary", icon: "zap", type: "submit", disabled: evalBusy });
    const runPolicyPreview = async (): Promise<void> => {
      if (evalBusy) return;
      evalError = null;
      evalNote = "";
      let parsed: unknown;
      try {
        parsed = JSON.parse(evalContextText || "{}");
      } catch {
        evalError = 'Context must be valid JSON, e.g. {"risk":42}.';
        evalResult = null;
        renderPreviewResult();
        return;
      }
      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
        evalError = "Context must be a JSON object.";
        evalResult = null;
        renderPreviewResult();
        return;
      }
      const context = parsed as Record<string, unknown>;
      const config = policyConfigFromDraft(draft.policies);
      evalBusy = true;
      setBusy(evaluateBtn, true);
      renderPreviewResult();
      try {
        const res = await api.evaluatePolicy(siteId, context, config);
        if (!ctx.isCurrent()) return;
        evalResult = res;
        evalSource = "api";
      } catch {
        if (!ctx.isCurrent()) return;
        evalResult = evaluatePolicy(config, context);
        evalSource = "local";
        evalNote = "The policy evaluation endpoint wasn’t reachable, so the decision was computed locally with the same expression rules.";
      }
      if (!ctx.isCurrent()) return;
      evalBusy = false;
      setBusy(evaluateBtn, false);
      renderPreviewResult();
    };
    const previewForm = h(
      "form",
      {
        class: "policy-preview__form stack",
        attrs: { novalidate: "true", "aria-label": "Rule preview" },
        on: {
          submit: (ev) => {
            ev.preventDefault();
            void runPolicyPreview();
          },
        },
      },
      field({
        label: "Evaluation context (JSON)",
        control: contextInput,
        hint: "Request fields: risk, agent_class, agent_verified, path, method, action, hostname, country, network, trust_state, solve_ms, challenges_per_min, browser, os, device, headers.*.",
      }),
      h("div", { class: "row" }, evaluateBtn),
    );
    const previewCard = card({
      overline: "08 · Rule preview",
      title: "Rule preview",
      icon: "eye",
      sub: "Try the current rules against a sample context. Uses the server evaluator when available and falls back to the local expression engine.",
      body: h("div", { class: "policy-preview" }, previewForm, previewResultHost),
    });

    replace(formHost, actionCard, agentCard, policyCard, previewCard);
    if (focusKey) {
      const target = fieldRefs.get(focusKey)?.querySelector<HTMLElement>("input, select");
      target?.focus();
    }
  };

  // ---- Traffic mode ----------------------------------------------------------

  const renderTraffic = (): void => {
    const modeLabel = TRAFFIC_MODES.find((m) => m.value === traffic.mode)?.label ?? traffic.mode;
    const badge = pill(traffic.auto ? "Automatic" : "Manual", traffic.auto ? "ok" : "accent", true);
    const note = h("p", {
      class: "field__hint",
      text: traffic.auto
        ? "Automatic mode follows the built-in traffic rules and returns to Normal when load subsides."
        : "Manual override is active until you return to Automatic.",
    });
    const modeButtons = TRAFFIC_MODES.map((m) => {
      const active = !traffic.auto && traffic.mode === m.value;
      const b = btn(m.label, {
        variant: active ? "primary" : "secondary",
        disabled: trafficBusy || active,
        onClick: () => void setTraffic(m.value),
      });
      b.dataset.trafficMode = m.value;
      b.setAttribute("aria-pressed", String(active));
      return b;
    });
    const autoBtn = btn("Auto", {
      variant: traffic.auto ? "primary" : "secondary",
      icon: "refresh",
      disabled: trafficBusy || traffic.auto,
      onClick: () => void setTraffic(""),
    });
    autoBtn.dataset.trafficMode = "auto";
    autoBtn.setAttribute("aria-pressed", String(traffic.auto));

    replace(
      trafficHost,
      card({
        overline: "04 · Traffic mode",
        title: "Traffic mode",
        icon: "zap",
        sub: "Choose how strictly requests to this site are screened right now, or let Verity manage it automatically.",
        body: h(
          "div",
          { class: "stack" },
          h(
            "div",
            { class: "traffic-current" },
            h("div", { class: "overline", text: "Current mode" }),
            h("div", { class: "traffic-current__row" }, h("span", { class: "traffic-current__mode", text: modeLabel }), badge),
          ),
          note,
          h("div", { class: "traffic-modes", attrs: { role: "group", "aria-label": "Traffic mode" } }, modeButtons, autoBtn),
        ),
      }),
    );
  };

  const setTraffic = async (mode: TrafficMode | ""): Promise<void> => {
    if (trafficBusy) return;
    trafficBusy = true;
    renderTraffic();
    try {
      const res = await api.putTraffic(siteId, mode);
      if (!ctx.isCurrent()) return;
      traffic = res;
      try {
        const detail = await api.getSite(siteId);
        if (ctx.isCurrent() && detail.traffic) traffic = detail.traffic;
      } catch {
        // The PUT response already carries the effective mode.
      }
      if (!ctx.isCurrent()) return;
      trafficBusy = false;
      renderTraffic();
      const label = TRAFFIC_MODES.find((m) => m.value === traffic.mode)?.label ?? traffic.mode;
      toast(traffic.auto ? "Traffic mode returned to automatic." : `Traffic mode set to ${label} (manual).`, "success");
    } catch (err) {
      if (!ctx.isCurrent()) return;
      trafficBusy = false;
      renderTraffic();
      toast(errorMessage(err), "error");
    }
  };

  // ---- Service agent traffic summary ----------------------------------------

  const renderSummary = (): void => {
    let body: HTMLElement;
    if (summaryLoading) {
      body = loadingBlock("Loading agent traffic…");
    } else if (summaryError) {
      body = h(
        "div",
        { class: "stack" },
        callout("danger", "Couldn’t load agent traffic", summaryError),
        h("div", { class: "row" }, btn("Try again", { variant: "secondary", icon: "refresh", onClick: () => void loadSummary() })),
      );
    } else {
      const sum = agentSummary ?? { blocked: 0, limited: 0, challenged: 0, allowed: 0 };
      const tiles: [string, number, string, string][] = [
        ["Blocked", sum.blocked, "var(--chart-blocked)", "Blocked by agent policy"],
        ["Limited", sum.limited, "var(--chart-rate-limited)", "Rate limited by agent policy"],
        ["Challenged", sum.challenged, "var(--accent)", "Sent to a challenge"],
        ["Allowed", sum.allowed, "var(--chart-verified)", "Allowed by agent policy"],
      ];
      body = h(
        "div",
        { class: "stat-grid" },
        tiles.map(([label, value, dot, caption]) =>
          h(
            "div",
            { class: "stat-card", dataset: { agentStat: label.toLowerCase() } },
            h("div", { class: "stat-card__label" }, h("span", { class: "stat-card__dot", style: { background: dot }, attrs: { "aria-hidden": "true" } }), label),
            h("div", { class: "stat-card__value", text: fmtNumber(value) }),
            h("div", { class: "stat-card__caption", text: caption }),
          ),
        ),
      );
    }
    replace(
      summaryHost,
      card({
        overline: "03 · Service agents",
        title: "Service agent traffic (24h)",
        icon: "analytics",
        sub: "Agent policy decisions recorded over the last 24 hours.",
        body,
      }),
    );
  };

  const loadSummary = async (): Promise<void> => {
    summaryLoading = true;
    summaryError = null;
    renderSummary();
    try {
      const res = await api.agentSummary(siteId);
      if (!ctx.isCurrent()) return;
      agentSummary = res;
      summaryLoading = false;
      renderSummary();
    } catch (err) {
      if (!ctx.isCurrent()) return;
      summaryLoading = false;
      summaryError = errorMessage(err);
      renderSummary();
    }
  };

  // ---- Service check simulator ----------------------------------------------

  const formatLimits = (limits: AgentSimulation["decision"]["limits"]): string => {
    if (!limits) return "";
    const parts: string[] = [];
    if (limits.per_minute !== undefined) parts.push(`${fmtNumber(limits.per_minute)}/min`);
    if (limits.per_day !== undefined) parts.push(`${fmtNumber(limits.per_day)}/day`);
    return parts.join(" · ");
  };

  const renderSimResult = (res: AgentSimulation): HTMLElement => {
    const c = res.classification;
    const d = res.decision;
    const actionLabel = AGENT_ACTIONS.find((o) => o.value === d.action)?.label ?? d.action;
    const modeLabel = TRAFFIC_MODES.find((m) => m.value === res.traffic.mode)?.label ?? res.traffic.mode;
    const limitText = formatLimits(d.limits);
    const item = (key: string, label: string, value: string | HTMLElement): HTMLElement =>
      h(
        "div",
        { class: "sim-result__item", dataset: { sim: key } },
        h("dt", { text: label }),
        h("dd", {}, value),
      );
    const items: HTMLElement[] = [
      item("class", "Classification", c.class ? h("code", { text: c.class }) : "Human browser"),
      item("crawler", "Crawler", c.crawler ? h("code", { text: c.crawler }) : "—"),
      item("verified", "Verified", c.verified ? "Yes" : "No"),
      item("hosting", "Hosting", c.hosting ? "Yes" : "No"),
      item("proxy", "Proxy", c.proxy ? "Yes" : "No"),
      item(
        "action",
        "Decision",
        h("span", { dataset: { action: d.action } }, pill(actionLabel, AGENT_ACTION_TONES[d.action] ?? "neutral", true)),
      ),
      item("rule", "Matched rule", d.matched_rule_index >= 0 ? `#${d.matched_rule_index}` : "default"),
      item("provider", "Challenge provider", d.challenge_provider ? h("code", { text: d.challenge_provider }) : "—"),
      ...(limitText ? [item("limits", "Limits", limitText)] : []),
      item(
        "traffic",
        "Traffic mode",
        h(
          "span",
          { class: "row" },
          pill(modeLabel, "neutral"),
          pill(res.traffic.auto ? "Automatic" : "Manual", res.traffic.auto ? "ok" : "accent", true),
        ),
      ),
    ];
    return h("dl", { class: "sim-result" }, items);
  };

  const renderSimulator = (): void => {
    let uaFieldEl!: HTMLElement;
    let ipFieldEl!: HTMLElement;
    const uaInput = input({
      value: simUa,
      placeholder: SAMPLE_CHROME_UA,
      mono: true,
      disabled: simBusy,
      attrs: { maxlength: 512, autocomplete: "off" },
      onInput: (ev) => {
        simUa = (ev.target as HTMLInputElement).value;
        if (simErrors.ua) {
          delete simErrors.ua;
          setFieldError(uaFieldEl, null);
        }
      },
    });
    uaFieldEl = field({ label: "User-Agent", control: uaInput, hint: "User-Agent header to classify, 1–512 characters." });
    if (simErrors.ua) setFieldError(uaFieldEl, simErrors.ua);

    const ipInput = input({
      value: simIp,
      placeholder: "203.0.113.10",
      mono: true,
      disabled: simBusy,
      attrs: { autocomplete: "off", inputmode: "text" },
      onInput: (ev) => {
        simIp = (ev.target as HTMLInputElement).value;
        if (simErrors.ip) {
          delete simErrors.ip;
          setFieldError(ipFieldEl, null);
        }
      },
    });
    ipFieldEl = field({ label: "IP address", control: ipInput, hint: "IPv4 or IPv6 address, such as 203.0.113.10." });
    if (simErrors.ip) setFieldError(ipFieldEl, simErrors.ip);

    const submitBtn = btn(simBusy ? "Simulating…" : "Simulate", { variant: "primary", icon: "search", type: "submit", disabled: simBusy });
    const form = h(
      "form",
      {
        class: "stack",
        attrs: { novalidate: "true", "aria-label": "Simulate service check" },
        on: {
          submit: (ev) => {
            ev.preventDefault();
            void runSimulation();
          },
        },
      },
      h("div", { class: "form-grid" }, uaFieldEl, ipFieldEl),
      h("div", { class: "row" }, submitBtn),
    );

    const errorBox = simServerError ? callout("danger", "Couldn’t run simulation", simServerError) : null;
    const resultRegion = h(
      "div",
      { class: "stack", attrs: { "aria-live": "polite", "aria-atomic": "true" } },
      simResult ? renderSimResult(simResult) : null,
    );

    replace(
      simulatorHost,
      card({
        overline: "05 · Service check",
        title: "Service check simulator",
        icon: "search",
        sub: "Preview how a User-Agent and IP address are classified and which policy action applies. This does not send traffic to the site.",
        body: h("div", { class: "stack" }, form, errorBox, resultRegion),
      }),
    );
  };

  const runSimulation = async (): Promise<void> => {
    if (simBusy) return;
    const ua = simUa.trim();
    const ip = simIp.trim();
    const nextErrors: { ua?: string; ip?: string } = {};
    if (!ua) nextErrors.ua = "Enter a User-Agent.";
    else if (ua.length > 512) nextErrors.ua = "Use at most 512 characters.";
    if (!ip) nextErrors.ip = "Enter an IP address.";
    else if (!isValidIp(ip)) nextErrors.ip = "Enter a valid IPv4 or IPv6 address.";
    simErrors = nextErrors;
    if (nextErrors.ua || nextErrors.ip) {
      renderSimulator();
      return;
    }
    simBusy = true;
    simServerError = null;
    renderSimulator();
    try {
      const res = await api.simulateAgent(siteId, ua, ip);
      if (!ctx.isCurrent()) return;
      simBusy = false;
      simResult = res;
      renderSimulator();
      await loadSummary();
    } catch (err) {
      if (!ctx.isCurrent()) return;
      simBusy = false;
      simServerError = errorMessage(err);
      renderSimulator();
    }
  };

  // ---- Integrity checks ------------------------------------------------------

  const renderIntegrity = (): void => {
    let body: HTMLElement;
    if (integrityLoading) {
      body = loadingBlock("Loading integrity checks…");
    } else if (integrityError) {
      body = h(
        "div",
        { class: "stack" },
        callout("danger", "Couldn’t load integrity checks", integrityError),
        h(
          "div",
          { class: "row" },
          btn("Try again", {
            variant: "secondary",
            icon: "refresh",
            onClick: () => void loadIntegrity(),
          }),
        ),
      );
    } else {
      const created = lastCreated
        ? callout(
            "ok",
            "New integrity check created",
            h(
              "div",
              { class: "stack integrity-created", dataset: { integrityId: lastCreated.id } },
              h("div", { class: "kv" }, h("span", { class: "kv__k", text: "URL" }), h("div", { class: "kv__v kv__v--row" }, h("code", { class: "mono-wrap", text: lastCreated.url }), copyButton(() => lastCreated?.url ?? "", { label: "Copy URL", title: "Copy new marker URL" }))),
              h("div", { class: "kv" }, h("span", { class: "kv__k", text: "Token" }), h("div", { class: "kv__v kv__v--row" }, h("code", { class: "mono-wrap", text: lastCreated.token }), copyButton(() => lastCreated?.token ?? "", { label: "Copy token", title: "Copy new marker token" }))),
            ),
          )
        : null;

      const listEl =
        integrityItems.length === 0
          ? h("p", { class: "muted small", text: "No integrity checks yet. Create a marker to detect automated probing." })
          : h(
              "div",
              { class: "table-wrap" },
              h(
                "table",
                { class: "table", attrs: { "aria-label": "Integrity checks" } },
                h(
                  "thead",
                  {},
                  h(
                    "tr",
                    {},
                    h("th", { attrs: { scope: "col" }, text: "Label" }),
                    h("th", { attrs: { scope: "col" }, text: "Kind" }),
                    h("th", { attrs: { scope: "col" }, text: "Token" }),
                    h("th", { class: "t-right", attrs: { scope: "col" }, text: "Hits" }),
                    h("th", { attrs: { scope: "col" }, text: "Expires" }),
                    h("th", { attrs: { scope: "col" } }, h("span", { class: "sr-only", text: "Actions" })),
                  ),
                ),
                h(
                  "tbody",
                  {},
                  integrityItems.map((item) => {
                    const kindLabel = INTEGRITY_KINDS.find((k) => k.value === item.kind)?.label ?? item.kind;
                    return h(
                      "tr",
                      { dataset: { integrityRow: item.id } },
                      h("td", {}, h("span", { class: "cell-title", text: item.label })),
                      h("td", {}, pill(kindLabel, "neutral")),
                      h("td", { class: "nowrap" }, h("code", { title: item.token, text: truncateMiddle(item.token, 8, 4) })),
                      h("td", { class: "num mono t-right", text: fmtNumber(item.hits) }),
                      h("td", { class: "nowrap" }, h("span", { text: item.expires_at ? fmtDate(item.expires_at) : "Never" })),
                      h(
                        "td",
                        { class: "nowrap" },
                        h(
                          "div",
                          { class: "integrity-actions" },
                          copyButton(() => item.url, { label: "Copy URL", title: `Copy URL for ${item.label}` }),
                          iconBtn("trash", `Delete ${item.label}`, () => void deleteIntegrity(item), { title: "Delete", disabled: deletingId !== null }),
                        ),
                      ),
                    );
                  }),
                ),
              ),
            );

      let labelFieldEl!: HTMLElement;
      const labelInput = input({
        value: formLabel,
        placeholder: "e.g. Support footer field",
        disabled: creating,
        onInput: (ev) => {
          formLabel = (ev.target as HTMLInputElement).value;
          if (createError) {
            createError = null;
            setFieldError(labelFieldEl, null);
          }
        },
      });
      labelFieldEl = field({
        label: "Label",
        control: labelInput,
        hint: "1–60 characters shown only in this console.",
      });
      if (createError) setFieldError(labelFieldEl, createError);

      const kindSelect = selectBox({
        value: formKind,
        disabled: creating,
        options: INTEGRITY_KINDS.map((k) => ({ value: k.value, label: k.label })),
        onChange: (ev) => {
          formKind = (ev.target as HTMLSelectElement).value as IntegrityKind;
        },
      });
      const kindField = field({ label: "Kind", control: kindSelect });
      const createBtn = btn("Create", { variant: "primary", icon: "plus", type: "submit", disabled: creating });
      const createForm = h(
        "form",
        {
          class: "stack",
          attrs: { novalidate: "true", "aria-label": "Create integrity check" },
          on: {
            submit: (ev) => {
              ev.preventDefault();
              void createIntegrity();
            },
          },
        },
        h("div", { class: "form-grid" }, labelFieldEl, kindField),
        h("div", { class: "row" }, createBtn),
      );

      const explain = h("p", { class: "lede", text: "Canary markers for automated probing. Any access to a marker records a hit and can trigger traffic mode escalation." });

      body = h(
        "div",
        { class: "stack" },
        explain,
        created,
        listEl,
        h("div", { class: "policy-block stack" }, h("div", { class: "overline", text: "New integrity check" }), createForm),
      );
    }

    replace(
      integrityHost,
      card({
        overline: "06 · Integrity checks",
        title: "Integrity checks",
        icon: "lock",
        sub: "Fields, links and markers that should never be visited by a person or a well-behaved crawler.",
        body,
      }),
    );
  };

  const loadIntegrity = async (): Promise<void> => {
    integrityError = null;
    integrityLoading = true;
    renderIntegrity();
    try {
      const list = await api.listIntegrity(siteId);
      if (!ctx.isCurrent()) return;
      integrityItems = list;
      integrityLoading = false;
      renderIntegrity();
    } catch (err) {
      if (!ctx.isCurrent()) return;
      integrityLoading = false;
      integrityError = errorMessage(err);
      renderIntegrity();
    }
  };

  const createIntegrity = async (): Promise<void> => {
    if (creating) return;
    const label = formLabel.trim();
    if (!label) {
      createError = "Enter a label for this check.";
      renderIntegrity();
      toast(createError, "error");
      return;
    }
    if (label.length > 60) {
      createError = "Use at most 60 characters.";
      renderIntegrity();
      toast(createError, "error");
      return;
    }
    creating = true;
    createError = null;
    renderIntegrity();
    try {
      const item = await api.createIntegrity(siteId, label, formKind);
      if (!ctx.isCurrent()) return;
      integrityItems = [...integrityItems, item];
      lastCreated = item;
      formLabel = "";
      formKind = "field";
      creating = false;
      renderIntegrity();
      toast("Integrity check created.", "success");
    } catch (err) {
      if (!ctx.isCurrent()) return;
      const msg = errorMessage(err);
      creating = false;
      createError = msg;
      renderIntegrity();
      toast(msg, "error");
    }
  };

  const deleteIntegrity = async (item: IntegrityItem): Promise<void> => {
    if (deletingId !== null) return;
    deletingId = item.id;
    renderIntegrity();
    try {
      await api.deleteIntegrity(siteId, item.id);
      if (!ctx.isCurrent()) return;
      integrityItems = integrityItems.filter((x) => x.id !== item.id);
      if (lastCreated?.id === item.id) lastCreated = null;
      deletingId = null;
      renderIntegrity();
      toast("Integrity check deleted.", "success");
    } catch (err) {
      if (!ctx.isCurrent()) return;
      deletingId = null;
      renderIntegrity();
      toast(errorMessage(err), "error");
    }
  };

  // ---- Save / discard / load -------------------------------------------------

  const save = async (): Promise<void> => {
    if (saving) return;
    if (!isDirty()) return;
    errors = validateDraft(draft);
    serverError = null;
    const messages = [...new Set(Object.values(errors))];
    if (messages.length > 0) {
      showAlert("warn", "Some settings need attention", messages);
      renderForm();
      updateBar();
      const firstKey = Object.keys(errors)[0];
      const target = firstKey ? fieldRefs.get(firstKey)?.querySelector<HTMLElement>("input, select") : null;
      target?.focus();
      return;
    }
    const config: Record<string, unknown> = {};
    if (actionDirty()) config.action_policy = actionFromDraft(draft.action);
    if (agentDirty()) config.agent_policy = agentFromDraft(draft.agent);
    if (policyDirty()) config.policies = policyConfigFromDraft(draft.policies);
    saving = true;
    setBusy(saveBtn, true);
    setBusy(topSave, true);
    updateBar();
    try {
      await api.patchSite(siteId, { config });
      try {
        const detail = await api.getSite(siteId);
        if (ctx.isCurrent()) {
          traffic = detail.traffic;
          draft = { action: actionDraft(detail.config.action_policy), agent: agentDraft(detail.config.agent_policy), policies: policyDraftFromConfig(detail.config.policies) };
        }
      } catch {
        // Keep the saved draft even when the refresh fails.
      }
      saved = clone(draft);
      errors = {};
      saving = false;
      setBusy(saveBtn, false);
      setBusy(topSave, false);
      if (ctx.isCurrent()) {
        alertHost.replaceChildren();
        renderForm();
        renderTraffic();
        updateBar();
        toast("Access settings saved.", "success");
      }
    } catch (err) {
      saving = false;
      setBusy(saveBtn, false);
      setBusy(topSave, false);
      const msg = errorMessage(err);
      serverError = msg;
      if (ctx.isCurrent()) {
        showAlert("danger", "Couldn’t save changes", [msg]);
        updateBar();
      }
      toast(msg, "error");
    }
  };

  const discard = (): void => {
    if (!isDirty() || saving) return;
    draft = clone(saved);
    errors = {};
    serverError = null;
    alertHost.replaceChildren();
    renderForm();
    updateBar();
    toast("Changes discarded.", "info", { duration: 2200 });
  };

  saveBtn.addEventListener("click", () => void save());
  topSave.addEventListener("click", () => void save());
  discardBtn.addEventListener("click", discard);

  const load = async (): Promise<void> => {
    replace(formHost, loadingBlock("Loading access settings…"));
    replace(trafficHost, "");
    replace(simulatorHost, "");
    replace(integrityHost, loadingBlock("Loading integrity checks…"));
    void loadSummary();
    try {
      const [detail, integrityResult, presetsResult] = await Promise.all([
        api.getSite(siteId),
        api.listIntegrity(siteId).then(
          (items) => ({ items, error: null as string | null }),
          (err: unknown) => ({ items: [] as IntegrityItem[], error: errorMessage(err) }),
        ),
        api.listPolicyPresets().then(
          (presets) => presets,
          () => null,
        ),
      ]);
      if (!ctx.isCurrent()) return;
      remotePresets = presetsResult;
      traffic = detail.traffic;
      draft = { action: actionDraft(detail.config.action_policy), agent: agentDraft(detail.config.agent_policy), policies: policyDraftFromConfig(detail.config.policies) };
      saved = clone(draft);
      errors = {};
      serverError = null;
      alertHost.replaceChildren();
      integrityItems = integrityResult.items;
      integrityError = integrityResult.error;
      integrityLoading = false;
      renderForm();
      renderTraffic();
      renderSimulator();
      renderIntegrity();
      updateBar();
    } catch (err) {
      if (!ctx.isCurrent()) return;
      const message = errorMessage(err);
      replace(
        formHost,
        errorState(message, () => void load()),
      );
      replace(trafficHost, "");
      replace(simulatorHost, "");
      replace(
        integrityHost,
        errorState(message, () => void load()),
      );
    }
  };

  page.append(head, alertHost, formHost, saveBar, summaryHost, trafficHost, simulatorHost, integrityHost);
  void load();
}
