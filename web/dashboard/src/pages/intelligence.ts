// Browser intelligence: risk score explainer with live 0–100 band meter,
// collector toggles, dispositions legend, signal weight overrides, and an
// expandable recent-decisions table showing every signal.

import { api, errorMessage } from "../api";
import { riskBandSegments } from "../charts";
import {
  COLLECTOR_META,
  clone,
  defaultRiskConfig,
  type CollectorKey,
  type RiskCollectors,
  type RiskConfig,
  type RiskDecision,
  type Signal,
} from "../data";
import {
  dispositionLabel,
  dispositionTone,
  displayValue,
  fmtDate,
  fmtPercent,
  fmtRelative,
  fmtSigned,
  parseFloatStrict,
  parseIntStrict,
  shortId,
  THRESHOLD_KEYS,
  validateThresholds,
  type ThresholdKey,
  type Thresholds,
} from "../format";
import { icon } from "../icons";
import { store } from "../store";
import type { PageCtx } from "../types";
import {
  btn,
  callout,
  card,
  emptyState,
  errorState,
  field,
  h,
  iconBtn,
  input,
  loadingBlock,
  pageHead,
  pill,
  replace,
  setBusy,
  setFieldError,
  toast,
  toggle,
} from "../ui";
import { actionLabel } from "../format";
import { bandPill, noSiteState, pointsLabel, scorePill, topSignals } from "./shared";

interface WeightRow {
  name: string;
  value: string;
}

interface RiskState {
  thresholds: Thresholds;
  collectors: RiskCollectors;
  weights: WeightRow[];
}

const THRESHOLD_META: { key: ThresholdKey; label: string; sub: string; color: string; action: string }[] = [
  { key: "passive_approve", label: "Passive approval below", sub: "Token issued, no interaction", color: "var(--band-passive)", action: "Passive approval · token without interaction" },
  { key: "monitor", label: "Monitor below", sub: "Silent proof of work", color: "var(--band-monitor)", action: "Monitor · silent proof of work" },
  { key: "challenge", label: "Challenge below", sub: "Interactive challenge", color: "var(--band-challenge)", action: "Challenge · interactive challenge" },
  { key: "strong", label: "Strong below", sub: "Stronger challenge", color: "var(--band-strong)", action: "Strong · stronger challenge" },
];
const BAND_LABELS = ["Passive", "Monitor", "Challenge", "Strong", "Block"];
const BAND_ACTIONS = ["Passive approval", "Silent proof of work", "Interactive challenge", "Strong challenge", "Blocked (429)"];
const KNOWN_SIGNALS = COLLECTOR_META.flatMap((c) => c.signals);
const WEIGHT_NAME_RE = /^[a-z0-9][a-z0-9_.-]{0,63}$/;

function stateFromRisk(risk: RiskConfig): RiskState {
  return {
    thresholds: { ...risk.thresholds },
    collectors: { ...risk.collectors },
    weights: Object.entries(risk.weight_overrides).map(([name, value]) => ({ name, value: String(value) })),
  };
}

function validateWeights(rows: WeightRow[]): { errors: (string | null)[]; valueErrors: (string | null)[]; overrides: Record<string, number>; ok: boolean } {
  const errors: (string | null)[] = [];
  const valueErrors: (string | null)[] = [];
  const overrides: Record<string, number> = {};
  const seen = new Set<string>();
  rows.forEach((row) => {
    const name = row.name.trim();
    let nameErr: string | null = null;
    let valErr: string | null = null;
    if (!name) nameErr = "Enter a signal name, e.g. ua.crawler.";
    else if (!WEIGHT_NAME_RE.test(name)) nameErr = "Use lowercase letters, digits, dots, dashes or underscores (max 64).";
    else if (seen.has(name)) nameErr = "This signal already has an override above.";
    const v = parseFloatStrict(row.value);
    if (Number.isNaN(v) || v < 0 || v > 10) valErr = "Enter a number from 0 to 10.";
    if (name && !nameErr) seen.add(name);
    if (!nameErr && !valErr && !Number.isNaN(v)) overrides[name] = v;
    errors.push(nameErr);
    valueErrors.push(valErr);
  });
  const ok = errors.every((e) => e === null) && valueErrors.every((e) => e === null);
  return { errors, valueErrors, overrides, ok };
}

export function mount(ctx: PageCtx): void {
  const page = h("div", { class: "page" });
  ctx.root.append(page);
  const site = store.selectedSite();
  const head = pageHead({
    overline: "Configure · Browser intelligence",
    title: "Browser intelligence",
    lede: site ? `How ${site.name} scores requests, which signals it collects, and what it decided recently.` : "How requests are scored, which signals are collected, and what was decided recently.",
  });
  if (!site) {
    page.append(head, noSiteState(ctx.navigate, "risk scoring"));
    return;
  }

  const alertHost = h("div");
  const formHost = h("div", { class: "stack" });
  const decisionsHost = h("div");
  const saveBar = h("div", { class: "save-bar", attrs: { role: "region", "aria-label": "Save risk settings" } });
  const topSave = btn("Save changes", { variant: "primary", disabled: true });
  ctx.setTopAction(topSave);

  let state: RiskState = { thresholds: { ...defaultRiskConfig().thresholds }, collectors: { ...defaultRiskConfig().collectors }, weights: [] };
  let savedState: RiskState = clone(state);
  let savedSnapshot = "";
  let savedThresholds: Thresholds = { ...defaultRiskConfig().thresholds };
  let saving = false;
  let validationShown = false;
  let serverError: string | null = null;

  const statusDot = h("span", { class: "save-bar__dot" });
  const statusText = h("span", { text: "All changes saved" });
  const statusEl = h("div", { class: "save-bar__status save-bar__status--saved" }, statusDot, statusText);
  const discardBtn = btn("Discard", { variant: "ghost", icon: "refresh", disabled: true });
  const saveBtn = btn("Save changes", { variant: "primary", icon: "check", disabled: true });
  saveBar.append(statusEl, h("div", { class: "save-bar__actions" }, discardBtn, saveBtn));

  const snapshot = (s: RiskState): string => JSON.stringify({ thresholds: s.thresholds, collectors: s.collectors, weights: s.weights });
  const isDirty = (): boolean => snapshot(state) !== savedSnapshot;

  // Group + field handles rebuilt by renderForm.
  let weightErrors: (string | null)[] = [];
  let weightValueErrors: (string | null)[] = [];
  let weightsOk = true;
  let rejectWeightErrors: (() => void) | null = null;
  let syncThresholdErrors: () => void = () => undefined;

  const updateBar = (): void => {
    const dirty = isDirty();
    const th = validateThresholds(state.thresholds);
    const blocked = saving || !dirty;
    saveBtn.disabled = blocked;
    topSave.disabled = blocked;
    discardBtn.disabled = blocked;
    const hasErrors = validationShown && (!th.ok || !weightsOk);
    if (saving) {
      statusEl.className = "save-bar__status";
      statusText.textContent = "Saving changes…";
    } else if (serverError) {
      statusEl.className = "save-bar__status save-bar__status--error";
      statusText.textContent = "Couldn’t save — see the message above";
    } else if (hasErrors) {
      statusEl.className = "save-bar__status save-bar__status--error";
      statusText.textContent = "Fix the highlighted settings";
    } else if (dirty) {
      statusEl.className = "save-bar__status save-bar__status--dirty";
      statusText.textContent = "Unsaved changes";
    } else {
      statusEl.className = "save-bar__status save-bar__status--saved";
      statusText.textContent = "All changes saved";
    }
  };

  const renderForm = (): void => {
    // ---- Risk bands card -------------------------------------------------
    const safeThresholds = (): Thresholds => {
      const out = { ...savedThresholds };
      for (const k of THRESHOLD_KEYS) {
        const v = state.thresholds[k];
        if (Number.isFinite(v) && v >= 0 && v <= 100) out[k] = v;
      }
      return out;
    };

    const segEls = BAND_LABELS.map((label) => h("div", { class: "band-meter__seg", attrs: { title: label } }));
    const meter = h("div", { class: "band-meter", attrs: { role: "img", "aria-label": "Risk band meter from 0 to 100" } }, ...segEls);
    const rangeEls = BAND_LABELS.map(() => h("span", { class: "band-legend__range" }));
    const legend = h(
      "div",
      { class: "band-legend" },
      BAND_LABELS.map((label, i) =>
        h(
          "div",
          { class: "band-legend__item" },
          h("span", { class: "band-legend__name" }, h("span", { class: "band-legend__dot", style: { background: `var(--band-${i})` }, attrs: { "aria-hidden": "true" } }), label),
          rangeEls[i]!,
          h("span", { class: "band-legend__action", text: BAND_ACTIONS[i]! }),
        ),
      ),
    );

    const thresholdFieldEls: Record<ThresholdKey, HTMLElement> = {} as Record<ThresholdKey, HTMLElement>;

    const syncThresholds = (): void => {
      const segs = riskBandSegments(safeThresholds());
      segs.forEach((seg, i) => {
        const el = segEls[i]!;
        el.style.flex = `${seg.width} 1 0%`;
        el.style.background = seg.color;
        el.style.display = seg.width > 0 ? "block" : "none";
        el.title = `${seg.label}: ${Math.round(seg.from)}–${Math.round(seg.to)}`;
      });
      const t = state.thresholds;
      const ranges: [number, number][] = [
        [0, t.passive_approve - 1],
        [t.passive_approve, t.monitor - 1],
        [t.monitor, t.challenge - 1],
        [t.challenge, t.strong - 1],
        [t.strong, 100],
      ];
      ranges.forEach(([from, to], i) => {
        const ok = Number.isFinite(from) && Number.isFinite(to);
        rangeEls[i]!.textContent = ok ? `${Math.round(from)}–${Math.round(to)}` : "—";
      });
      const tv = validateThresholds(state.thresholds);
      for (const k of THRESHOLD_KEYS) setFieldError(thresholdFieldEls[k], validationShown ? tv.fields[k] ?? null : null);
    };

    for (const meta of THRESHOLD_META) {
      const inp = input({ value: Number.isFinite(state.thresholds[meta.key]) ? String(state.thresholds[meta.key]) : "", inputmode: "numeric", attrs: { "maxlength": "3", "aria-label": meta.label, "data-threshold": meta.key } });
      inp.addEventListener("input", () => {
        state.thresholds[meta.key] = parseIntStrict(inp.value);
        serverError = null;
        syncThresholds();
        updateBar();
      });
      thresholdFieldEls[meta.key] = field({ label: meta.label, control: inp, hint: meta.sub + " · 1–100", class: "threshold-field" });
    }

    const explainerCard = card({
      overline: "01 · Risk score",
      title: "From score to action",
      sub: "Each request gets a deterministic score from 0 to 100: the sum of signal points × confidence × weight. Thresholds are exclusive upper bounds — a score below a threshold falls into that band. Unavailable signals contribute zero and never raise risk.",
      body: h(
        "div",
        {},
        h(
          "div",
          { class: "risk-meter-wrap", style: { "--band-0": "var(--band-passive)", "--band-1": "var(--band-monitor)", "--band-2": "var(--band-challenge)", "--band-3": "var(--band-strong)", "--band-4": "var(--band-block)" } as Record<string, string> },
          meter,
          legend,
        ),
        h("div", { class: "threshold-grid" }, THRESHOLD_META.map((meta) => thresholdFieldEls[meta.key])),
        h("p", { class: "field__hint", style: { marginTop: "12px" }, text: "Scores at or above the strong threshold are blocked with 429 risk_blocked. Band ranges update as you type." }),
      ),
    });

    // ---- Collectors ------------------------------------------------------
    const collectorCards: HTMLElement[] = COLLECTOR_META.map((meta) => {
      let pillEl = pill(state.collectors[meta.key] ? "On" : "Off", state.collectors[meta.key] ? "accent" : "neutral");
      const sw = toggle({
        checked: state.collectors[meta.key],
        ariaLabel: `Toggle ${meta.name} collector`,
        onChange: (v) => {
          state.collectors[meta.key as CollectorKey] = v;
          cardEl.classList.toggle("is-on", v);
          const next = pill(v ? "On" : "Off", v ? "accent" : "neutral");
          pillEl.replaceWith(next);
          pillEl = next;
          serverError = null;
          updateBar();
        },
      });
      const cardEl = h(
        "div",
        { class: `collector-card ${state.collectors[meta.key] ? "is-on" : ""}` },
        h("div", { class: "collector-card__head" }, h("div", {}, h("h3", { class: "collector-card__title", text: meta.name }), h("div", { style: { marginTop: "3px" } }, pillEl)), sw.el),
        h("p", { class: "collector-card__desc", text: meta.description }),
        meta.key === "network" ? h("div", { class: "collector-card__hint", text: "Requires a server-side reputation feed (risk.network). Unavailable feeds never raise risk." }) : null,
        h("div", { class: "collector-signals" }, meta.signals.map((sig) => h("span", { class: "signal-name", text: sig }))),
      );
      return cardEl;
    });

    const collectorsCard = card({
      overline: "02 · Collectors",
      title: "What the engine is allowed to see",
      sub: "Turn collectors off to stop their signals from contributing to the score. Signals marked unavailable contribute zero.",
      body: h("div", { class: "collector-grid" }, collectorCards),
    });

    // ---- Dispositions legend ---------------------------------------------
    const dispositionsCard = card({
      overline: "03 · Dispositions",
      title: "How signals are labelled",
      sub: "Dispositions describe what a signal means before weights are applied.",
      body: h(
        "div",
        { class: "disposition-legend" },
        [
          { d: "normal", text: "Expected for a genuine browser. Adds no risk." },
          { d: "unknown", text: "Ambiguous evidence. At most a small weight." },
          { d: "suspicious", text: "Contradicts a real browser or client." },
          { d: "confirmed_abuse", text: "Known bad. Strongest contribution." },
        ].map((x) => h("div", { class: "disposition-item" }, pill(dispositionLabel(x.d), dispositionTone(x.d), true), h("span", { class: "disposition-item__text", text: x.text }))),
      ),
    });

    // ---- Weight overrides ------------------------------------------------
    const rowsHost = h("div", { class: "weight-rows" });
    const datalist = h("datalist", { id: "verity-signal-names" }, KNOWN_SIGNALS.map((s) => h("option", { attrs: { value: s } })));
    let rowRefs: { nameInput: HTMLInputElement; valueInput: HTMLInputElement; nameErr: HTMLElement; valueErr: HTMLElement }[] = [];

    const validateWeightsNow = (): void => {
      const res = validateWeights(state.weights);
      weightErrors = res.errors;
      weightValueErrors = res.valueErrors;
      weightsOk = res.ok;
      rowRefs.forEach((r, i) => {
        const show = validationShown;
        r.nameErr.textContent = show ? res.errors[i] ?? "" : "";
        r.nameErr.hidden = !(show && res.errors[i]);
        r.valueErr.textContent = show ? res.valueErrors[i] ?? "" : "";
        r.valueErr.hidden = !(show && res.valueErrors[i]);
        if (show && res.errors[i]) r.nameInput.setAttribute("aria-invalid", "true");
        else r.nameInput.removeAttribute("aria-invalid");
        if (show && res.valueErrors[i]) r.valueInput.setAttribute("aria-invalid", "true");
        else r.valueInput.removeAttribute("aria-invalid");
      });
      return;
    };
    const renderWeights = (focusIndex = -1): void => {
      rowRefs = [];
      replace(
        rowsHost,
        state.weights.length === 0
          ? h("p", { class: "small muted", text: "No overrides — every signal uses its default weight of 1. Add one to emphasise or mute a specific signal." })
          : state.weights.map((row, i) => {
              const nameInput = input({ value: row.name, placeholder: "e.g. ua.crawler", mono: true, class: "input--sm", attrs: { list: "verity-signal-names", "aria-label": `Signal name for override ${i + 1}`, spellcheck: "false", autocomplete: "off" } });
              const valueInput = input({ value: row.value, inputmode: "decimal", class: "input--sm input--number weight-value", attrs: { "aria-label": `Weight multiplier for override ${i + 1}` } });
              const nameErr = h("p", { class: "weight-row__error", hidden: true });
              const valueErr = h("p", { class: "weight-row__error", hidden: true });
              nameInput.addEventListener("input", () => {
                state.weights[i]!.name = nameInput.value;
                serverError = null;
                validateWeightsNow();
                updateBar();
              });
              valueInput.addEventListener("input", () => {
                state.weights[i]!.value = valueInput.value;
                serverError = null;
                validateWeightsNow();
                updateBar();
              });
              const remove = iconBtn("trash", `Remove override ${i + 1}`, () => {
                state.weights.splice(i, 1);
                serverError = null;
                validationShown = true;
                renderWeights();
                updateBar();
              }, { class: "icon-btn--danger", title: "Remove override" });
              rowRefs[i] = { nameInput, valueInput, nameErr, valueErr };
              return h(
                "div",
                { class: "weight-row" },
                h("div", { class: "weight-row__field" }, nameInput, nameErr),
                h("div", { class: "weight-row__field" }, valueInput, valueErr),
                remove,
              );
            }),
      );
      if (focusIndex >= 0) rowRefs[focusIndex]?.nameInput.focus();
      validateWeightsNow();
    };
    rejectWeightErrors = () => validateWeightsNow();

    const addWeight = btn("Add override", { variant: "secondary", size: "sm", icon: "plus" });
    addWeight.addEventListener("click", () => {
      state.weights.push({ name: "", value: "1" });
      renderWeights(state.weights.length - 1);
      updateBar();
    });

    const weightsDisclosure = h(
      "details",
      { class: "disclosure" },
      h("summary", {}, icon("chevronRight", 15), h("span", { text: "Advanced: signal weights" }), pill(`${state.weights.length} ${state.weights.length === 1 ? "override" : "overrides"}`, "neutral")),
      h(
        "div",
        { class: "disclosure__body" },
        h("p", { text: "A multiplier per signal name (0–10). 1 keeps the default weight; 0 removes the signal’s contribution entirely. Use the exact signal names listed under each collector." }),
        datalist,
        rowsHost,
        h("div", { class: "row" }, addWeight),
      ),
    );
    renderWeights();

    const weightsCard = card({
      overline: "04 · Fine tuning",
      title: "Signal weights",
      sub: "Optional per-signal multipliers applied after confidence. Leave untouched to use the built-in policy.",
      body: weightsDisclosure,
    });

    replace(formHost, explainerCard, collectorsCard, dispositionsCard, weightsCard);
    syncThresholdErrors = () => syncThresholds();
    syncThresholds();
  };

  // ---- Decisions table -----------------------------------------------------

  const renderDecisions = (decisions: RiskDecision[]): void => {
    const refreshBtn = btn("Refresh", { variant: "secondary", size: "sm", icon: "refresh" });
    refreshBtn.addEventListener("click", () => void loadDecisions());
    const header = h(
      "header",
      { class: "card-head" },
      h("div", { class: "card-head__main" }, h("div", { class: "overline", text: "Recent risk decisions" }), h("h2", { class: "card-title", text: "What the engine decided" }), h("div", { class: "card-sub", text: "Newest first · select a row to see every signal behind the score." })),
      h("div", { class: "card-head__actions" }, refreshBtn),
    );

    if (decisions.length === 0) {
      replace(decisionsHost, h("section", { class: "card" }, header, emptyState({ icon: "intelligence", title: "No risk decisions yet", body: "Decisions appear here after the widget is embedded and visitors start a challenge. Each row will show the score, the band, the action and every contributing signal." })));
      return;
    }

    const tbody = h("tbody");
    decisions.forEach((d, i) => {
      const top = topSignals(d.signals, 2);
      const available = d.signals.filter((s) => s.available && s.points !== 0).length;
      const detailId = `decision-detail-${i}`;
      const expander = h("button", { class: "row-expander", attrs: { type: "button", "aria-expanded": "false", "aria-controls": detailId, "aria-label": `Show signals for decision at ${fmtDate(d.ts)}` } }, icon("chevronRight", 15));
      const row = h(
        "tr",
        { class: "decision-row", dataset: { decisionIndex: String(i) } },
        h("td", { class: "expander-cell" }, expander),
        h("td", { class: "nowrap" }, h("span", { text: fmtRelative(d.ts) }), h("span", { class: "cell-sub", text: fmtDate(d.ts) })),
        h("td", {}, scorePill(d.score, d.band)),
        h("td", {}, bandPill(d.band)),
        h("td", { class: "nowrap" }, actionLabel(d.action)),
        h("td", { class: "nowrap" }, h("code", { class: "mono", text: shortId(d.session_id, 12) }), h("span", { class: "cell-sub", text: shortId(d.challenge_id, 12) })),
        h(
          "td",
          {},
          h(
            "div",
            { class: "top-signals" },
            top.map((s) => h("span", { class: "top-signal" }, h("span", { text: s.name }), h("b", { text: pointsLabel(s.points) }))),
            d.signals.length > top.length ? h("span", { class: "top-signal", text: `+${d.signals.length - top.length} more` }) : null,
            top.length === 0 && d.signals.length === 0 ? h("span", { class: "muted small", text: "no signals" }) : null,
          ),
          h("span", { class: "cell-sub", text: available === 1 ? "1 contributing signal" : `${available} contributing signals` }),
        ),
      );

      const detailRow = h("tr", { class: "decision-detail-row", attrs: { id: detailId, hidden: true } }, h("td", { attrs: { colspan: "7" } }));
      let built = false;
      const toggle = (): void => {
        const open = row.classList.toggle("is-open");
        expander.setAttribute("aria-expanded", open ? "true" : "false");
        detailRow.hidden = !open;
        if (open && !built) {
          built = true;
          detailRow.firstElementChild!.append(buildDecisionDetail(d));
        }
      };
      expander.addEventListener("click", (ev) => {
        ev.stopPropagation();
        toggle();
      });
      row.addEventListener("click", (ev) => {
        const target = ev.target as HTMLElement | null;
        if (target && target.closest("button, a, input, select, textarea")) return;
        toggle();
      });
      tbody.append(row, detailRow);
    });

    replace(
      decisionsHost,
      h(
        "section",
        { class: "card" },
        header,
        h("div", { class: "table-wrap" }, h("table", { class: "table decision-table", attrs: { "aria-label": "Recent risk decisions" } }, h("thead", {}, h("tr", {}, h("th", { attrs: { scope: "col" } }, h("span", { class: "sr-only", text: "Expand" })), h("th", { attrs: { scope: "col" }, text: "Time" }), h("th", { attrs: { scope: "col" }, text: "Score" }), h("th", { attrs: { scope: "col" }, text: "Band" }), h("th", { attrs: { scope: "col" }, text: "Action" }), h("th", { attrs: { scope: "col" }, text: "Session / Challenge" }), h("th", { attrs: { scope: "col" }, text: "Top signals" }))), tbody)),
      ),
    );
  };

  const buildDecisionDetail = (d: RiskDecision): HTMLElement => {
    const rows = d.signals.map((s: Signal) => {
      const ptsClass = s.points > 0 ? "sig-pts-pos" : s.points < 0 ? "sig-pts-neg" : "sig-pts-zero";
      return h(
        "tr",
        { class: s.available ? "" : "is-unavailable" },
        h("td", {}, h("span", { class: "sig-name", text: s.name || "—" }), h("span", { class: "sig-cat", text: s.category || "signal" })),
        h("td", {}, pill(dispositionLabel(s.disposition), dispositionTone(s.disposition), true)),
        h("td", {}, h("span", { class: "sig-val", text: displayValue(s.value) })),
        h("td", { class: "num" }, fmtPercent(s.confidence, 0)),
        h("td", {}, s.available ? h("span", { class: ptsClass, text: fmtSigned(s.points) }) : h("span", { class: "sig-unavail", text: "unavailable — contributes 0" })),
        h("td", { class: "sig-exp", text: s.explanation || "—" }),
      );
    });
    return h(
      "div",
      { class: "decision-detail" },
      h(
        "div",
        { class: "decision-detail__head" },
        pill(`${d.signals.length} ${d.signals.length === 1 ? "signal" : "signals"}`, "neutral"),
        h("span", {}, "Score ", h("strong", { class: "mono", text: String(d.score) })),
        h("span", {}, "Band ", h("strong", { text: d.band || "—" })),
        h("span", {}, "Action ", h("strong", { text: actionLabel(d.action) })),
        h("span", { class: "mono muted small", text: `session ${shortId(d.session_id, 14)} · challenge ${shortId(d.challenge_id, 14)}` }),
      ),
      d.summary ? h("p", { class: "decision-detail__summary", text: d.summary }) : null,
      d.signals.length === 0
        ? h("p", { class: "small muted", style: { padding: "12px 14px 14px" }, text: "No signals were recorded for this decision." })
        : h(
            "div",
            { class: "table-wrap" },
            h(
              "table",
              { class: "signal-table" },
              h("thead", {}, h("tr", {}, ["Signal", "Disposition", "Value", "Conf.", "Points", "Explanation"].map((t) => h("th", { attrs: { scope: "col" }, text: t })))),
              h("tbody", {}, rows),
            ),
          ),
    );
  };

  const loadDecisions = async (): Promise<void> => {
    const current = store.selectedSite();
    if (!current) return;
    replace(decisionsHost, h("section", { class: "card" }, loadingBlock("Loading recent risk decisions…")));
    try {
      const list = await api.decisions(current.id, 25);
      if (!ctx.isCurrent()) return;
      renderDecisions(list);
    } catch (err) {
      if (!ctx.isCurrent()) return;
      replace(decisionsHost, errorState(errorMessage(err), () => void loadDecisions()));
    }
  };

  // ---- Save / discard --------------------------------------------------------

  const save = async (): Promise<void> => {
    if (saving) return;
    validationShown = true;
    serverError = null;
    const tv = validateThresholds(state.thresholds);
    rejectWeightErrors?.();
    const ok = tv.ok && weightsOk;
    // Show errors in place without rebuilding the form (keeps the weights disclosure open).
    syncThresholdErrors();
    if (!ok) {
      const lines: string[] = [];
      if (!tv.ok) lines.push(...Object.values(tv.fields).filter((x): x is string => Boolean(x)));
      lines.push(...weightErrors.filter((x): x is string => Boolean(x)), ...weightValueErrors.filter((x): x is string => Boolean(x)));
      replace(alertHost, callout("warn", "Some risk settings need attention", lines.length === 1 ? lines[0]! : h("ul", { style: { margin: "0", paddingLeft: "18px" } }, lines.map((l) => h("li", { text: l })))));
      updateBar();
      const firstBad = formHost.querySelector<HTMLElement>("[aria-invalid='true']");
      firstBad?.focus();
      return;
    }
    const current = store.selectedSite();
    if (!current) return;
    const ws = validateWeights(state.weights);
    // Config patches are JSON merge-patches, so deleted overrides must be sent
    // as explicit nulls (an absent key would keep the previous value).
    const overridePatch: Record<string, number | null> = { ...ws.overrides };
    for (const row of savedState.weights) {
      const savedName = row.name.trim();
      if (savedName && !(savedName in ws.overrides)) overridePatch[savedName] = null;
    }
    const payload = { thresholds: { ...state.thresholds }, collectors: { ...state.collectors }, weight_overrides: overridePatch };
    saving = true;
    setBusy(saveBtn, true);
    setBusy(topSave, true);
    updateBar();
    try {
      await api.patchSite(current.id, { config: { risk: payload } });
      try {
        const detail = await api.getSite(current.id);
        state = stateFromRisk(detail.config.risk);
        savedThresholds = { ...detail.config.risk.thresholds };
      } catch {
        // Fall back to what we sent, minus the null tombstones (they only mean "delete").
        state = stateFromRisk({ thresholds: payload.thresholds, collectors: payload.collectors, weight_overrides: ws.overrides });
        savedThresholds = { ...payload.thresholds };
      }
      savedState = clone(state);
      savedSnapshot = snapshot(state);
      validationShown = false;
      saving = false;
      setBusy(saveBtn, false);
      setBusy(topSave, false);
      if (ctx.isCurrent()) {
        alertHost.replaceChildren();
        renderForm();
        updateBar();
        toast("Risk settings saved.", "success");
      }
    } catch (err) {
      saving = false;
      setBusy(saveBtn, false);
      setBusy(topSave, false);
      serverError = errorMessage(err);
      if (ctx.isCurrent()) {
        replace(alertHost, callout("danger", "Couldn’t save risk settings", serverError));
        updateBar();
      }
      toast(serverError, "error");
    }
  };

  const discard = (): void => {
    if (!isDirty() || saving) return;
    state = clone(savedState);
    validationShown = false;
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
    replace(formHost, loadingBlock("Loading risk settings…"));
    replace(decisionsHost, h("section", { class: "card" }, loadingBlock("Loading recent risk decisions…")));
    try {
      const detail = await api.getSite(site.id);
      if (!ctx.isCurrent()) return;
      const risk = detail.config.risk;
      savedState = stateFromRisk(risk);
      state = clone(savedState);
      savedThresholds = { ...risk.thresholds };
      savedSnapshot = snapshot(state);
      validationShown = false;
      serverError = null;
      renderForm();
      updateBar();
    } catch (err) {
      if (!ctx.isCurrent()) return;
      replace(formHost, errorState(errorMessage(err), () => void load()));
      replace(decisionsHost);
      return;
    }
    void loadDecisions();
  };

  page.append(head, alertHost, formHost, decisionsHost, saveBar);
  void load();
}
