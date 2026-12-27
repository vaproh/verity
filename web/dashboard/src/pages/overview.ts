// Overview: 24h metrics, activity chart, challenge mix, recent risk decisions,
// quick start snippet and recent audit activity (or onboarding with no sites).

import { api, errorMessage } from "../api";
import { allSeriesVisible, createTimeSeriesChart, seriesLegend, seriesSummary, type SeriesToggleKey, type TimeSeriesChart, type VisibleSeries } from "../charts";
import type { Analytics, AuditEntry, RiskDecision, SecurityInfo } from "../data";
import { actionLabel, challengeTypeLabel, clamp, fmtMs, fmtNumber, fmtPercent, fmtRelative } from "../format";
import { icon } from "../icons";
import { embedLine } from "../snippets";
import { store } from "../store";
import type { PageCtx } from "../types";
import { btn, callout, card, codeBlock, countNumber, errorState, h, loadingBlock, pageHead, replace } from "../ui";
import { openCreateSiteDialog } from "./createSite";
import { bandPill, pointsLabel, scorePill, topSignals } from "./shared";

const MIX_COLORS: Record<string, string> = {
  arithmetic: "var(--accent)",
  image: "var(--ok)",
  text: "var(--warn)",
  audio: "var(--teal)",
  pow: "var(--ink-3)",
};

function splitDuration(ms: number | null): { value: string; unit: string } {
  const s = fmtMs(ms);
  if (s === "—") return { value: "—", unit: "" };
  const m = /^([\d.,]+)\s+(.+)$/.exec(s);
  return m ? { value: m[1]!, unit: m[2]! } : { value: s, unit: "" };
}

function metricTile(opts: { label: string; value: string | HTMLElement; unit?: string; caption: string; bar?: number; tone?: "ok" | "accent" }): HTMLElement {
  return h(
    "div",
    { class: `metric ${opts.tone ? `metric--${opts.tone}` : ""}`.trim() },
    h("div", { class: "metric__label", text: opts.label }),
    h("div", { class: "metric__value" }, opts.value, opts.unit ? h("span", { class: "metric__unit", text: opts.unit }) : null),
    opts.bar !== undefined ? h("div", { class: "metric__bar", attrs: { "aria-hidden": "true" } }, h("span", { style: { width: `${clamp(opts.bar, 0, 100)}%` } })) : null,
    h("div", { class: "metric__caption", text: opts.caption }),
  );
}

function onboarding(): HTMLElement {
  const cta = btn("Create your first site", { variant: "primary", icon: "plus", onClick: () => openCreateSiteDialog() });
  const steps: [string, string, string][] = [
    ["01", "Create a site", "Name the app or property that will embed the widget. Verity issues a public key and a secret key."],
    ["02", "Paste the embed snippet", "Add the script tag and render the widget with your public key. Styles stay isolated in a Shadow DOM."],
    ["03", "Watch decisions arrive", "Every request is scored server-side. See the signals, bands and outcomes here in the console."],
  ];
  return h(
    "div",
    { class: "page" },
    h(
      "section",
      { class: "onboarding" },
      h(
        "div",
        { class: "onboarding__inner" },
        h("div", { class: "onboarding__kicker" }, h("span", { class: "overline", style: { color: "var(--accent-ink)" }, text: "Getting started" })),
        h("h1", { class: "onboarding__title", text: "Start verifying humans, not surveilling them." }),
        h(
          "p",
          { class: "onboarding__lede", text: "Verity is a self-hosted CAPTCHA that scores each request from deterministic signals, approves the quiet majority without friction, and shows its reasoning for every decision." },
        ),
        h(
          "ol",
          { class: "onboarding__steps" },
          steps.map(([num, title, text]) =>
            h("li", { class: "onboard-step" }, h("div", { class: "onboard-step__num", text: num }), h("h2", { class: "onboard-step__title", text: title }), h("p", { class: "onboard-step__text", text })),
          ),
        ),
        h(
          "div",
          { class: "onboarding__actions" },
          cta,
          h("span", { class: "onboarding__note", text: "Takes about a minute. The secret key is shown once, right after creation." }),
        ),
      ),
    ),
    h(
      "div",
      { class: "grid grid--3" },
      [
        { icon: "shield" as const, title: "Explainable by default", text: "Every risk decision lists the signals, dispositions and points behind the score." },
        { icon: "zap" as const, title: "Passive first", text: "Low-risk visitors get a token without solving anything. Stronger checks only appear when needed." },
        { icon: "lock" as const, title: "Self-hosted", text: "One binary, SQLite and local assets. No third-party scripts, fonts or phone-home calls." },
      ].map((f) =>
        h(
          "div",
          { class: "card" },
          h("div", { class: "card-body" }, h("div", { class: "empty__icon" }, icon(f.icon, 18)), h("h2", { class: "card-title", text: f.title }), h("p", { class: "card-sub", style: { marginTop: "6px" }, text: f.text })),
        ),
      ),
    ),
  );
}

function overviewSkeleton(): HTMLElement {
  return h(
    "div",
    { class: "stack", attrs: { "aria-busy": "true" } },
    h("div", { class: "skeleton", style: { height: "112px", borderRadius: "12px" } }),
    h(
      "div",
      { class: "grid grid--7-5" },
      h("div", { class: "skeleton", style: { height: "330px", borderRadius: "12px" } }),
      h("div", { class: "skeleton", style: { height: "330px", borderRadius: "12px" } }),
    ),
    loadingBlock("Loading the last 24 hours…"),
  );
}

export function mount(ctx: PageCtx): void {
  ctx.setTopAction(btn("New site", { variant: "primary", icon: "plus", onClick: () => openCreateSiteDialog({ onCreated: () => ctx.isCurrent() && void reload() }) }));

  const page = h("div", { class: "page" });
  ctx.root.append(page);
  let bodyHost: HTMLElement | null = null;
  let chart: TimeSeriesChart | null = null;
  ctx.onCleanup(() => {
    chart?.destroy();
    chart = null;
  });

  const renderOnboardingIfEmpty = async (): Promise<boolean> => {
    if (store.sites.length === 0) {
      try {
        await store.loadSites();
      } catch {
        // If listing fails we may still know sites from boot; fall through.
      }
      if (!ctx.isCurrent()) return true;
    }
    if (store.sites.length === 0) {
      page.replaceChildren(onboarding());
      return true;
    }
    return false;
  };

  const reload = async (): Promise<void> => {
    chart?.destroy();
    chart = null;
    const site = store.selectedSite();
    const head = pageHead({
      overline: "Monitor · Overview",
      title: "Overview",
      lede: site ? `The last 24 hours for ${site.name}.` : "The last 24 hours across this Verity instance.",
    });
    bodyHost = h("div", { class: "stack" }, overviewSkeleton());
    page.replaceChildren(head, bodyHost);
    if (!site) return;
    const controller = new AbortController();
    const onCleanupAbort = () => controller.abort();
    ctx.onCleanup(onCleanupAbort);

    const [aRes, dRes, sRes] = await Promise.allSettled([api.analytics(site.id, "24h", controller.signal), api.decisions(site.id, 6, controller.signal), api.security(controller.signal)]);
    if (!ctx.isCurrent()) return;

    const analytics: Analytics | null = aRes.status === "fulfilled" ? aRes.value : null;
    const decisions: RiskDecision[] | null = dRes.status === "fulfilled" ? dRes.value : null;
    const security: SecurityInfo | null = sRes.status === "fulfilled" ? sRes.value : null;

    if (!analytics) {
      const msg = aRes.status === "rejected" ? errorMessage(aRes.reason) : "The analytics request failed.";
      replace(bodyHost, errorState(msg, () => void reload()));
      return;
    }
    const nodes: HTMLElement[] = [];
    nodes.push(buildMetrics(analytics));

    let visible: VisibleSeries = allSeriesVisible();
    const chartMount = h("div");
    const chartCard = h(
      "section",
      { class: "card chart-card" },
      h(
        "div",
        { class: "chart-head-row" },
        h("div", {}, h("div", { class: "overline", text: "Activity · last 24 hours" }), h("h2", { class: "card-title", text: "Requests, verified & blocked" })),
        seriesLegend(visible, (key: SeriesToggleKey, checked: boolean) => {
          visible = { ...visible, [key]: checked };
          if (chart && analytics.series.length > 0) chart.setData(analytics.series, visible, analytics.interval || "hour", seriesSummary(analytics.series, analytics.interval || "hour"));
        }),
      ),
      h("div", { class: "card-body" }, analytics.series.length > 0 ? chartMount : h("div", { class: "empty", style: { padding: "28px 12px" } }, h("p", { class: "muted small", text: "No activity has been recorded in the last 24 hours yet." }))),
    );

    const mixCard = buildMix(analytics);

    const decisionsCard = buildDecisions(decisions, dRes.status === "rejected" ? errorMessage(dRes.reason) : null, ctx, () => void reload());
    const quickCard = buildQuickStart(ctx);
    const activityCard = buildActivity(security, security ? null : sRes.status === "rejected" ? errorMessage(sRes.reason) : "Unavailable", ctx);

    nodes.push(h("div", { class: "grid grid--7-5" }, chartCard, mixCard));
    nodes.push(h("div", { class: "grid grid--7-5" }, decisionsCard, h("div", { class: "stack" }, quickCard, activityCard)));
    replace(bodyHost, ...nodes);

    if (analytics.series.length > 0) {
      chart = createTimeSeriesChart(chartMount, { height: 252 });
      chart.setData(analytics.series, visible, analytics.interval || "hour", seriesSummary(analytics.series, analytics.interval || "hour"));
    }
  };

  void (async () => {
    if (await renderOnboardingIfEmpty()) return;
    if (!ctx.isCurrent()) return;
    await reload();
  })();
}

function buildMetrics(a: Analytics): HTMLElement {
  const t = a.totals;
  const issuedShare = t.requests > 0 ? t.challenges_issued / t.requests : 0;
  const completion = splitDuration(a.completion.p50_ms);
  return h(
    "section",
    { class: "metric-strip", attrs: { "aria-label": "Last 24 hours at a glance" } },
    metricTile({ label: "Requests", value: countNumber(t.requests, fmtNumber), caption: "last 24 hours" }),
    metricTile({ label: "Challenges issued", value: countNumber(t.challenges_issued, fmtNumber), caption: t.requests > 0 ? `${fmtPercent(issuedShare)} of requests` : "last 24 hours" }),
    metricTile({ label: "Verified", value: countNumber(t.verified, fmtNumber), caption: `${fmtNumber(t.passive_approved)} approved passively` }),
    metricTile({ label: "Success rate", value: countNumber(t.success_rate * 100, (n) => n.toFixed(1)), unit: "%", caption: `${fmtNumber(t.failed)} failed attempts`, bar: t.success_rate * 100, tone: "ok" }),
    metricTile({ label: "Avg completion · p50", value: completion.value, unit: completion.unit, caption: "interactive solves" }),
  );
}

function buildMix(a: Analytics): HTMLElement {
  const rows = a.challenge_types.filter((c) => c.issued > 0).sort((x, y) => y.issued - x.issued);
  const total = rows.reduce((s, r) => s + r.issued, 0);
  const verified = rows.reduce((s, r) => s + r.verified, 0);
  const max = rows.reduce((m, r) => Math.max(m, r.issued), 0);
  const body =
    rows.length === 0
      ? h("p", { class: "muted small", style: { padding: "18px 0 8px" }, text: "No interactive challenges were issued in this window. Passive approvals don’t appear here." })
      : h(
          "div",
          {},
          h(
            "div",
            { class: "mix-list" },
            rows.map((r) =>
              h(
                "div",
                { class: "mix-row" },
                h("span", { class: "mix-row__label", text: challengeTypeLabel(r.type), title: challengeTypeLabel(r.type) }),
                h("span", { class: "mix-row__track", attrs: { "aria-hidden": "true" } }, h("span", { class: "mix-row__fill", style: { width: `${max > 0 ? Math.max(3, (r.issued / max) * 100) : 0}%`, background: MIX_COLORS[r.type] ?? "var(--accent)" } })),
                h("span", { class: "mix-row__count", text: fmtNumber(r.issued) }),
              ),
            ),
          ),
          h("div", { class: "mix-foot" }, h("span", { text: `${fmtNumber(total)} challenges issued` }), h("span", { text: `${fmtPercent(total > 0 ? verified / total : 0)} verified` })),
        );
  return card({ overline: "Challenge mix", title: "What visitors solved", sub: "Issued challenges by type", body });
}

function buildDecisions(decisions: RiskDecision[] | null, error: string | null, ctx: PageCtx, retry: () => void): HTMLElement {
  const head = {
    overline: "Risk engine",
    title: "Recent risk decisions",
    sub: "Each request is scored server-side from deterministic signals.",
    actions: btn("All decisions", { variant: "ghost", size: "sm", iconRight: "chevronRight", onClick: () => ctx.navigate("intelligence") }),
  };
  if (!decisions) {
    return card({ ...head, flush: true, body: h("div", { class: "card-body" }, callout("danger", "Couldn’t load decisions", error ?? "Try again in a moment."), h("div", { style: { marginTop: "10px" } }, btn("Retry", { variant: "secondary", size: "sm", icon: "refresh", onClick: retry }))) });
  }
  if (decisions.length === 0) {
    return card({
      ...head,
      flush: true,
      body: h(
        "div",
        { class: "empty", style: { padding: "26px 16px 30px" } },
        h("div", { class: "empty__icon" }, icon("intelligence", 20)),
        h("h3", { class: "empty__title", text: "No risk decisions yet" }),
        h("p", { class: "empty__body", text: "Decisions appear here as soon as a visitor loads the widget with this site’s public key." }),
      ),
    });
  }
  const list = h(
    "ul",
    { class: "decision-list" },
    decisions.map((d) => {
      const top = topSignals(d.signals, 2);
      return h(
        "li",
        { class: "decision-item" },
        scorePill(d.score, d.band),
        h(
          "div",
          { class: "decision-item__main" },
          h("div", { class: "decision-item__title" }, h("span", { text: actionLabel(d.action) }), bandPill(d.band)),
          h(
            "div",
            { class: "decision-item__signals" },
            top.length > 0
              ? top.map((s) => h("span", {}, s.name, " ", h("b", { class: "sig-pts", text: pointsLabel(s.points) })))
              : h("span", { text: "no contributing signals" }),
          ),
        ),
        h("time", { class: "decision-item__time", text: fmtRelative(d.ts) }),
      );
    }),
  );
  return card({ ...head, flush: true, body: list });
}

function buildQuickStart(ctx: PageCtx): HTMLElement {
  const site = store.selectedSite();
  const pub = site?.public_key ?? "";
  const body: HTMLElement[] = [];
  if (pub) {
    body.push(h("p", { class: "small", style: { color: "var(--ink-2)", marginBottom: "10px" }, text: "Add the script to your page, then render the widget into any container with this site’s public key." }));
    body.push(codeBlock(embedLine(location.origin, pub), { label: "HTML · public key", copy: true, class: "quickstart-snippet code-card--wrap" }));
  } else {
    body.push(callout("warn", "No active public key", "This site has no active key right now. Rotate keys to issue a fresh pair."));
  }
  body.push(
    h(
      "div",
      { class: "quickstart-links" },
      btn("API keys & SDKs", { variant: "secondary", size: "sm", icon: "keys", onClick: () => ctx.navigate("keys") }),
      btn("Customize appearance", { variant: "ghost", size: "sm", icon: "appearance", onClick: () => ctx.navigate("appearance") }),
    ),
  );
  return card({ overline: "Quick start", title: "Embed the widget", body: h("div", {}, body) });
}

function buildActivity(security: SecurityInfo | null, error: string | null, ctx: PageCtx): HTMLElement {
  const actions = btn("All activity", { variant: "ghost", size: "sm", iconRight: "chevronRight", onClick: () => ctx.navigate("security") });
  if (!security) {
    return card({ overline: "Audit trail", title: "Recent activity", actions, body: h("p", { class: "muted small", text: error ?? "Activity is unavailable right now." }) });
  }
  const entries: AuditEntry[] = security.audit.slice(0, 4);
  if (entries.length === 0) {
    return card({ overline: "Audit trail", title: "Recent activity", actions, body: h("p", { class: "muted small", text: "No audit activity has been recorded yet." }) });
  }
  return card({
    overline: "Audit trail",
    title: "Recent activity",
    actions,
    body: h(
      "ul",
      { class: "audit-mini" },
      entries.map((e) => {
        const lv = e.level === "error" ? "error" : e.level === "warn" || e.level === "warning" ? "warn" : "info";
        return h(
          "li",
          { class: "audit-mini__item" }, 
          h("span", { class: `audit-mini__dot audit-mini__dot--${lv}`, attrs: { "aria-hidden": "true" } }),
          h("div", { class: "audit-mini__body" }, h("div", { class: "audit-mini__msg", text: e.message || e.event }), h("div", { class: "audit-mini__meta" }, h("span", { text: e.event }), h("span", { text: fmtRelative(e.ts) }))),
        );
      }),
    ),
  });
}
