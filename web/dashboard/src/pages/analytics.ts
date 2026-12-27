// Analytics: range controls, stat cards, SVG time series with toggles and a
// data-table alternative, challenge-type table, risk bands, latency and actions.

import { api, errorMessage, isAbort } from "../api";
import {
  allSeriesVisible,
  bandShareRows,
  createTimeSeriesChart,
  rankBarWidths,
  seriesIsEmpty,
  seriesLegend,
  seriesSummary,
  type SeriesToggleKey,
  type TimeSeriesChart,
  type VisibleSeries,
} from "../charts";
import type { Analytics, BreakdownRow, LiveEvent, SecurityInfo } from "../data";
import { RISK_BAND_COLORS, challengeTypeLabel, fmtBand, fmtDate, fmtDateShort, fmtDayMonth, fmtMs, fmtNumber, fmtPercent, fmtRelative, fmtTime, humanize } from "../format";
import { icon } from "../icons";
import { store } from "../store";
import type { PageCtx } from "../types";
import { btn, card, countNumber, emptyState, errorState, h, loadingBlock, pageHead, replace, segmented, toggle } from "../ui";

type Range = "24h" | "7d" | "30d";
const RANGE_LABEL: Record<Range, string> = { "24h": "last 24 hours", "7d": "last 7 days", "30d": "last 30 days" };

const STAT_DOTS: Record<string, string> = {
  requests: "var(--chart-requests)",
  issued: "var(--accent)",
  verified: "var(--chart-verified)",
  failed: "var(--chart-failed)",
  passive: "var(--teal)",
  blocked: "var(--chart-blocked)",
  limited: "var(--chart-rate-limited)",
  rate: "var(--chart-verified)",
};

function deltaPct(current: number, previous: number): number | null {
  if (!Number.isFinite(previous) || previous <= 0) return null;
  return ((current - previous) / previous) * 100;
}

function deltaPill(pct: number | null, suffix = "vs prior period"): HTMLElement | null {
  if (pct === null) return null;
  const up = pct >= 0;
  const rounded = Math.abs(pct) < 0.05 ? 0 : pct;
  return h(
    "span",
    { class: `delta-pill ${up ? "delta-pill--up" : "delta-pill--down"}`, attrs: { title: `${rounded >= 0 ? "+" : ""}${rounded.toFixed(1)}% ${suffix}` } },
    icon(up ? "arrowUp" : "arrowDown", 11),
    h("span", { text: `${rounded >= 0 ? "+" : "−"}${Math.abs(rounded).toFixed(1)}%` }),
  );
}

const COUNTRY_NAMES: Record<string, string> = {
  IN: "India", US: "United States", DE: "Germany", GB: "United Kingdom", FR: "France", NL: "Netherlands",
  BR: "Brazil", JP: "Japan", SG: "Singapore", CA: "Canada", AU: "Australia", SE: "Sweden", PL: "Poland",
};

export function breakdownLabel(key: string): string {
  return COUNTRY_NAMES[key] ?? humanize(key.replace(/[_-]+/g, " "));
}

function statTile(opts: { label: string; value: number | string; format?: (n: number) => string; unit?: string; caption: string; dot?: string; bar?: number; delta?: number | null; deltaTitle?: string }): HTMLElement {
  const valueNode = typeof opts.value === "number" && opts.format ? countNumber(opts.value, opts.format) : opts.value;
  const delta = opts.delta !== undefined && opts.delta !== null ? deltaPill(opts.delta, opts.deltaTitle) : null;
  return h(
    "div",
    { class: "stat-card" },
    h("div", { class: "stat-card__label" }, opts.dot ? h("span", { class: "stat-card__dot", style: { background: opts.dot }, attrs: { "aria-hidden": "true" } }) : null, opts.label),
    h("div", { class: "stat-card__value" }, valueNode, opts.unit ? h("span", { class: "stat-card__unit", text: opts.unit }) : null),
    opts.bar !== undefined ? h("div", { class: "stat-card__bar", attrs: { "aria-hidden": "true" } }, h("span", { style: { width: `${Math.min(100, Math.max(0, opts.bar))}%`, background: opts.dot ?? "var(--accent)" } })) : null,
    h("div", { class: "stat-card__caption" }, opts.caption, delta),
  );
}

function analyticsSkeleton(): HTMLElement {
  const grid = h("div", { class: "stat-grid", attrs: { "aria-hidden": "true" } });
  for (let i = 0; i < 8; i++) grid.append(h("div", { class: "skeleton", style: { height: "104px", borderRadius: "11px" } }));
  return h("div", { class: "stack", attrs: { "aria-busy": "true" } }, grid, h("div", { class: "skeleton", style: { height: "360px", borderRadius: "12px" } }), loadingBlock("Crunching the numbers…"));
}

function fmtWait(ms: number | null): string {
  return fmtMs(ms);
}

function barList(rows: BreakdownRow[], limit = 8, labelFn: (key: string) => string = breakdownLabel): HTMLElement {
  if (rows.length === 0) return h("p", { class: "muted small", text: "No data in this window." });
  const top = rows.slice(0, limit);
  const total = rows.reduce((sum, r) => sum + r.count, 0);
  const max = top.reduce((m, r) => Math.max(m, r.count), 0);
  return h(
    "div",
    { class: "bar-list" },
    top.map((r) =>
      h(
        "div",
        { class: "bar-list__row" },
        h("span", { class: "bar-list__label", title: labelFn(r.key), text: labelFn(r.key) }),
        h("span", { class: "bar-list__track", attrs: { "aria-hidden": "true" } }, h("span", { class: "bar-list__fill", style: { width: `${max > 0 ? Math.max(3, (r.count / max) * 100) : 0}%` } })),
        h("span", { class: "bar-list__val" }, fmtNumber(r.count), " ", h("small", { text: total > 0 ? `${((r.count / total) * 100).toFixed(0)}%` : "—" })),
      ),
    ),
  );
}

function miniBreakGroup(title: string, rows: BreakdownRow[]): HTMLElement {
  return h("div", { class: "mini-break" }, h("div", { class: "overline", text: title }), barList(rows, 5, (key) => humanize(key)));
}

function buildBreakdowns(data: Analytics): HTMLElement {
  const b = data.breakdowns;
  const allEmpty = Object.values(b).every((rows) => rows.length === 0);
  if (allEmpty) {
    return card({
      overline: "Breakdowns",
      title: "Traffic composition",
      sub: "Country, network, agent and client breakdowns for this window.",
      body: h("p", { class: "muted small", text: "This server did not report breakdown dimensions for the selected window yet." }),
    });
  }
  const countriesCard = card({
    overline: "Geography",
    title: "Requests by country",
    sub: "Country resolved from the request address (IPv6 bucketed to /64).",
    body: h("div", { dataset: { breakdown: "countries" } }, barList(b.countries, 10, (key) => `${key} · ${COUNTRY_NAMES[key] ?? key}`)),
  });
  const networksCard = card({
    overline: "Network",
    title: "Network types",
    sub: "Hosting, proxy, VPN and residential classifications.",
    body: h("div", { dataset: { breakdown: "networks" } }, barList(b.networks, 8)),
  });
  const flagsCard = card({
    overline: "Risk",
    title: "Top risk flags",
    sub: "Signals that contributed the most to risk scores.",
    body: h("div", { dataset: { breakdown: "risk_flags" } }, barList(b.risk_flags, 8)),
  });
  const agentsCard = card({
    overline: "Agents",
    title: "Agents & clients",
    sub: "Human browsers, verified crawlers and automation classes.",
    body: h("div", { dataset: { breakdown: "agents" } }, barList(b.agents, 8)),
  });
  const failuresCard = card({
    overline: "Failures",
    title: "Failure reasons",
    sub: "Why challenges were exhausted or abandoned.",
    body: h("div", { dataset: { breakdown: "failure_reasons" } }, barList(b.failure_reasons, 8)),
  });
  const clientCard = card({
    overline: "Client",
    title: "Browsers, OS & devices",
    sub: "Parsed from the User-Agent and client hints of verified requests.",
    body: h(
      "div",
      { class: "grid grid--even", dataset: { breakdown: "clients" } },
      miniBreakGroup("Browsers", b.browsers),
      miniBreakGroup("Operating systems", b.os),
      miniBreakGroup("Devices", b.devices),
    ),
  });
  return h(
    "div",
    { class: "stack", dataset: { breakdowns: "true" } },
    h("div", { class: "grid grid--even" }, countriesCard, networksCard),
    h("div", { class: "grid grid--even" }, flagsCard, agentsCard),
    h("div", { class: "grid grid--even" }, failuresCard, clientCard),
  );
}

export function mount(ctx: PageCtx): void {
  const page = h("div", { class: "page" });
  ctx.root.append(page);

  let range: Range = "24h";
  let visible: VisibleSeries = allSeriesVisible();
  let chart: TimeSeriesChart | null = null;
  let current: Analytics | null = null;
  let controller: AbortController | null = null;
  let securityInfo: SecurityInfo | null = null;
  let liveOn = false;
  let liveTimer: number | null = null;
  let liveHost: HTMLElement | null = null;
  let liveEvents: LiveEvent[] = [];
  let liveError: string | null = null;
  let liveLoading = false;

  ctx.onCleanup(() => {
    controller?.abort();
    chart?.destroy();
    chart = null;
    if (liveTimer !== null) {
      window.clearInterval(liveTimer);
      liveTimer = null;
    }
  });

  const bodyHost = h("div", { class: "stack" });
  const refreshTop = btn("Refresh", { variant: "secondary", icon: "refresh", onClick: () => void load() });
  ctx.setTopAction(refreshTop);

  const rangeSeg = segmented<string>({
    options: [
      { value: "24h", label: "24h" },
      { value: "7d", label: "7d" },
      { value: "30d", label: "30d" },
    ],
    value: range,
    ariaLabel: "Time range",
    onChange: (v) => {
      range = v === "7d" ? "7d" : v === "30d" ? "30d" : "24h";
      void load();
    },
  });

  const renderLive = (): void => {
    if (!liveHost) return;
    if (liveError) {
      replace(liveHost, h("p", { class: "inline-error", attrs: { role: "alert" }, text: `Live stream unavailable: ${liveError}` }));
      return;
    }
    if (liveLoading && liveEvents.length === 0) {
      replace(liveHost, loadingBlock(liveOn ? "Listening for the next events…" : "Live stream paused"));
      return;
    }
    if (liveEvents.length === 0) {
      replace(liveHost, loadingBlock(liveOn ? "Listening for the next events…" : "Live stream paused"));
      return;
    }
    replace(
      liveHost,
      h(
        "ul",
        { class: "live-list" },
        liveEvents.map((ev) =>
          h(
            "li",
            { class: "live-event" },
            h("span", { class: `live-event__dot live-event__dot--${ev.outcome || "info"}`, attrs: { "aria-hidden": "true" } }),
            h(
              "div",
              { class: "live-event__main" },
              h("div", { class: "live-event__title" }, h("span", { class: "mono", text: ev.action || "default" }), h("span", { class: "muted", text: `· ${ev.challenge || "passive"}` }), ev.agent && ev.agent !== "human" ? h("span", { class: "pill pill--neutral", text: ev.agent }) : null),
              h("div", { class: "live-event__meta" }, h("span", { text: ev.country || "—" }), h("span", { text: `risk ${fmtNumber(ev.risk)}` }), h("span", { text: ev.band || "—" }), h("span", { text: ev.outcome || "—" })),
            ),
            h("time", { class: "live-event__time", text: fmtRelative(ev.ts) }),
          ),
        ),
      ),
    );
  };

  const refreshLive = async (): Promise<void> => {
    if (!liveOn || !ctx.isCurrent()) return;
    liveLoading = true;
    if (liveEvents.length === 0) renderLive();
    try {
      const events = await api.liveEvents(store.selectedSiteId, 8);
      if (!ctx.isCurrent()) return;
      liveEvents = events;
      liveError = null;
    } catch (err) {
      if (!ctx.isCurrent()) return;
      liveError = errorMessage(err);
    }
    liveLoading = false;
    renderLive();
  };

  const setLive = (on: boolean): void => {
    liveOn = on;
    if (liveTimer !== null) {
      window.clearInterval(liveTimer);
      liveTimer = null;
    }
    liveError = null;
    if (on) {
      liveEvents = [];
      void refreshLive();
      liveTimer = window.setInterval(() => void refreshLive(), 3000);
    } else {
      liveEvents = [];
    }
    renderLive();
  };

  const site = store.selectedSite();
  const head = pageHead({
    overline: "Monitor · Analytics",
    title: "Analytics",
    lede: site ? `How ${site.name} is being verified — traffic, challenge mix and completion latency for the selected range.` : "Traffic, challenge mix and completion latency across all sites for the selected range.",
    actions: [rangeSeg.el],
  });
  page.append(head, bodyHost);

  const timeLabel = (t: number, interval: string): string => (interval === "day" ? fmtDateShort(t) : `${fmtDayMonth(t)} ${fmtTime(t)}`);

  const render = (data: Analytics): void => {
    chart?.destroy();
    chart = null;
    const siteNow = store.selectedSite();
    const t = data.totals;
    const rangeLabel = RANGE_LABEL[range];
    const interval = data.interval === "day" ? "day" : "hour";

    if (t.requests === 0 && seriesIsEmpty(data.series)) {
      const wider: Range | null = range === "24h" ? "7d" : range === "7d" ? "30d" : null;
      const tryWider = wider
        ? btn(`Try the last ${wider === "7d" ? "7 days" : "30 days"}`, {
            variant: "secondary",
            icon: "clock",
            onClick: () => {
              range = wider;
              rangeSeg.set(wider);
              void load();
            },
          })
        : null;
      const keyBtn = btn("Go to API keys", { variant: "primary", icon: "keys", onClick: () => ctx.navigate("keys") });
      replace(
        bodyHost,
        h(
          "div",
          { class: "card" },
          emptyState({
            icon: "analytics",
            title: `No traffic in the ${rangeLabel}`,
            body: siteNow
              ? `No requests were recorded for ${siteNow.name} in this window. Once the widget is embedded with its public key, requests, challenges and completion times appear here.`
              : "No requests were recorded in this window yet. Create a site and embed the widget to start collecting analytics.",
            action: h("div", { class: "row", style: { justifyContent: "center" } }, keyBtn, tryWider),
          }),
        ),
      );
      return;
    }

    // ---- Stat tiles -------------------------------------------------------
    const completed = t.verified + t.failed;
    const cmp = data.comparison;
    const deltaTitle = `vs prior ${rangeLabel.replace("last ", "")}`;
    const stats = h(
      "div",
      { class: "stat-grid" },
      statTile({ label: "Requests", value: t.requests, format: fmtNumber, caption: "Verification requests received", dot: STAT_DOTS.requests, delta: cmp ? deltaPct(t.requests, cmp.requests) : null, deltaTitle }),
      statTile({ label: "Challenges issued", value: t.challenges_issued, format: fmtNumber, caption: t.requests > 0 ? `${fmtPercent(t.challenges_issued / t.requests)} of requests` : "Challenges presented", dot: STAT_DOTS.issued }),
      statTile({ label: "Verified", value: t.verified, format: fmtNumber, caption: "Verification tokens issued", dot: STAT_DOTS.verified, delta: cmp ? deltaPct(t.verified, cmp.verified) : null, deltaTitle }),
      statTile({ label: "Failed (exhausted)", value: t.failed, format: fmtNumber, caption: "Wrong answers or out of attempts", dot: STAT_DOTS.failed }),
      statTile({ label: "Success rate", value: t.success_rate * 100, format: (n) => n.toFixed(1), unit: "%", caption: completed > 0 ? `${fmtNumber(t.verified)} of ${fmtNumber(completed)} completed` : "No completed challenges", dot: STAT_DOTS.rate, bar: t.success_rate * 100, delta: cmp ? deltaPct(t.success_rate, cmp.success_rate) : null, deltaTitle }),
      statTile({ label: "Passive approved", value: t.passive_approved, format: fmtNumber, caption: "Approved with no interaction", dot: STAT_DOTS.passive }),
      statTile({ label: "Blocked", value: t.blocked, format: fmtNumber, caption: "Rejected as high risk (429)", dot: STAT_DOTS.blocked, delta: cmp ? deltaPct(t.blocked, cmp.blocked) : null, deltaTitle }),
      statTile({ label: "Rate limited", value: t.rate_limited, format: fmtNumber, caption: `${fmtNumber(data.rate_limit_events)} limiter events recorded`, dot: STAT_DOTS.limited }),
    );

    // ---- Time series card -------------------------------------------------
    const chartMount = h("div");
    const drawLegend = (): HTMLElement =>
      seriesLegend(visible, (key: SeriesToggleKey, checked: boolean) => {
        visible = { ...visible, [key]: checked };
        if (chart && current) chart.setData(current.series, visible, interval, seriesSummary(current.series, interval));
      });
    const hasSeries = data.series.length > 0 && !seriesIsEmpty(data.series);
    const tableRows = data.series.map((p) =>
      h(
        "tr",
        {},
        h("td", { class: "nowrap" }, timeLabel(p.t, interval)),
        h("td", { class: "num", text: fmtNumber(p.requests) }),
        h("td", { class: "num", text: fmtNumber(p.verified) }),
        h("td", { class: "num", text: fmtNumber(p.failed) }),
        h("td", { class: "num", text: fmtNumber(p.blocked) }),
        h("td", { class: "num", text: fmtNumber(p.rate_limited) }),
      ),
    );
    const tbody = h("tbody", {}, tableRows);
    const tableDetails = h(
      "details",
      { class: "data-disclosure" },
      h("summary", {}, icon("chevronRight", 14), "View data table", h("span", { class: "muted small", text: `· ${data.series.length} ${interval === "day" ? "daily" : "hourly"} buckets` })),
      h(
        "div",
        { class: "table-wrap", style: { maxHeight: "320px", overflow: "auto" } },
        h(
          "table",
          { class: "table table--compact", attrs: { "aria-label": "Requests over time data table" } },
          h("thead", {}, h("tr", {}, ["Time", "Requests", "Verified", "Failed", "Blocked", "Rate limited"].map((label, i) => h("th", { class: i > 0 ? "t-right" : "", attrs: { scope: "col" }, text: label })))),
          tbody,
        ),
      ),
    );
    const chartCard = h(
      "section",
      { class: "card chart-card" },
      h(
        "div",
        { class: "chart-head-row" },
        h(
          "div",
          {},
          h("div", { class: "overline", text: `Time series · ${rangeLabel}` }),
          h("h2", { class: "card-title", text: "Requests over time" }),
          h("div", { class: "card-sub", text: `${interval === "day" ? "Daily" : "Hourly"} buckets · ${fmtDate(data.from)} → ${fmtDate(data.to)}` }),
        ),
        drawLegend(),
      ),
      h("div", { class: "card-body" }, hasSeries ? chartMount : h("div", { class: "empty", style: { padding: "30px 12px" } }, h("p", { class: "muted small", text: "No buckets were recorded in this range." })), data.series.length > 0 ? tableDetails : null),
    );

    // ---- Challenge types + risk bands --------------------------------------
    const types = [...data.challenge_types].sort((a, b) => b.issued - a.issued);
    const typesTable =
      types.length === 0
        ? h("p", { class: "muted small", text: "No challenges were issued in this window." })
        : h(
            "div",
            { class: "table-wrap" },
            h(
              "table",
              { class: "table table--compact", attrs: { "aria-label": "Challenge types" } },
              h("thead", {}, h("tr", {}, ["Type", "Issued", "Verified", "Failed", "Avg verify", "p50 completion", "p95 completion"].map((label, i) => h("th", { class: i > 0 ? "t-right" : "", attrs: { scope: "col" }, text: label })))),
              h(
                "tbody",
                {},
                types.map((c) =>
                  h(
                    "tr",
                    {},
                    h("td", {}, h("span", { class: "cell-title", text: challengeTypeLabel(c.type) }), h("span", { class: "cell-sub", text: c.type })),
                    h("td", { class: "num", text: fmtNumber(c.issued) }),
                    h("td", { class: "num", text: fmtNumber(c.verified) }),
                    h("td", { class: "num", text: fmtNumber(c.failed) }),
                    h("td", { class: "num", text: fmtWait(c.avg_verify_ms) }),
                    h("td", { class: "num", text: fmtWait(c.p50_completion_ms) }),
                    h("td", { class: "num", text: fmtWait(c.p95_completion_ms) }),
                  ),
                ),
              ),
            ),
          );
    const typesCard = card({ overline: "Challenge types", title: "Outcomes by provider", sub: "Verify latency is server time; completion runs from issue to verified.", flush: true, body: h("div", { class: "card-body", style: { paddingTop: "6px", paddingBottom: "8px" } }, typesTable) });

    const bandRows = bandShareRows(data.risk_bands);
    const bandTotal = bandRows.reduce((s, r) => s + r.count, 0);
    const bandsCard = card({
      overline: "Risk bands",
      title: "Where scores landed",
      sub: "Distribution of risk bands across scored requests.",
      body:
        bandTotal === 0
          ? h("p", { class: "muted small", text: "No risk decisions were scored in this window." })
          : h(
              "div",
              { class: "band-bars" },
              bandRows.map((r) => {
                const color = RISK_BAND_COLORS[r.band as keyof typeof RISK_BAND_COLORS] ?? "var(--ink-3)";
                return h(
                  "div",
                  { class: "band-bars__row" },
                  h("span", { class: "band-bars__name" }, h("span", { style: { width: "8px", height: "8px", borderRadius: "2px", background: color, display: "inline-block", flex: "none" }, attrs: { "aria-hidden": "true" } }), fmtBand(r.band)),
                  h("span", { class: "band-bars__track", attrs: { "aria-hidden": "true" } }, h("span", { class: "band-bars__fill", style: { width: `${Math.max(r.count > 0 ? 2 : 0, r.pct)}%`, background: color } })),
                  h("span", { class: "band-bars__val" }, fmtNumber(r.count), " ", h("small", { text: `${r.pct.toFixed(1)}%` })),
                );
              }),
            ),
    });

    // ---- Latency + top actions ---------------------------------------------
    const latencyCell = (label: string, value: string, caption: string): HTMLElement => h("div", { class: "latency-cell" }, h("div", { class: "stat-card__label" }, label), h("div", { class: "latency-cell__num", text: value }), h("div", { class: "latency-cell__cap", text: caption }));
    const latencyCard = card({
      overline: "Latency & completion",
      title: "How long visitors take",
      sub: "Server-side verification cost and the time from challenge issue to a verified token.",
      body: h(
        "div",
        { class: "latency-grid" },
        latencyCell("Verify p50", fmtMs(data.latency.verify_p50_ms), "Median server verify time"),
        latencyCell("Verify p95", fmtMs(data.latency.verify_p95_ms), "95th percentile verify time"),
        latencyCell("Completion p50", fmtMs(data.completion.p50_ms), "Issue → verified · median"),
        latencyCell("Completion p95", fmtMs(data.completion.p95_ms), "Issue → verified · 95th percentile"),
      ),
    });

    const actions = [...data.top_actions].sort((a, b) => b.count - a.count);
    const widths = rankBarWidths(actions.map((a) => a.count));
    const actionsCard = card({
      overline: "Top actions",
      title: "What visitors are doing",
      sub: "The action option passed to Verity.render, counted per request.",
      body:
        actions.length === 0
          ? h("p", { class: "muted small", text: "No actions were recorded in this window." })
          : h(
              "ol",
              { class: "rank-list" },
              actions.map((a, i) =>
                h(
                  "li",
                  { class: "rank-row" },
                  h("span", { class: "rank-row__idx", text: String(i + 1).padStart(2, "0") }),
                  h("span", { class: "rank-row__name", text: a.action || "default", title: a.action }),
                  h("span", { class: "rank-row__track", attrs: { "aria-hidden": "true" } }, h("span", { class: "rank-row__fill", style: { width: `${Math.max(2, widths[i] ?? 0)}%` } })),
                  h("span", { class: "rank-row__val", text: fmtNumber(a.count) }),
                ),
              ),
            ),
    });

    // ---- What changed + live stream / retention ----------------------------
    const changeItems: [string, string, number | null][] = cmp
      ? [
          ["Requests", fmtNumber(t.requests), deltaPct(t.requests, cmp.requests)],
          ["Verified", fmtNumber(t.verified), deltaPct(t.verified, cmp.verified)],
          ["Success rate", `${(t.success_rate * 100).toFixed(1)}%`, deltaPct(t.success_rate, cmp.success_rate)],
          ["Blocked", fmtNumber(t.blocked), deltaPct(t.blocked, cmp.blocked)],
        ]
      : [];
    const whatChangedCard = card({
      overline: "What changed",
      title: `Compared with the previous period`,
      sub: cmp ? `Current ${rangeLabel} against the preceding ${range === "24h" ? "24 hours" : range === "7d" ? "7 days" : "30 days"}.` : "The server did not report a previous-period comparison for this window.",
      body: cmp
        ? h(
            "div",
            { class: "delta-grid", dataset: { whatChanged: "true" } },
            changeItems.map(([label, value, delta]) =>
              h("div", { class: "delta-card" }, h("div", { class: "overline", text: label }), h("div", { class: "delta-card__row" }, h("span", { class: "delta-card__value", text: value }), delta !== null ? deltaPill(delta, deltaTitle) : h("span", { class: "muted small", text: "—" }))),
            ),
          )
        : h("p", { class: "muted small", text: "Switch range or refresh to compare traffic once the previous window has data." }),
    });

    const liveToggle = toggle({
      checked: liveOn,
      label: "Live event stream",
      description: "Watch verification events arrive every few seconds while this page is open.",
      id: "analytics-live-toggle",
      onChange: (on) => setLive(on),
    });
    liveHost = h("div", { class: "live-list-host", dataset: { liveEvents: "true" } });
    const retention = securityInfo?.posture ?? null;
    const retentionText = retention
      ? `Events retained ${retention.audit_retention_days !== null ? `${fmtNumber(retention.audit_retention_days)} days` : "for the configured window"} · IP anonymization ${retention.ip_anonymization ? "on" : "off"}`
      : "Retention and anonymization settings are unavailable right now.";
    const liveCard = card({
      overline: "Live & retention",
      title: "Live event stream",
      icon: "zap",
      sub: "A rolling view of the newest requests for the selected site.",
      body: h(
        "div",
        { class: "stack" },
        liveToggle.el,
        liveHost,
        h(
          "div",
          { class: "retention-row", dataset: { retention: "true" } },
          h("span", { class: "retention-row__text" }, icon("clock", 14), h("span", { text: retentionText })),
          btn("Retention & privacy", { variant: "secondary", size: "sm", icon: "security", onClick: () => ctx.navigate("security") }),
        ),
      ),
    });
    renderLive();
    if (liveOn && liveTimer === null) {
      void refreshLive();
      liveTimer = window.setInterval(() => void refreshLive(), 3000);
    }

    // ---- Breakdowns ---------------------------------------------------------
    const breakdownCards = buildBreakdowns(data);

    replace(
      bodyHost,
      stats,
      chartCard,
      h("div", { class: "grid grid--8-4" }, typesCard, bandsCard),
      h("div", { class: "grid grid--5-7" }, latencyCard, actionsCard),
      h("div", { class: "grid grid--5-7" }, whatChangedCard, liveCard),
      breakdownCards,
    );

    if (hasSeries) {
      chart = createTimeSeriesChart(chartMount, { height: 268 });
      chart.setData(data.series, visible, interval, seriesSummary(data.series, interval));
    }
  };

  const load = async (): Promise<void> => {
    controller?.abort();
    controller = new AbortController();
    chart?.destroy();
    chart = null;
    replace(bodyHost, analyticsSkeleton());
    try {
      const [data, sec] = await Promise.all([
        api.analytics(store.selectedSiteId, range, controller.signal),
        api.security(controller.signal).catch(() => null),
      ]);
      if (!ctx.isCurrent() || controller.signal.aborted) return;
      securityInfo = sec;
      current = data;
      render(data);
    } catch (err) {
      if (isAbort(err) || !ctx.isCurrent()) return;
      replace(bodyHost, errorState(errorMessage(err), () => void load()));
    }
  };

  void load();
}
