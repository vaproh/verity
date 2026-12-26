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
import type { Analytics } from "../data";
import { RISK_BAND_COLORS, challengeTypeLabel, fmtBand, fmtDate, fmtDateShort, fmtDayMonth, fmtMs, fmtNumber, fmtPercent, fmtTime } from "../format";
import { icon } from "../icons";
import { store } from "../store";
import type { PageCtx } from "../types";
import { btn, card, emptyState, errorState, h, loadingBlock, pageHead, replace, segmented } from "../ui";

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

function statTile(opts: { label: string; value: string; unit?: string; caption: string; dot?: string; bar?: number }): HTMLElement {
  return h(
    "div",
    { class: "stat-card" },
    h("div", { class: "stat-card__label" }, opts.dot ? h("span", { class: "stat-card__dot", style: { background: opts.dot }, attrs: { "aria-hidden": "true" } }) : null, opts.label),
    h("div", { class: "stat-card__value" }, opts.value, opts.unit ? h("span", { class: "stat-card__unit", text: opts.unit }) : null),
    opts.bar !== undefined ? h("div", { class: "stat-card__bar", attrs: { "aria-hidden": "true" } }, h("span", { style: { width: `${Math.min(100, Math.max(0, opts.bar))}%`, background: opts.dot ?? "var(--accent)" } })) : null,
    h("div", { class: "stat-card__caption", text: opts.caption }),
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

export function mount(ctx: PageCtx): void {
  const page = h("div", { class: "page" });
  ctx.root.append(page);

  let range: Range = "24h";
  let visible: VisibleSeries = allSeriesVisible();
  let chart: TimeSeriesChart | null = null;
  let current: Analytics | null = null;
  let controller: AbortController | null = null;

  ctx.onCleanup(() => {
    controller?.abort();
    chart?.destroy();
    chart = null;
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
    const stats = h(
      "div",
      { class: "stat-grid" },
      statTile({ label: "Requests", value: fmtNumber(t.requests), caption: "Verification requests received", dot: STAT_DOTS.requests }),
      statTile({ label: "Challenges issued", value: fmtNumber(t.challenges_issued), caption: t.requests > 0 ? `${fmtPercent(t.challenges_issued / t.requests)} of requests` : "Challenges presented", dot: STAT_DOTS.issued }),
      statTile({ label: "Verified", value: fmtNumber(t.verified), caption: "Verification tokens issued", dot: STAT_DOTS.verified }),
      statTile({ label: "Failed (exhausted)", value: fmtNumber(t.failed), caption: "Wrong answers or out of attempts", dot: STAT_DOTS.failed }),
      statTile({ label: "Success rate", value: (t.success_rate * 100).toFixed(1), unit: "%", caption: completed > 0 ? `${fmtNumber(t.verified)} of ${fmtNumber(completed)} completed` : "No completed challenges", dot: STAT_DOTS.rate, bar: t.success_rate * 100 }),
      statTile({ label: "Passive approved", value: fmtNumber(t.passive_approved), caption: "Approved with no interaction", dot: STAT_DOTS.passive }),
      statTile({ label: "Blocked", value: fmtNumber(t.blocked), caption: "Rejected as high risk (429)", dot: STAT_DOTS.blocked }),
      statTile({ label: "Rate limited", value: fmtNumber(t.rate_limited), caption: `${fmtNumber(data.rate_limit_events)} limiter events recorded`, dot: STAT_DOTS.limited }),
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

    replace(
      bodyHost,
      stats,
      chartCard,
      h("div", { class: "grid grid--8-4" }, typesCard, bandsCard),
      h("div", { class: "grid grid--5-7" }, latencyCard, actionsCard),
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
      const data = await api.analytics(store.selectedSiteId, range, controller.signal);
      if (!ctx.isCurrent() || controller.signal.aborted) return;
      current = data;
      render(data);
    } catch (err) {
      if (isAbort(err) || !ctx.isCurrent()) return;
      replace(bodyHost, errorState(errorMessage(err), () => void load()));
    }
  };

  void load();
}
