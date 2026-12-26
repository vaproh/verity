// Chart geometry (pure, unit-testable) and the time-series SVG renderer.
// Pure helpers at the top never touch the DOM.

import { clamp, fmtCompact, fmtDate, fmtDateShort, fmtNumber, RISK_BANDS, RISK_BAND_COLORS } from "./format";
import type { SeriesPoint } from "./data";

// ---------------------------------------------------------------------------
// Pure geometry
// ---------------------------------------------------------------------------

export const SERIES_KEYS = ["verified", "failed", "blocked", "rate_limited"] as const;
export type SeriesKey = (typeof SERIES_KEYS)[number];
export type SeriesToggleKey = "requests" | SeriesKey;

export const SERIES_META: Record<SeriesToggleKey, { label: string; color: string }> = {
  requests: { label: "Requests", color: "var(--chart-requests)" },
  verified: { label: "Verified", color: "var(--chart-verified)" },
  failed: { label: "Failed", color: "var(--chart-failed)" },
  blocked: { label: "Blocked", color: "var(--chart-blocked)" },
  rate_limited: { label: "Rate limited", color: "var(--chart-rate-limited)" },
};

export type VisibleSeries = Record<SeriesToggleKey, boolean>;

export function allSeriesVisible(): VisibleSeries {
  return { requests: true, verified: true, failed: true, blocked: true, rate_limited: true };
}

/** A "nice" axis step from {1, 2, 5} × 10^n. */
export function niceStep(raw: number): number {
  if (!Number.isFinite(raw) || raw <= 0) return 1;
  const exp = Math.floor(Math.log10(raw));
  const base = Math.pow(10, exp);
  const f = raw / base;
  const step = f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10;
  return step * base;
}

/** Scale with evenly spaced ticks: { max, step, ticks }. */
export function niceScale(maxValue: number, targetTicks = 4): { max: number; step: number; ticks: number[] } {
  const safe = Number.isFinite(maxValue) && maxValue > 0 ? maxValue : 0;
  const step = niceStep(safe > 0 ? safe / targetTicks : 1);
  const max = Math.max(step, Math.ceil(safe / step) * step);
  const n = Math.round(max / step);
  const ticks: number[] = [];
  for (let i = 0; i <= n; i++) ticks.push(Math.round(step * i * 1000) / 1000);
  return { max, step, ticks };
}

export interface SeriesSegmentGeo {
  key: SeriesKey;
  y: number;
  h: number;
  value: number;
  color: string;
}
export interface SeriesBarGeo {
  index: number;
  x: number;
  w: number;
  center: number;
  envelopeY: number;
  envelopeH: number;
  envelopeValue: number;
  envelopeShown: boolean;
  segments: SeriesSegmentGeo[];
  stackValue: number;
}
export interface SeriesGeometry {
  width: number;
  height: number;
  plot: { left: number; top: number; right: number; bottom: number; width: number; height: number };
  yMax: number;
  yTicks: { value: number; y: number }[];
  bars: SeriesBarGeo[];
  xLabels: { index: number; x: number; y: number; text: string; anchor: "start" | "middle" | "end" }[];
  slot: number;
}

export interface SeriesGeometryOptions {
  width: number;
  height: number;
  visible: VisibleSeries;
  /** "hour" or "day" — controls x-axis label format. */
  interval?: string;
}

export function seriesIsEmpty(series: SeriesPoint[]): boolean {
  return series.every((p) => p.requests === 0 && p.verified === 0 && p.failed === 0 && p.blocked === 0 && p.rate_limited === 0);
}

/** Axis-friendly time label: hourly → "14:00", daily → "26 Dec". */
export function axisTimeLabel(t: number, interval: string): string {
  const d = new Date(t);
  if (Number.isNaN(d.getTime())) return "";
  if (interval === "day") {
    const day = String(d.getDate()).padStart(2, "0");
    return `${day} ${fmtDateShort(t).split(" ")[1] ?? ""}`;
  }
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
}

export function timeSeriesGeometry(series: SeriesPoint[], opts: SeriesGeometryOptions): SeriesGeometry {
  const width = Math.max(240, Math.floor(opts.width));
  const height = Math.max(160, Math.floor(opts.height));
  const plotBase = { left: 46, top: 12, right: width - 12, bottom: height - 28 };
  const plotW = Math.max(10, plotBase.right - plotBase.left);
  const plotH = Math.max(10, plotBase.bottom - plotBase.top);
  const plot = { ...plotBase, width: plotW, height: plotH };
  const baseY = plot.bottom;
  const n = Math.max(1, series.length);
  const visible = opts.visible;
  const interval = opts.interval ?? (series.length > 8 ? "hour" : "day");

  const stackValueFor = (p: SeriesPoint): number =>
    SERIES_KEYS.reduce((sum, k) => sum + (visible[k] ? Math.max(0, p[k]) : 0), 0);

  let rawMax = 0;
  for (const p of series) {
    rawMax = Math.max(rawMax, visible.requests ? Math.max(0, p.requests) : 0, stackValueFor(p));
  }
  const scale = niceScale(rawMax > 0 ? rawMax : 4, 4);
  const yMax = scale.max;
  const pxPerUnit = plotH / yMax;

  const slot = plotW / n;
  const barW = clamp(slot * 0.62, 2, 22);

  const bars: SeriesBarGeo[] = series.map((p, index) => {
    const x = plot.left + index * slot + (slot - barW) / 2;
    const segments: SeriesSegmentGeo[] = [];
    let acc = 0;
    for (const k of SERIES_KEYS) {
      const value = Math.max(0, p[k]);
      const shown = visible[k] ? value : 0;
      segments.push({
        key: k,
        value,
        y: baseY - (acc + shown) * pxPerUnit,
        h: shown * pxPerUnit,
        color: SERIES_META[k].color,
      });
      acc += shown;
    }
    const env = Math.max(0, p.requests);
    return {
      index,
      x,
      w: barW,
      center: x + barW / 2,
      envelopeValue: env,
      envelopeY: baseY - env * pxPerUnit,
      envelopeH: env * pxPerUnit,
      envelopeShown: visible.requests && env > 0,
      segments,
      stackValue: acc,
    };
  });

  const yTicks = scale.ticks.map((value) => ({ value, y: baseY - value * pxPerUnit }));

  const maxLabels = clamp(Math.floor(plotW / 72), 2, 7);
  const stepIdx = Math.max(1, Math.ceil(n / maxLabels));
  const xLabels: SeriesGeometry["xLabels"] = [];
  for (let i = n - 1; i >= 0; i--) {
    if ((n - 1 - i) % stepIdx !== 0) continue;
    const bar = bars[i];
    if (!bar || !series[i]) continue;
    const text = axisTimeLabel(series[i]!.t, interval);
    if (!text) continue;
    const x = clamp(bar.center, plot.left + 16, plot.right - 16);
    const anchor: "start" | "middle" | "end" = x <= plot.left + 17 ? "start" : x >= plot.right - 17 ? "end" : "middle";
    xLabels.push({ index: i, x, y: height - 8, text, anchor });
  }

  xLabels.reverse();

  return { width, height, plot, yMax, yTicks, bars, xLabels, slot };
}

export interface BandSegment {
  band: (typeof RISK_BANDS)[number];
  from: number;
  to: number;
  width: number;
  color: string;
  label: string;
}

/** Five 0–100 risk bands derived from the four ascending thresholds. */
export function riskBandSegments(thresholds: { passive_approve: number; monitor: number; challenge: number; strong: number }): BandSegment[] {
  const names: Record<(typeof RISK_BANDS)[number], string> = {
    passive: "Passive",
    monitor: "Monitor",
    challenge: "Challenge",
    strong: "Strong",
    block: "Block",
  };
  const cuts = [0, thresholds.passive_approve, thresholds.monitor, thresholds.challenge, thresholds.strong, 100];
  return RISK_BANDS.map((band, i) => {
    const from = clamp(cuts[i] ?? 0, 0, 100);
    const to = clamp(cuts[i + 1] ?? 100, 0, 100);
    return { band, from, to, width: Math.max(0, to - from), color: RISK_BAND_COLORS[band], label: names[band] };
  });
}

/** Percent widths for ranked horizontal bars. */
export function rankBarWidths(values: number[]): number[] {
  const max = values.reduce((m, v) => Math.max(m, v), 0);
  if (max <= 0) return values.map(() => 0);
  return values.map((v) => clamp((v / max) * 100, 0, 100));
}

/** Percent widths from {band,count} rows, in canonical risk-band order. */
export function bandShareRows(rows: { band: string; count: number }[]): { band: string; count: number; pct: number }[] {
  const byBand = new Map(rows.map((r) => [r.band.toLowerCase(), r.count]));
  const ordered: { band: string; count: number }[] = RISK_BANDS.map((b) => ({ band: b as string, count: Math.max(0, byBand.get(b) ?? 0) }));
  for (const r of rows) {
    if (!RISK_BANDS.includes(r.band.toLowerCase() as (typeof RISK_BANDS)[number])) ordered.push({ band: r.band, count: r.count });
  }
  const total = ordered.reduce((s, r) => s + r.count, 0);
  return ordered.map((r) => ({ ...r, pct: total > 0 ? (r.count / total) * 100 : 0 }));
}

// ---------------------------------------------------------------------------
// Time-series SVG renderer (DOM)
// ---------------------------------------------------------------------------

const SVG_NS = "http://www.w3.org/2000/svg";

function svgEl<K extends keyof SVGElementTagNameMap>(tag: K, attrs: Record<string, string | number> = {}, text?: string): SVGElementTagNameMap[K] {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
  if (text !== undefined) el.textContent = text;
  return el;
}

export interface TimeSeriesChart {
  el: HTMLElement;
  setData(series: SeriesPoint[], visible: VisibleSeries, interval: string, ariaLabel: string): void;
  destroy(): void;
}

/**
 * Accessible time-series chart: stacked per-bucket columns inside a "requests"
 * envelope, pointer + keyboard tooltip, and an aria-label summary. Pages add a
 * data-table alternative next to it.
 */
export function createTimeSeriesChart(mount: HTMLElement, opts: { height?: number } = {}): TimeSeriesChart {
  const height = opts.height ?? 260;
  const wrap = document.createElement("div");
  wrap.className = "ts-chart";
  wrap.tabIndex = 0;
  wrap.setAttribute("role", "img");
  const tip = document.createElement("div");
  tip.className = "ts-tip";
  tip.hidden = true;
  wrap.append(tip);
  mount.append(wrap);

  let series: SeriesPoint[] = [];
  let visible: VisibleSeries = allSeriesVisible();
  let interval = "hour";
  let geo: SeriesGeometry | null = null;
  let active = -1;
  let destroyed = false;
  let raf = 0;

  const tipRow = (label: string, value: number, color: string, muted = false): HTMLElement => {
    const row = document.createElement("div");
    row.className = "ts-tip__row" + (muted ? " is-muted" : "");
    const dot = document.createElement("span");
    dot.className = "ts-tip__dot";
    dot.style.background = color;
    const name = document.createElement("span");
    name.className = "ts-tip__name";
    name.textContent = label;
    const val = document.createElement("span");
    val.className = "ts-tip__val";
    val.textContent = fmtNumber(value);
    row.append(dot, name, val);
    return row;
  };

  const guide = (): void => {
    const svg = wrap.querySelector("svg");
    if (!svg || !geo) return;
    const old = svg.querySelector(".ts-guide");
    old?.remove();
    if (active < 0 || !geo.bars[active]) {
      tip.hidden = true;
      return;
    }
    const bar = geo.bars[active]!;
    const line = svgEl("line", {
      class: "ts-guide",
      x1: bar.center,
      x2: bar.center,
      y1: geo.plot.top,
      y2: geo.plot.bottom,
    });
    svg.append(line);

    const p = series[active]!;
    tip.replaceChildren();
    const head = document.createElement("div");
    head.className = "ts-tip__head";
    head.textContent = interval === "day" ? fmtDateShort(p.t) : fmtDate(p.t);
    tip.append(head);
    tip.append(tipRow("Requests", p.requests, SERIES_META.requests.color, !visible.requests));
    for (const k of SERIES_KEYS) tip.append(tipRow(SERIES_META[k].label, p[k], SERIES_META[k].color, !visible[k]));
    tip.hidden = false;
    const px = clamp(bar.center, 8, geo.width - 8);
    const tw = tip.offsetWidth || 180;
    const left = clamp(px - tw / 2, 4, Math.max(4, geo.width - tw - 4));
    tip.style.left = `${left}px`;
    tip.style.top = "6px";
  };

  const draw = (): void => {
    if (destroyed) return;
    const width = Math.floor(wrap.clientWidth || mount.clientWidth || 760);
    if (width <= 0) return;
    geo = timeSeriesGeometry(series, { width, height, visible, interval });
    const svg = svgEl("svg", {
      class: "ts-svg",
      width: geo.width,
      height: geo.height,
      viewBox: `0 0 ${geo.width} ${geo.height}`,
      "aria-hidden": "true",
      focusable: "false",
    });

    for (const tick of geo.yTicks) {
      svg.append(
        svgEl("line", {
          class: tick.value === 0 ? "ts-axis" : "ts-grid",
          x1: geo.plot.left,
          x2: geo.plot.right,
          y1: tick.y + 0.5,
          y2: tick.y + 0.5,
        }),
      );
      svg.append(
        svgEl("text", { class: "ts-ylabel", x: geo.plot.left - 8, y: tick.y + 3.5, "text-anchor": "end" }, fmtCompact(tick.value)),
      );
    }

    for (const bar of geo.bars) {
      if (bar.envelopeShown) {
        svg.append(
          svgEl("rect", {
            class: "ts-envelope",
            x: bar.x,
            y: bar.envelopeY,
            width: bar.w,
            height: Math.max(1, bar.envelopeH),
            rx: Math.min(3, bar.w / 2),
          }),
        );
      }
      const inset = bar.w > 8 ? 2 : 0;
      const sw = Math.max(1, bar.w - inset * 2);
      for (const seg of bar.segments) {
        if (seg.h < 0.4) continue;
        const rect = svgEl("rect", {
          class: "ts-seg",
          x: bar.x + inset,
          y: seg.y,
          width: sw,
          height: Math.max(0.8, seg.h),
          fill: seg.color,
        });
        rect.style.fill = seg.color;
        svg.append(rect);
      }
    }

    for (const label of geo.xLabels) {
      svg.append(svgEl("text", { class: "ts-xlabel", x: label.x, y: label.y, "text-anchor": label.anchor }, label.text));
    }

    const existing = wrap.querySelector("svg");
    if (existing) existing.replaceWith(svg);
    else wrap.insertBefore(svg, tip);
    guide();
  };

  const schedule = (): void => {
    if (raf) cancelAnimationFrame(raf);
    raf = requestAnimationFrame(() => {
      raf = 0;
      draw();
    });
  };

  const onPointerMove = (ev: PointerEvent): void => {
    if (!geo || series.length === 0) return;
    const rect = wrap.getBoundingClientRect();
    const x = ev.clientX - rect.left;
    const rel = x - geo.plot.left;
    const idx = clamp(Math.floor(rel / geo.slot), 0, geo.bars.length - 1);
    if (rel < -geo.slot * 0.5 || rel > geo.plot.width + geo.slot * 0.5) {
      active = -1;
    } else if (idx !== active) {
      active = idx;
    } else {
      return;
    }
    guide();
  };
  const onPointerLeave = (): void => {
    active = -1;
    guide();
  };
  const onKeyDown = (ev: KeyboardEvent): void => {
    if (series.length === 0) return;
    if (ev.key === "ArrowRight") {
      active = active < 0 ? 0 : Math.min(series.length - 1, active + 1);
    } else if (ev.key === "ArrowLeft") {
      active = active < 0 ? series.length - 1 : Math.max(0, active - 1);
    } else if (ev.key === "Home") {
      active = 0;
    } else if (ev.key === "End") {
      active = series.length - 1;
    } else if (ev.key === "Escape") {
      active = -1;
    } else {
      return;
    }
    ev.preventDefault();
    guide();
  };
  const onFocus = (): void => {
    if (active < 0 && series.length > 0) {
      active = series.length - 1;
      guide();
    }
  };
  const onBlur = (): void => {
    active = -1;
    guide();
  };

  wrap.addEventListener("pointermove", onPointerMove);
  wrap.addEventListener("pointerleave", onPointerLeave);
  wrap.addEventListener("keydown", onKeyDown);
  wrap.addEventListener("focus", onFocus);
  wrap.addEventListener("blur", onBlur);

  let ro: ResizeObserver | null = null;
  if (typeof ResizeObserver !== "undefined") {
    let lastWidth = 0;
    ro = new ResizeObserver(() => {
      const w = Math.floor(wrap.clientWidth);
      if (w > 0 && Math.abs(w - lastWidth) > 1) {
        lastWidth = w;
        schedule();
      }
    });
    ro.observe(wrap);
  }

  return {
    el: wrap,
    setData(nextSeries, nextVisible, nextInterval, ariaLabel) {
      series = nextSeries;
      visible = nextVisible;
      interval = nextInterval;
      wrap.setAttribute("aria-label", ariaLabel);
      if (active >= series.length) active = -1;
      draw();
    },
    destroy() {
      destroyed = true;
      if (raf) cancelAnimationFrame(raf);
      ro?.disconnect();
      wrap.remove();
    },
  };
}

/** Legend with checkbox toggles for the series chart. */
export function seriesLegend(visible: VisibleSeries, onChange: (key: SeriesToggleKey, checked: boolean) => void): HTMLElement {
  const root = document.createElement("div");
  root.className = "chart-legend";
  root.setAttribute("role", "group");
  root.setAttribute("aria-label", "Toggle chart series");
  const order: SeriesToggleKey[] = ["requests", ...SERIES_KEYS];
  for (const key of order) {
    const input = document.createElement("input");
    input.type = "checkbox";
    input.className = "sr-only";
    input.checked = visible[key];
    input.value = key;
    input.addEventListener("change", () => onChange(key, input.checked));
    const inner = document.createElement("span");
    inner.className = "legend-toggle__inner";
    const swatch = document.createElement("span");
    swatch.className = "legend-toggle__swatch";
    swatch.style.background = SERIES_META[key].color;
    inner.append(swatch, document.createTextNode(SERIES_META[key].label));
    const label = document.createElement("label");
    label.className = "legend-toggle";
    label.append(input, inner);
    root.append(label);
  }
  return root;
}

/** Accessible summary used as the chart's aria-label. */
export function seriesSummary(series: SeriesPoint[], interval: string): string {
  const sum = (k: keyof Omit<SeriesPoint, "t">): number => series.reduce((s, p) => s + p[k], 0);
  const bucket = interval === "day" ? "daily" : "hourly";
  const n = series.length;
  return `Requests over time, ${n} ${bucket} ${n === 1 ? "bucket" : "buckets"}. Requests ${fmtNumber(sum("requests"))}, verified ${fmtNumber(sum("verified"))}, failed ${fmtNumber(sum("failed"))}, blocked ${fmtNumber(sum("blocked"))}, rate limited ${fmtNumber(sum("rate_limited"))}. Focus the chart and use the left and right arrow keys to inspect buckets.`;
}
