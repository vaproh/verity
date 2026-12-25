// Small page-level helpers shared by several pages.

import { bandTone, fmtBand } from "../format";
import type { Signal } from "../data";
import type { ConsolePage } from "../routes";
import { btn, emptyState, h } from "../ui";

/** Score pill coloured by risk band. */
export function scorePill(score: number, band: string): HTMLElement {
  return h("span", { class: `score-pill tone-${bandTone(band)}`, title: `${fmtBand(band)} · score ${score}`, text: String(score) });
}

/** Band label with a coloured dot. */
export function bandPill(band: string): HTMLElement {
  return h("span", { class: `pill tone-${bandTone(band)}` }, h("span", { class: "pill__dot" }), fmtBand(band));
}

/** Empty state shown on site-scoped pages when no site exists yet. */
export function noSiteState(navigate: (page: ConsolePage) => void, what = "this page"): HTMLElement {
  return h(
    "div",
    { class: "card" },
    emptyState({
      icon: "sites",
      title: "Create a site to get started",
      body: `Sites scope ${what}. A site carries its own keys, challenges, appearance and risk policy.`,
      action: btn("Go to sites", { variant: "primary", icon: "plus", onClick: () => navigate("sites") }),
    }),
  );
}

/** Up to n highest-point available signals of a decision. */
export function topSignals(signals: Signal[], n = 2): Signal[] {
  return signals
    .filter((s) => s.available && s.points > 0)
    .sort((a, b) => b.points - a.points)
    .slice(0, n);
}

/** Compact "+41" points label. */
export function pointsLabel(points: number): string {
  return points > 0 ? `+${points}` : points < 0 ? `−${Math.abs(points)}` : "0";
}

/** Compact brand lockup for mobile login. */
export function brandLockup(size = 28): HTMLElement {
  return h("div", { class: "login__wordmark" }, brandMark(size), h("span", { text: "Verity" }), h("span", { class: "brand-tag", text: "CONSOLE" }));
}
