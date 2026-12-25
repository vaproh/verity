import { expect, Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { mkdirSync } from "node:fs";

export const SHOTS = "/tmp/verity-widget-shots";
mkdirSync(SHOTS, { recursive: true });

export type WidgetLocator = ReturnType<Page["locator"]>;

export async function openHarness(page: Page): Promise<void> {
  await page.goto("/harness");
}

export async function mount(page: Page, sitekey: string, opts: Record<string, unknown> = {}, target = "#captcha"): Promise<void> {
  await page.evaluate(
    ({ sitekey, opts, target }) => {
      const w = window as any;
      w.__tokens = [];
      w.__expired = 0;
      w.__errors = [];
      const o = Object.assign(
        {
          sitekey,
          callback: (t: string) => w.__tokens.push(t),
          expired: () => {
            w.__expired++;
          },
          error: (e: any) => w.__errors.push(e),
        },
        opts
      );
      w.__widget = w.Verity.render(target, o);
    },
    { sitekey, opts, target }
  );
}

export function widget(page: Page, target = "#captcha"): WidgetLocator {
  return page.locator(target);
}

export async function state(page: Page, target = "#captcha"): Promise<string> {
  return page.locator(target).evaluate((el) => ((el as HTMLElement).shadowRoot!.querySelector(".v-root") as HTMLElement).dataset.state || "");
}

export async function activeInShadow(page: Page, target = "#captcha"): Promise<string> {
  return page.locator(target).evaluate((el) => {
    const sr = (el as HTMLElement).shadowRoot!;
    const active = sr.activeElement as HTMLElement | null;
    if (!active) return "none";
    return active.tagName + (active.className ? "." + String(active.className).split(" ")[0] : "") + (active.getAttribute("data-tile") ? "[" + active.getAttribute("data-tile") + "]" : "");
  });
}

export async function expectA11y(page: Page, label: string, target = "#captcha"): Promise<void> {
  const results = await new AxeBuilder({ page })
    .include(target)
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  const bad = results.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
  if (bad.length || results.violations.length) {
    console.log(
      `[axe:${label}]`,
      JSON.stringify(
        results.violations.map((v) => ({
          id: v.id,
          impact: v.impact,
          help: v.help,
          nodes: v.nodes.map((n) => ({ target: n.target, summary: n.failureSummary })),
        })),
        null,
        2
      )
    );
  }
  expect(bad, `${label}: axe serious/critical violations`).toEqual([]);
  expect(results.violations, `${label}: axe violations (any impact)`).toEqual([]);
}

export async function shot(page: Page, name: string, target = "#captcha"): Promise<void> {
  await page.locator(target).screenshot({ path: `${SHOTS}/${name}.png` });
}

export async function fullShot(page: Page, name: string): Promise<void> {
  await page.screenshot({ path: `${SHOTS}/${name}.png`, fullPage: true });
}
