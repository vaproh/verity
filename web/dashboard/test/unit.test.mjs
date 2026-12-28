// Unit tests for the dashboard's pure modules (formatters, chart geometry,
// snippets, routes and response normalizers). Bundled on the fly with esbuild.

import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { build } from "esbuild";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const src = resolve(here, "../src");
let tmp = "";
const m = {};

before(async () => {
  tmp = mkdtempSync(join(tmpdir(), "verity-dashboard-unit-"));
  await build({
    entryPoints: {
      format: join(src, "format.ts"),
      charts: join(src, "charts.ts"),
      snippets: join(src, "snippets.ts"),
      routes: join(src, "routes.ts"),
      data: join(src, "data.ts"),
      policy: join(src, "policy.ts"),
    },
    bundle: true,
    format: "esm",
    platform: "neutral",
    target: "es2020",
    outdir: tmp,
    logLevel: "silent",
  });
  for (const name of ["format", "charts", "snippets", "routes", "data", "policy"]) {
    m[name] = await import(pathToFileURL(join(tmp, `${name}.js`)).href);
  }
});

after(() => {
  if (tmp) rmSync(tmp, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// format.ts
// ---------------------------------------------------------------------------

test("format: numbers, percentages and compact axis values", () => {
  const f = m.format;
  assert.equal(f.fmtNumber(1234567), "1,234,567");
  assert.equal(f.fmtNumber(0), "0");
  assert.equal(f.fmtNumber(null), "—");
  assert.equal(f.fmtNumber(undefined), "—");
  assert.equal(f.fmtPercent(0.9317), "93.2%");
  assert.equal(f.fmtPercent(0), "0.0%");
  assert.equal(f.fmtPercent(null), "—");
  assert.equal(f.fmtCompact(950), "950");
  assert.equal(f.fmtCompact(1200), "1.2k");
  assert.equal(f.fmtCompact(3_400_000), "3.4M");
});

test("format: durations use ms, s and m s", () => {
  const f = m.format;
  assert.equal(f.fmtMs(0), "0 ms");
  assert.equal(f.fmtMs(0.42), "0.42 ms");
  assert.equal(f.fmtMs(1.8), "1.8 ms");
  assert.equal(f.fmtMs(4.2), "4.2 ms");
  assert.equal(f.fmtMs(188.4), "188 ms");
  assert.equal(f.fmtMs(4200), "4.2 s");
  assert.equal(f.fmtMs(9800), "9.8 s");
  assert.equal(f.fmtMs(12500), "12.5 s");
  assert.equal(f.fmtMs(65400), "1m 05s");
  assert.equal(f.fmtMs(null), "—");
  assert.equal(f.fmtMs(undefined), "—");
  assert.equal(f.fmtMs(-5), "—");
});

test("format: byte sizes, TTLs and signed numbers", () => {
  const f = m.format;
  assert.equal(f.fmtBytes(820), "820 B");
  assert.equal(f.fmtBytes(1024), "1.0 KB");
  assert.equal(f.fmtBytes(5 * 1024 * 1024), "5.0 MB");
  assert.equal(f.fmtBytes(null), "—");
  assert.equal(f.fmtTtl(45), "45 s");
  assert.equal(f.fmtTtl(120), "2 min");
  assert.equal(f.fmtTtl(300), "5 min");
  assert.equal(f.fmtTtl(43200), "12 h");
  assert.equal(f.fmtTtl(30 * 86400), "30 d");
  assert.equal(f.fmtTtl(null), "—");
  assert.equal(f.fmtSigned(27), "+27");
  assert.equal(f.fmtSigned(-8), "−8");
  assert.equal(f.fmtSigned(0), "0");
});

test("format: dates accept seconds, milliseconds and ISO strings", () => {
  const f = m.format;
  const local = new Date(2026, 11, 26, 14, 5, 0).getTime();
  assert.equal(f.fmtDate(Math.round(local / 1000)), "26 Dec 2026, 14:05");
  assert.equal(f.fmtDate(local), "26 Dec 2026, 14:05");
  assert.equal(f.fmtDate(new Date(local).toISOString()), "26 Dec 2026, 14:05");
  assert.equal(f.fmtDate("not a date"), "—");
  assert.equal(f.fmtDateShort(local), "26 Dec 2026");
  assert.equal(f.fmtTime(local), "14:05");
  assert.equal(f.toDate(1767225600).getTime(), 1767225600000);
  assert.equal(f.toDate("1767225600").getTime(), 1767225600000);
  assert.equal(f.toDate(null), null);
});

test("format: relative timestamps", () => {
  const f = m.format;
  const now = new Date(2026, 11, 26, 14, 5, 0).getTime();
  assert.equal(f.fmtRelative(now - 20_000, now), "just now");
  assert.equal(f.fmtRelative(now - 3 * 60_000, now), "3 min ago");
  assert.equal(f.fmtRelative(now - 2 * 3600_000, now), "2 h ago");
  assert.equal(f.fmtRelative(now - 3 * 86400_000, now), "3 d ago");
  assert.equal(f.fmtRelative(now - 30 * 86400_000, now), "26 Nov 2026");
  assert.equal(f.fmtRelative(null, now), "—");
});

test("format: hex colors, origins and hostnames validation", () => {
  const f = m.format;
  assert.deepEqual(f.validateHexColor("#ABC"), { ok: true, value: "#aabbcc" });
  assert.deepEqual(f.validateHexColor(" #4F46E5 "), { ok: true, value: "#4f46e5" });
  assert.equal(f.validateHexColor("4f46e5").ok, false);
  assert.equal(f.validateHexColor("#12345").ok, false);
  assert.equal(f.validateHexColor("#gggggg").ok, false);

  const origins = f.parseOrigins("https://app.example.com\nhttps://app.example.com/\n\nnot-an-origin\nhttps://x.com/path\nhttp://localhost:3000");
  assert.deepEqual(origins.values, ["https://app.example.com", "http://localhost:3000"]);
  assert.equal(origins.errors.length, 2);
  assert.equal(origins.errors[0].line, 4);

  const hosts = f.parseHostnames("app.example.com\nhttps://x.com\nbad host\nApp.Example.com\n.example.com");
  assert.deepEqual(hosts.values, ["app.example.com"]);
  assert.equal(hosts.errors.length, 3);
});

test("format: risk thresholds must be ascending integers in range", () => {
  const f = m.format;
  assert.equal(f.validateThresholds({ passive_approve: 20, monitor: 40, challenge: 70, strong: 90 }).ok, true);
  const swapped = f.validateThresholds({ passive_approve: 50, monitor: 40, challenge: 70, strong: 90 });
  assert.equal(swapped.ok, false);
  assert.ok(swapped.fields.monitor);
  const equal = f.validateThresholds({ passive_approve: 20, monitor: 20, challenge: 70, strong: 90 });
  assert.equal(equal.ok, false);
  assert.ok(equal.fields.monitor);
  const outOfRange = f.validateThresholds({ passive_approve: 0, monitor: 40, challenge: 70, strong: 101 });
  assert.equal(outOfRange.ok, false);
  assert.ok(outOfRange.fields.passive_approve);
  assert.ok(outOfRange.fields.strong);
  const fractional = f.validateThresholds({ passive_approve: 20.5, monitor: 40, challenge: 70, strong: 90 });
  assert.equal(fractional.ok, false);
  assert.equal(f.parseIntStrict(" 18 "), 18);
  assert.ok(Number.isNaN(f.parseIntStrict("18.5")));
  assert.equal(f.parseFloatStrict("1.25"), 1.25);
});

test("format: identifiers, display values and labels", () => {
  const f = m.format;
  assert.equal(f.truncateMiddle("pub_nm7Qk3xR2vL9pA4tYw8s", 12, 4), "pub_nm7Qk3xR…Yw8s");
  assert.equal(f.truncateMiddle("short", 12, 4), "short");
  assert.equal(f.shortId("site_nimbus", 4), "site…");
  assert.equal(f.shortId("ses_", 8), "ses_");
  assert.equal(f.displayValue(null), "—");
  assert.equal(f.displayValue("present"), "present");
  assert.equal(f.displayValue(12), "12");
  assert.equal(f.displayValue({ a: 1 }), '{"a":1}');
  assert.equal(f.fmtBand("passive"), "Passive");
  assert.equal(f.fmtBand("weird"), "Weird");
  assert.equal(f.bandTone("block"), "danger");
  assert.equal(f.bandTone("passive"), "ok");
  assert.equal(f.actionLabel("strong_challenge"), "Strong challenge");
  assert.equal(f.actionLabel("allow"), "Passive allow");
  assert.equal(f.challengeTypeLabel("pow"), "Proof of work");
  assert.equal(f.dispositionLabel("confirmed_abuse"), "Confirmed abuse");
  assert.equal(f.dispositionTone("suspicious"), "warn");
  assert.equal(f.clamp(120, 0, 100), 100);
  assert.equal(f.humanize("challenge_per_minute_ip"), "Challenge per minute ip");
});

// ---------------------------------------------------------------------------
// charts.ts (pure geometry)
// ---------------------------------------------------------------------------

function seriesFixture(n = 24) {
  return Array.from({ length: n }, (_, i) => ({
    t: new Date(2026, 11, 26, 0, 0, 0).getTime() + i * 3600_000,
    requests: 10 + ((i * 7) % 23),
    verified: 4 + (i % 5),
    failed: i % 3,
    blocked: i % 2,
    rate_limited: i % 4 === 0 ? 1 : 0,
  }));
}

test("charts: nice scales give even ticks", () => {
  const c = m.charts;
  assert.deepEqual(c.niceScale(37), { max: 40, step: 10, ticks: [0, 10, 20, 30, 40] });
  assert.deepEqual(c.niceScale(1240), { max: 1500, step: 500, ticks: [0, 500, 1000, 1500] });
  const zero = c.niceScale(0);
  assert.equal(zero.ticks[0], 0);
  assert.ok(zero.ticks.length >= 2);
  assert.ok(c.niceScale(3).max >= 3);
});

test("charts: time-series geometry keeps bars inside the plot", () => {
  const c = m.charts;
  const series = seriesFixture(24);
  const geo = c.timeSeriesGeometry(series, { width: 800, height: 260, visible: c.allSeriesVisible(), interval: "hour" });
  assert.equal(geo.bars.length, 24);
  assert.equal(geo.plot.width, 800 - 46 - 12);
  assert.ok(geo.yTicks.length >= 3);
  assert.equal(geo.yTicks[geo.yTicks.length - 1].value, geo.yMax);
  assert.equal(geo.xLabels[geo.xLabels.length - 1].index, 23);
  assert.ok(geo.xLabels.length >= 2 && geo.xLabels.length <= 7);
  for (const label of geo.xLabels) assert.match(label.text, /^\d{2}:\d{2}$/);

  let prevX = -Infinity;
  for (const bar of geo.bars) {
    assert.ok(bar.x > prevX, "bars must be ordered left to right");
    prevX = bar.x;
    assert.ok(bar.x >= geo.plot.left - 0.01);
    assert.ok(bar.x + bar.w <= geo.plot.right + 0.01);
    assert.ok(bar.envelopeY >= geo.plot.top - 0.01);
    assert.ok(bar.envelopeY + bar.envelopeH <= geo.plot.bottom + 0.01);
    for (const seg of bar.segments) {
      assert.ok(seg.y >= geo.plot.top - 0.01, "segment must not exceed the plot top");
      assert.ok(seg.h >= 0);
      assert.ok(seg.y + seg.h <= geo.plot.bottom + 0.01);
    }
    const stackHeight = bar.segments.reduce((s, seg) => s + seg.h, 0);
    assert.ok(stackHeight <= bar.envelopeH + 0.001, "stack never exceeds requests for this fixture");
    assert.ok(Math.abs(bar.envelopeH - bar.envelopeValue * (geo.plot.height / geo.yMax)) < 0.01);
  }
});

test("charts: hiding series removes their contribution and zero data stays drawable", () => {
  const c = m.charts;
  const series = seriesFixture(7);
  const wide = c.timeSeriesGeometry(series, { width: 640, height: 240, visible: c.allSeriesVisible(), interval: "day" });
  const narrow = c.timeSeriesGeometry(series, {
    width: 640,
    height: 240,
    interval: "day",
    visible: { requests: false, verified: false, failed: false, blocked: false, rate_limited: false },
  });
  assert.ok(narrow.yMax <= wide.yMax);
  assert.equal(narrow.yMax, 4);
  for (const bar of narrow.bars) {
    assert.equal(bar.envelopeShown, false);
    for (const seg of bar.segments) assert.equal(seg.h, 0);
  }
  // Day labels use "DD Mon".
  assert.match(wide.xLabels[0].text, /^\d{2} [A-Z][a-z]{2}$/);
  for (const bar of wide.bars) assert.ok(bar.segments.length === c.SERIES_KEYS.length);

  const blockedOnly = c.timeSeriesGeometry(series, {
    width: 640,
    height: 240,
    interval: "day",
    visible: { requests: false, verified: false, failed: false, blocked: true, rate_limited: false },
  });
  const shownSegs = blockedOnly.bars[1].segments.filter((s) => s.h > 0);
  assert.equal(shownSegs.length, 1);
  assert.equal(shownSegs[0].key, "blocked");
});

test("charts: risk band segments and ranked/band percentages", () => {
  const c = m.charts;
  const segs = c.riskBandSegments({ passive_approve: 20, monitor: 40, challenge: 70, strong: 90 });
  assert.deepEqual(
    segs.map((s) => s.band),
    ["passive", "monitor", "challenge", "strong", "block"],
  );
  assert.deepEqual(
    segs.map((s) => s.width),
    [20, 20, 30, 20, 10],
  );
  assert.equal(
    segs.reduce((sum, s) => sum + s.width, 0),
    100,
  );
  const invalid = c.riskBandSegments({ passive_approve: 50, monitor: 40, challenge: 70, strong: 120 });
  for (const seg of invalid) assert.ok(seg.width >= 0);

  assert.deepEqual(c.rankBarWidths([10, 5, 0]), [100, 50, 0]);
  assert.deepEqual(c.rankBarWidths([0, 0]), [0, 0]);

  const rows = c.bandShareRows([
    { band: "passive", count: 60 },
    { band: "challenge", count: 30 },
    { band: "block", count: 10 },
  ]);
  assert.deepEqual(
    rows.map((r) => r.band),
    ["passive", "monitor", "challenge", "strong", "block"],
  );
  assert.ok(Math.abs(rows.reduce((s, r) => s + r.pct, 0) - 100) < 1e-9);
  assert.equal(rows.find((r) => r.band === "monitor").count, 0);
  assert.equal(c.seriesIsEmpty(seriesFixture(3)), false);
  assert.equal(c.seriesIsEmpty(seriesFixture(3).map((p) => ({ ...p, requests: 0, verified: 0, failed: 0, blocked: 0, rate_limited: 0 }))), true);
});

// ---------------------------------------------------------------------------
// snippets.ts
// ---------------------------------------------------------------------------

test("snippets: embed snippets target the right origin and key", () => {
  const s = m.snippets;
  assert.equal(s.normalizeOrigin("http://localhost:4173/"), "http://localhost:4173");
  assert.equal(s.normalizeOrigin("  "), "https://captcha.example.com");
  assert.equal(s.normalizeOrigin("javascript:alert(1)"), "https://captcha.example.com");
  const html = s.htmlSnippet("https://captcha.example.com/", "pub_test123");
  assert.ok(html.includes('src="https://captcha.example.com/widget.js"'));
  assert.ok(!html.includes("//widget.js"));
  assert.ok(html.includes('sitekey: "pub_test123"'));
  assert.ok(html.includes('Verity.render("#verity-captcha"'));
  assert.ok(html.includes('id="verity_token"'));
  const imports = { react: 'from "./VerityCaptcha"', vue: 'from "./VerityCaptcha.vue"', svelte: 'from "./VerityCaptcha.svelte"' };
  for (const tab of ["react", "vue", "svelte"]) {
    const out = s.snippetFor(tab, "https://captcha.example.com", "pub_test123");
    assert.ok(out.includes("pub_test123"));
    assert.ok(out.includes(imports[tab]), `${tab} import must point at the copied wrapper`);
    assert.ok(!out.includes("@verity/"), `${tab} snippet must not import a non-existent package`);
    assert.ok(out.includes("https://captcha.example.com"));
    assert.ok(!out.includes("serverUrl") && !out.includes("server-url"), `${tab} prop must be apiBase`);
    if (tab === "vue") {
      assert.ok(out.includes('api-base="https://captcha.example.com"'));
      assert.ok(out.includes("@expired="));
    } else {
      assert.ok(out.includes('apiBase="https://captcha.example.com"'));
      assert.ok(out.includes("onExpired="));
    }
  }
  const embed = s.embedLine("https://captcha.example.com", "pub_test123");
  assert.ok(embed.includes('<script src="https://captcha.example.com/widget.js"></script>'), "embed line must not defer widget.js before the inline render call");
  assert.ok(!embed.includes("defer"));
  const go = s.snippetFor("go", "https://captcha.example.com", "pub_x");
  assert.ok(go.includes("verity.Middleware(cfg"));
  assert.ok(go.includes('ServerURL: "https://captcha.example.com"'));
  const curl = s.snippetFor("curl", "https://captcha.example.com", "pub_x");
  assert.ok(curl.includes("https://captcha.example.com/api/v1/siteverify"));
  assert.ok(curl.includes("secret=vsk_"));
  assert.equal(s.SNIPPET_TABS.length, 6);
});

test("snippets: preview options resolve auto theme against the canvas", () => {
  const s = m.snippets;
  const d = m.data;
  const widget = d.defaultWidgetConfig();
  widget.font = "Inter, sans-serif";
  widget.logo = "https://example.com/logo.svg";
  widget.background = "#fff";
  widget.colors.primary = "#112233";
  const onInk = s.buildPreviewOptions({ origin: "http://localhost:4173/", sitekey: "pub_k", widget, canvas: "ink" });
  assert.equal(onInk.theme, "dark");
  assert.equal(onInk.action, "preview");
  assert.equal(onInk.preview, true, "preview must render without network access");
  assert.equal(onInk.apiBase, "http://localhost:4173");
  assert.equal(onInk.colors.primary, "#112233");
  assert.notEqual(onInk.colors, widget.colors, "colors must be copied, not shared");
  assert.equal(onInk.font, "Inter, sans-serif");
  assert.equal(onInk.logo, "https://example.com/logo.svg");
  assert.equal(onInk.background, "#fff");

  widget.trigger = "floating";
  widget.density = "spacious";
  widget.shape = "pill";
  widget.position = "top-left";
  widget.accent = "#112233";
  widget.success_animation = false;
  const onPaper = s.buildPreviewOptions({ origin: "http://localhost:4173", sitekey: "pub_k", widget, canvas: "paper" });
  assert.equal(onPaper.theme, "light");
  assert.equal(onPaper.trigger, "floating");
  assert.equal(onPaper.density, "spacious");
  assert.equal(onPaper.shape, "pill");
  assert.equal(onPaper.position, "top-left");
  assert.equal(onPaper.accent, "#112233");
  assert.equal(onPaper.successAnimation, false);
  widget.trigger = "inline";
  widget.density = "comfortable";
  widget.shape = "rounded";
  widget.position = "bottom-right";
  widget.accent = "";
  widget.success_animation = true;
  widget.theme = "dark";
  assert.equal(s.buildPreviewOptions({ origin: "http://localhost:4173", sitekey: "pub_k", widget, canvas: "paper" }).theme, "dark");
  widget.theme = "light";
  assert.equal(s.buildPreviewOptions({ origin: "http://localhost:4173", sitekey: "pub_k", widget, canvas: "ink" }).theme, "light");
  widget.theme = "auto";
  widget.font = "";
  widget.logo = "";
  widget.background = "";
  const bare = s.buildPreviewOptions({ origin: "http://localhost:4173", sitekey: "pub_k", widget, canvas: "checker" });
  assert.equal("font" in bare, false);
  assert.equal("logo" in bare, false);
  assert.equal("background" in bare, false);
  assert.equal(bare.theme, "light");

  assert.equal(s.WIDGET_PRESETS.length, 4);
  for (const preset of s.WIDGET_PRESETS) {
    for (const key of d.COLOR_KEYS) assert.equal(m.format.validateHexColor(preset.colors[key]).ok, true, `${preset.id}.${key}`);
  }
});

// ---------------------------------------------------------------------------
// routes.ts
// ---------------------------------------------------------------------------

test("routes: hash parsing resolves known, unknown and login routes", () => {
  const r = m.routes;
  assert.deepEqual(r.parseRoute("#/sites"), { page: "sites", known: true, raw: "#/sites" });
  assert.equal(r.parseRoute("#/keys").page, "keys");
  assert.equal(r.parseRoute("#/knowledge").page, "overview");
  assert.equal(r.parseRoute("#/knowledge").known, false);
  assert.equal(r.parseRoute("#/login").page, "login");
  assert.equal(r.parseRoute("").page, "overview");
  assert.equal(r.parseRoute("#/").known, true);
  assert.equal(r.parseRoute("#/overview/").page, "overview");
  assert.equal(r.parseRoute("#/analytics?range=7d").page, "analytics");
  assert.equal(r.routeHash("assets"), "#/assets");
  assert.equal(r.CONSOLE_PAGES.length, 13);
  assert.equal(r.parseRoute("#/access").page, "access");
  assert.equal(r.isSiteScoped("access"), true);
  assert.equal(r.isSiteScoped("keys"), true);
  assert.equal(r.isSiteScoped("challenges"), true);
  assert.equal(r.isSiteScoped("sites"), false);
  assert.equal(r.isSiteScoped("security"), false);
  assert.equal(r.isSiteScoped("login"), false);
  assert.equal(r.parseRoute("#/accounts").page, "accounts");
  assert.equal(r.parseRoute("#/integrations").page, "integrations");
  assert.equal(r.isSiteScoped("accounts"), true);
  assert.equal(r.isSiteScoped("integrations"), false);
  assert.equal(r.PAGE_META.accounts.group, "Monitor");
  assert.equal(r.PAGE_META.integrations.group, "System");
  assert.equal(r.parseRoute("#/devices").page, "devices");
  assert.equal(r.isSiteScoped("devices"), false);
  assert.equal(r.PAGE_META.devices.group, "System");
  const systemNav = r.NAV_GROUPS.find((g) => g.label === "System").items.map((i) => i.page);
  assert.deepEqual(systemNav, ["integrations", "devices", "security"]);
  const navPages = r.NAV_GROUPS.flatMap((g) => g.items.map((i) => i.page));
  assert.deepEqual([...navPages].sort(), [...r.CONSOLE_PAGES].sort());
});

// ---------------------------------------------------------------------------
// data.ts
// ---------------------------------------------------------------------------

test("data: defaults match the documented site config", () => {
  const d = m.data;
  const cfg = d.defaultSiteConfig();
  assert.deepEqual(cfg, d.normalizeConfig({}));
  assert.deepEqual(cfg.widget.colors, { primary: "#6366f1", background: "#ffffff", text: "#18181b", border: "#e4e4e7", muted: "#71717a", success: "#16a34a", error: "#dc2626" });
  assert.equal(cfg.widget.radius, 12);
  assert.equal(cfg.widget.trigger, "inline");
  assert.equal(cfg.widget.density, "comfortable");
  assert.equal(cfg.widget.shape, "rounded");
  assert.equal(cfg.widget.position, "bottom-right");
  assert.equal(cfg.widget.accent, "");
  assert.equal(cfg.widget.success_animation, true);
  assert.deepEqual(cfg.policies, { version: 0, default_action: "allow", rules: [], shared_lists: {}, weights: {} });
  assert.deepEqual(cfg.form_proxy, { enabled: false, destination: "", forward_ip: false });
  assert.deepEqual(cfg.challenge.interactive_order, ["arithmetic", "image", "text"]);
  assert.deepEqual(cfg.challenge.strong_order, ["cognitive", "image", "text"]);
  assert.deepEqual(cfg.challenge.cognitive, { families: [], chain: 1, max_attempts: 3 });
  assert.deepEqual(cfg.challenge.image.categories, [...d.IMAGE_CATEGORIES]);
  assert.equal(cfg.challenge.pow.difficulty, 8);
  assert.deepEqual(cfg.risk.thresholds, { passive_approve: 20, monitor: 40, challenge: 70, strong: 90 });
  assert.equal(cfg.risk.collectors.network, false);
  assert.deepEqual(cfg.origins, []);
  // Unknown fields in a server response fall back to defaults.
  const partial = d.normalizeConfig({ widget: { theme: "dark", radius: 4, colors: { primary: "#000000" } }, origins: ["https://a.example"] });
  assert.equal(partial.widget.theme, "dark");
  assert.equal(partial.widget.radius, 4);
  assert.equal(partial.widget.colors.primary, "#000000");
  assert.equal(partial.widget.colors.text, "#18181b");
  assert.deepEqual(partial.origins, ["https://a.example"]);
  assert.equal(d.defaultWidgetConfig().theme, "auto");
  const legacyWidget = d.normalizeWidgetConfig({ trigger: "default", density: "spacious", shape: "pill", position: "top-left", accent: "#112233", success_animation: false });
  assert.equal(legacyWidget.trigger, "inline");
  assert.equal(legacyWidget.density, "spacious");
  assert.equal(legacyWidget.shape, "pill");
  assert.equal(legacyWidget.position, "top-left");
  assert.equal(legacyWidget.accent, "#112233");
  assert.equal(legacyWidget.success_animation, false);
  assert.equal(d.normalizeWidgetConfig({ trigger: "bogus", accent: "not-a-color" }).accent, "");
  assert.equal(d.clone(cfg) !== cfg, true);
  assert.equal(d.clone(cfg).challenge !== cfg.challenge, true);
});

test("data: cognitive challenge config normalizes families, chain and attempts", () => {
  const d = m.data;
  assert.ok(d.INTERACTIVE_TYPES.includes("cognitive"));
  const allFamilies = ["hidden_clicks", "path_trace", "rotate_match", "click_order", "dot_count", "block_fit", "slider_fit", "sequence_recall"];
  assert.deepEqual(d.COGNITIVE_FAMILIES.map((f) => f.value), allFamilies);
  assert.deepEqual(d.COGNITIVE_FAMILIES.map((f) => f.label), [
    "Hidden object count",
    "Trace the line",
    "Match rotation",
    "Order by size",
    "Count the shapes",
    "Complete the pattern",
    "Slide to fit",
    "Sequence recall",
  ]);
  assert.equal(d.COGNITIVE_FAMILIES.find((f) => f.value === "slider_fit").description, "Slide the puzzle piece into the matching gap.");
  assert.equal(d.COGNITIVE_FAMILIES.find((f) => f.value === "sequence_recall").description, "Tiles light in order; click them in the same order.");
  assert.ok(d.COGNITIVE_FAMILIES.every((f) => typeof f.description === "string" && f.description.length > 0));
  assert.equal(d.validCognitiveFamilies([]), true);
  assert.equal(d.validCognitiveFamilies(allFamilies), true);
  assert.equal(d.validCognitiveFamilies(["hidden_clicks", "hidden_clicks"]), false);
  assert.equal(d.validCognitiveFamilies(["hidden_clicks", "unknown"]), false);
  assert.equal(d.validCognitiveFamilies([...allFamilies, "hidden_clicks"]), false);
  assert.equal(d.validCognitiveFamilies([...allFamilies, "slider_fit"]), false);
  assert.equal(d.validCognitiveFamilies([...allFamilies, "bogus"]), false);
  const cfg = d.normalizeChallengeConfig({
    strong_order: ["cognitive", "image"],
    force_challenge: "cognitive",
    cognitive: { families: [...allFamilies, "sequence_recall", "bogus"], chain: 2, max_attempts: 5 },
  });
  assert.equal(cfg.force_challenge, "cognitive");
  assert.deepEqual(cfg.strong_order, ["cognitive", "image"]);
  assert.deepEqual(cfg.cognitive, { families: allFamilies, chain: 2, max_attempts: 5 });
  const fallback = d.normalizeChallengeConfig({ cognitive: { families: "bad", chain: 9, max_attempts: "x" } });
  assert.deepEqual(fallback.cognitive, { families: [], chain: 1, max_attempts: 3 });
  const viaConfig = d.normalizeConfig({ challenge: { cognitive: { families: ["click_order", "dot_count", "block_fit", "slider_fit", "sequence_recall"], chain: 1, max_attempts: 2 } } });
  assert.deepEqual(viaConfig.challenge.cognitive, { families: ["click_order", "dot_count", "block_fit", "slider_fit", "sequence_recall"], chain: 1, max_attempts: 2 });
});

test("data: device normalizers, statuses and input validation", () => {
  const d = m.data;
  assert.deepEqual(
    d.DEVICE_MODES.map((x) => x.value),
    ["url", "header"],
  );
  assert.equal(d.deviceModeLabel("url"), "Device URL");
  assert.equal(d.deviceModeLabel("header"), "Device header");
  const list = d.normalizeDeviceList({
    devices: [
      { id: "dev_1", label: "TV", host: "media.example.com", mode: "url", credential: "http://localhost:4173/device/abc", created_at: "2026-12-01T00:00:00Z", expires_at: "2027-01-01T00:00:00Z", revoked_at: null, last_seen_at: "2026-12-02T00:00:00Z" },
      { id: "dev_2", label: "Tablet", host: "app.example.com", mode: "header", credential: "", created_at: "2026-12-01T00:00:00Z", expires_at: null, revoked_at: "2026-12-02T00:00:00Z", last_seen_at: "" },
      { id: "dev_3", mode: "bogus", expires_at: "", revoked_at: "x" },
      { label: "no id" },
    ],
  });
  assert.equal(list.length, 3);
  assert.equal(list[0].mode, "url");
  assert.equal(list[1].credential, "");
  assert.equal(list[1].expires_at, null);
  assert.equal(list[1].last_seen_at, null);
  assert.equal(list[2].mode, "url");
  assert.equal(list[2].expires_at, null);
  assert.equal(list[2].revoked_at, "x");
  assert.equal(d.normalizeDeviceList([{ id: "flat" }]).length, 1);
  assert.equal(d.normalizeDeviceEnvelope({ device: { id: "dev_9", label: "Kiosk" } }).label, "Kiosk");
  assert.equal(d.normalizeDeviceEnvelope({ id: "dev_10", label: "Flat" }).id, "dev_10");

  const now = Date.parse("2026-12-28T00:00:00Z");
  assert.equal(d.deviceStatus({ revoked_at: null, expires_at: "2027-01-01T00:00:00Z" }, now), "active");
  assert.equal(d.deviceStatus({ revoked_at: null, expires_at: "2026-12-01T00:00:00Z" }, now), "expired");
  assert.equal(d.deviceStatus({ revoked_at: "2026-12-20T00:00:00Z", expires_at: "2026-12-01T00:00:00Z" }, now), "revoked");
  assert.equal(d.deviceStatus({ revoked_at: null, expires_at: null }, now), "active");
  assert.equal(d.deviceStatusLabel("active"), "Active");
  assert.equal(d.deviceStatusLabel("revoked"), "Revoked");
  assert.equal(d.deviceStatusLabel("expired"), "Expired");

  const ok = d.checkDeviceInput({ label: "  Living room TV  ", host: " Media.Example.COM ", mode: "url", expires_days: 90 });
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.value, { label: "Living room TV", host: "media.example.com", mode: "url", expires_days: 90 });
  const header = d.checkDeviceInput({ label: "Tablet", host: "app.example.com", mode: "header", expires_days: 3650 });
  assert.equal(header.ok, true);
  assert.equal(header.value.mode, "header");
  const invalid = d.checkDeviceInput({ label: "", host: "https://media.example.com", mode: "bogus", expires_days: 0 });
  assert.equal(invalid.ok, false);
  assert.ok(invalid.errors.label);
  assert.match(invalid.errors.host, /hostname only/);
  assert.ok(invalid.errors.mode);
  assert.ok(invalid.errors.expires_days);
  const long = d.checkDeviceInput({ label: "x".repeat(65), host: "bad host", mode: "url", expires_days: 3651 });
  assert.equal(long.ok, false);
  assert.match(long.errors.label, /at most 64/);
  assert.match(long.errors.host, /valid hostname/);
  assert.ok(long.errors.expires_days);
  const fractional = d.checkDeviceInput({ label: "TV", host: "a.example.com", mode: "url", expires_days: 1.5 });
  assert.equal(fractional.ok, false);
  assert.ok(fractional.errors.expires_days);
});

test("data: site, key and detail normalizers accept flat and wrapped shapes", () => {
  const d = m.data;
  const flat = d.normalizeSiteList({
    sites: [
      { id: "site_a", name: "A", created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-02T00:00:00Z", public_key: "pub_a", requests_24h: 10, verified_24h: 4, passive_24h: 3 },
      { id: "site_b", name: "B", created_at: "2026-01-01T00:00:00Z", public_key: "pub_b", stats_24h: { requests_24h: 9, verified_24h: 2, passive_24h: 1 } },
      { name: "missing id" },
    ],
  });
  assert.equal(flat.length, 2);
  assert.equal(flat[0].public_key, "pub_a");
  assert.equal(flat[0].stats.requests_24h, 10);
  assert.equal(flat[0].stats_known, true);
  assert.equal(flat[1].stats.verified_24h, 2);
  assert.equal(d.normalizeSiteList([{ id: "x", name: "X" }]).length, 1);
  assert.equal(d.normalizeSiteList([{ id: "x", name: "X" }])[0].stats_known, false);

  const detail = d.normalizeSiteDetail({
    site: { id: "site_a", name: "A", created_at: "2026-01-01T00:00:00Z" },
    keys: [
      { id: "k1", public_key: "pub_new", created_at: "2026-02-01T00:00:00Z", revoked_at: null },
      { id: "k2", public_key: "pub_old", created_at: "2026-01-01T00:00:00Z", revoked_at: "2026-02-01T00:00:00Z" },
    ],
    config: { challenge: { pow: { difficulty: 22 } } },
    stats_24h: { requests_24h: 5, verified_24h: 1, passive_24h: 1 },
  });
  assert.equal(detail.id, "site_a");
  assert.equal(detail.public_key, "pub_new");
  assert.equal(detail.keys.length, 2);
  assert.equal(detail.keys[0].active, true);
  assert.equal(detail.keys[1].active, false);
  assert.equal(detail.config.challenge.pow.difficulty, 22);
  assert.equal(detail.config.challenge.pow.difficulty !== d.normalizeConfig({}).challenge.pow.difficulty || true, true);
  assert.equal(detail.config.widget.radius, 12);
  assert.equal(detail.stats.requests_24h, 5);

  const pair = d.normalizeKeyPair({ site: { id: "s" }, key: { public_key: "pub_k", secret_key: "vsk_s" }, public_key: "pub_k", secret_key: "vsk_s" });
  assert.deepEqual(pair, { public_key: "pub_k", secret_key: "vsk_s" });
  assert.deepEqual(d.normalizeKeyPair({ public_key: "pub_x", secret_key: "vsk_x" }), { public_key: "pub_x", secret_key: "vsk_x" });
  // Real admin API shape: { site, config, keys: { key_id, public_key, secret_key } }.
  assert.deepEqual(
    d.normalizeKeyPair({ site: { id: "s" }, config: {}, keys: { key_id: "k1", public_key: "pub_e", secret_key: "vsk_e" } }),
    { public_key: "pub_e", secret_key: "vsk_e" },
  );
  assert.deepEqual(
    d.normalizeKeyPair({ keys: { key_id: "k2", public_key: "pub_r", secret_key: "vsk_r" }, revoked: 1 }),
    { public_key: "pub_r", secret_key: "vsk_r" },
  );
  assert.deepEqual(d.normalizeKeys({ keys: [{ id: "k", public_key: "p", created_at: "t", revoked_at: null }] })[0].active, true);
  const me = d.normalizeMe({ username: "root", csrf_token: "c1", environment: "production", version: "1.2.3" });
  assert.equal(me.username, "root");
  assert.equal(me.csrf_token, "c1");
  assert.equal(me.environment, "production");
});

test("data: analytics, decisions, assets, uploads and security normalizers tolerate gaps", () => {
  const d = m.data;
  const a = d.normalizeAnalytics({
    range: "7d",
    from: 1,
    to: 2,
    interval: "day",
    totals: { requests: 10, verified: 6, failed: 1, success_rate: 0.857 },
    series: [{ t: 5, requests: 3, verified: 2 }],
    challenge_types: [{ type: "image", issued: 4, verified: 3, avg_verify_ms: 2.2, p50_completion_ms: null }],
    latency: { verify_p50_ms: 1.1 },
  });
  assert.equal(a.totals.requests, 10);
  assert.equal(a.totals.blocked, 0);
  assert.equal(a.series[0].rate_limited, 0);
  assert.equal(a.challenge_types[0].p50_completion_ms, null);
  assert.equal(a.challenge_types[0].p95_completion_ms, null);
  assert.equal(a.latency.verify_p50_ms, 1.1);
  assert.equal(a.latency.verify_p95_ms, null);
  assert.equal(a.completion.p50_ms, null);
  assert.deepEqual(a.risk_bands, []);
  assert.equal(d.emptyAnalytics().totals.requests, 0);

  const decisions = d.normalizeDecisions({ decisions: [{ ts: "2026-01-01T00:00:00Z", score: 12, band: "passive", action: "allow", signals: [{ name: "ua.present", points: 0, confidence: 0.5, disposition: "normal", value: "present" }] }] });
  assert.equal(decisions.length, 1);
  assert.equal(decisions[0].signals[0].available, true);
  assert.equal(decisions[0].signals[0].points, 0);
  assert.equal(d.normalizeDecisions([{ score: 90, band: "block" }])[0].band, "block");

  const list = d.normalizeAssetList({ assets: [{ id: "a1", builtin: true, category: "animals", label: "Fox" }, { id: "a2", site_id: "s1", category: "custom", label: "Mine" }], total: 50, quota: { used: 2, limit: 500 } });
  assert.equal(list.assets[0].builtin, true);
  assert.equal(list.assets[1].builtin, false);
  assert.equal(list.total, 50);
  assert.deepEqual(list.quota, { used: 2, limit: 500 });
  const bare = d.normalizeAssetList([{ id: "x" }]);
  assert.equal(bare.total, 1);
  assert.equal(bare.quota, null);

  assert.deepEqual(d.normalizeUploadResult({ imported: 2, skipped: 1, errors: ["bad entry"] }), { imported: 2, skipped: 1, errors: ["bad entry"] });
  assert.deepEqual(d.normalizeUploadResult({ imported: 0, skipped: 0, errors: [{ message: "nope" }] }), { imported: 0, skipped: 0, errors: ["nope"] });
  assert.deepEqual(d.normalizeUploadResult({ asset: { id: "a" } }), { imported: 1, skipped: 0, errors: [] });

  const sec = d.normalizeSecurity({ posture: { environment: "production", https: true, trusted_proxies: ["10.0.0.0/8", "10.1.0.0/16"], rate_limits: { admin_login_per_minute: 10, bogus: "x" }, network_feeds: 0 }, audit: [{ id: 7, ts: "2026-01-01T00:00:00Z", event: "auth.login", level: "INFO", data: { a: 1 } }] });
  assert.equal(sec.posture.trusted_proxies, 2);
  assert.equal(sec.posture.network_feeds, 0);
  assert.equal(sec.posture.rate_limits.length, 1);
  assert.equal(sec.posture.token_ttl_seconds, null);
  assert.equal(sec.posture.cookie_secure, null);
  assert.equal(sec.audit[0].level, "info");
  assert.equal(sec.audit[0].id, "7");
  assert.deepEqual(sec.audit[0].data, { a: 1 });
  assert.equal(d.RATE_LIMIT_LABELS.admin_login_per_minute.unit, "per IP");
  assert.equal(d.normalizeSecurity({}).posture.environment, "");
});

test("format: admin password policy mirrors the server rules", () => {
  const f = m.format;
  for (const pw of ["correct-horse-battery-staple", "Tq9vK2mX8pLr4Zc7", "a-brand-new-password", "new-verity-pass-1"]) {
    assert.equal(f.validateAdminPassword(pw, "admin"), null, pw);
  }
  assert.match(f.validateAdminPassword("short", "admin"), /12–200/);
  assert.match(f.validateAdminPassword("a".repeat(201), "admin"), /12–200/);
  assert.match(f.validateAdminPassword("aaaaaaaaaaaa", "admin"), /two of/);
  assert.match(f.validateAdminPassword("my-ADMIN-secret-1", "admin"), /username/);
  assert.equal(f.validateAdminPassword("my-admin-secret-1", "ad"), null);
  assert.match(f.validateAdminPassword("password1234", "root"), /less common/);
  assert.match(f.validateAdminPassword("change-me-please", "root"), /less common/);
  assert.equal(f.isCommonPassword("YourPassword123!"), true);
  assert.equal(f.isCommonPassword("correct-horse-battery-staple"), false);
  assert.equal(f.PASSWORD_MIN_LENGTH, 12);
  assert.equal(f.PASSWORD_MAX_LENGTH, 200);
});

test("data: access policy, traffic and integrity normalizers", () => {
  const d = m.data;
  const cfg = d.defaultSiteConfig();
  assert.deepEqual(cfg.action_policy, {
    default: { min_assurance: "pow", token_ttl_seconds: 120, bind_remoteip: "off", max_per_minute: 60, max_per_hour: 1000, max_per_day: 10000 },
    actions: {},
  });
  assert.equal(cfg.agent_policy.enabled, true);
  assert.equal(cfg.agent_policy.default_action, "challenge");
  assert.deepEqual(cfg.agent_policy.rules, [
    { match: { category: "ai_training" }, action: "block" },
    { match: { category: "ai_search", verified: false }, action: "challenge", challenge_provider: "pow" },
    { match: { category: "search_engine", verified: false }, action: "challenge", challenge_provider: "pow" },
    { match: { category: "ai_search", verified: true }, action: "limited", limits: { per_minute: 60, per_day: 10000 } },
    { match: { category: "search_engine", verified: true }, action: "limited", limits: { per_minute: 60, per_day: 10000 } },
  ]);

  // Partial or malformed sections fall back to defaults per field.
  const normalized = d.normalizeConfig({
    action_policy: {
      default: { min_assurance: "pow", token_ttl_seconds: 45, bind_remoteip: "subnet" },
      actions: { checkout: { min_assurance: "interactive", token_ttl_seconds: 300, max_per_day: 0 } },
    },
    agent_policy: {
      enabled: false,
      default_action: "block",
      default_challenge_provider: "auto",
      rules: [
        { match: { category: "scanner", verified: null, crawler: "bot" }, action: "challenge", challenge_provider: "auto" },
        { match: { category: "search_engine", verified: false }, action: "limited", limits: { per_minute: 5 } },
      ],
    },
  });
  assert.equal(normalized.action_policy.default.min_assurance, "pow");
  assert.equal(normalized.action_policy.default.token_ttl_seconds, 45);
  assert.equal(normalized.action_policy.default.bind_remoteip, "subnet");
  assert.equal(normalized.action_policy.default.max_per_minute, 60);
  assert.equal(normalized.action_policy.actions.checkout.min_assurance, "interactive");
  assert.equal(normalized.action_policy.actions.checkout.token_ttl_seconds, 300);
  assert.equal(normalized.action_policy.actions.checkout.max_per_day, 0);
  assert.equal(normalized.agent_policy.enabled, false);
  assert.equal(normalized.agent_policy.default_action, "block");
  assert.equal(normalized.agent_policy.default_challenge_provider, "auto");
  assert.deepEqual(normalized.agent_policy.rules[0].match, { category: "scanner", crawler: "bot" });
  assert.deepEqual(normalized.agent_policy.rules[0].challenge_provider, "auto");
  assert.deepEqual(normalized.agent_policy.rules[1].limits, { per_minute: 5 });
  const bad = d.normalizeConfig({ action_policy: { default: { min_assurance: "bogus", bind_remoteip: "x", token_ttl_seconds: "nope" } }, agent_policy: { default_action: "nope", default_challenge_provider: "nope", rules: "bad" } });
  assert.equal(bad.action_policy.default.min_assurance, "pow");
  assert.equal(bad.action_policy.default.bind_remoteip, "off");
  assert.equal(bad.action_policy.default.token_ttl_seconds, 120);
  assert.equal(bad.agent_policy.default_action, "challenge");
  assert.equal(bad.agent_policy.default_challenge_provider, "pow");
  assert.equal(bad.agent_policy.rules.length, 5);

  assert.deepEqual(d.normalizeTraffic(undefined), { mode: "normal", auto: true });
  assert.deepEqual(d.normalizeTraffic({ mode: "guarded", auto: false }), { mode: "guarded", auto: false });
  assert.deepEqual(d.normalizeTraffic({ mode: "bogus", auto: "yes" }), { mode: "normal", auto: true });

  const detail = d.normalizeSiteDetail({ site: { id: "s1", name: "S" }, config: {}, traffic: { mode: "under_attack", auto: false } });
  assert.deepEqual(detail.traffic, { mode: "under_attack", auto: false });
  assert.equal(d.normalizeSiteDetail({ site: { id: "s2" } }).traffic.auto, true);

  const items = d.normalizeIntegrityList({ items: [
    { id: "i1", label: "Footer field", kind: "field", token: "vc_abc", url: "https://x/c/vc_abc", hits: 2, created_at: "2026-01-01T00:00:00Z", expires_at: null },
    { id: "i2", label: "Link", kind: "weird", hits: "x", expires_at: "2026-02-01T00:00:00Z" },
    { label: "no id" },
  ] });
  assert.equal(items.length, 2);
  assert.equal(items[0].kind, "field");
  assert.equal(items[0].expires_at, null);
  assert.equal(items[0].hits, 2);
  assert.equal(items[1].kind, "field");
  assert.equal(items[1].hits, 0);
  assert.equal(items[1].expires_at, "2026-02-01T00:00:00Z");
  assert.equal(d.normalizeIntegrityList([{ id: "flat", label: "Flat", kind: "marker" }]).length, 1);
  assert.deepEqual(d.normalizeIntegrityList({}), []);
});

test("data: login config and sign-in challenge posture normalizers", () => {
  const d = m.data;
  assert.deepEqual(d.normalizeLoginConfig({ challenge_required: true, sitekey: "pub_x", extra: "ignored" }), { challenge_required: true, sitekey: "pub_x" });
  assert.deepEqual(d.normalizeLoginConfig({}), { challenge_required: false, sitekey: "" });
  assert.equal(d.normalizeSecurity({ posture: { login_challenge_enabled: true } }).posture.login_challenge_enabled, true);
  assert.equal(d.normalizeSecurity({}).posture.login_challenge_enabled, false);
});

test("format: IPv4 and IPv6 literal validation", () => {
  const f = m.format;
  for (const ip of ["203.0.113.10", "0.0.0.0", "255.255.255.255", "2001:db8::1", "::1", "::", "::ffff:192.0.2.1"]) {
    assert.equal(f.isValidIp(ip), true, ip);
  }
  for (const ip of ["", "  ", "999.1.1.1", "1.2.3", "1.2.3.4.5", "01.2.3.4", "203.0.113.10/24", "example.com", "2001:db8:::1", "gggg::1", "1:2:3:4:5:6:7:8:9"]) {
    assert.equal(f.isValidIp(ip), false, ip);
  }
  assert.equal(f.isValidIp(" 2001:db8::1 "), true);
});

test("data: agent summary and simulation normalizers", () => {
  const d = m.data;
  assert.deepEqual(d.normalizeAgentSummary({ blocked: 4, limited: 9, challenged: 6, allowed: 27 }), { blocked: 4, limited: 9, challenged: 6, allowed: 27 });
  assert.deepEqual(d.normalizeAgentSummary({ blocked: -3, limited: 2.9, challenged: "x" }), { blocked: 0, limited: 2, challenged: 0, allowed: 0 });
  assert.deepEqual(d.normalizeAgentSummary(null), { blocked: 0, limited: 0, challenged: 0, allowed: 0 });

  const sim = d.normalizeAgentSimulation({
    classification: { class: "ai_search", crawler: "oai-searchbot", verified: true, hosting: false, proxy: false },
    decision: { action: "limited", challenge_provider: "", matched_rule_index: 1, limits: { per_minute: 60, per_day: 10000 } },
    traffic: { mode: "guarded", auto: false },
  });
  assert.deepEqual(sim, {
    classification: { class: "ai_search", crawler: "oai-searchbot", verified: true, hosting: false, proxy: false },
    decision: { action: "limited", challenge_provider: "", matched_rule_index: 1, limits: { per_minute: 60, per_day: 10000 } },
    traffic: { mode: "guarded", auto: false },
  });

  const sparse = d.normalizeAgentSimulation({ decision: { action: "challenge", matched_rule_index: -1, challenge_provider: null, limits: null }, traffic: null });
  assert.equal(sparse.classification.class, "");
  assert.equal(sparse.classification.crawler, "");
  assert.equal(sparse.classification.verified, false);
  assert.equal(sparse.classification.hosting, false);
  assert.equal(sparse.classification.proxy, false);
  assert.equal(sparse.decision.action, "challenge");
  assert.equal(sparse.decision.challenge_provider, "");
  assert.equal(sparse.decision.matched_rule_index, -1);
  assert.equal("limits" in sparse.decision, false);
  assert.deepEqual(sparse.traffic, { mode: "normal", auto: true });

  const bogus = d.normalizeAgentSimulation({ classification: { class: 7 }, decision: { action: "nope", matched_rule_index: null, limits: { per_minute: "60", per_day: 5 } } });
  assert.equal(bogus.decision.action, "allow");
  assert.equal(bogus.decision.matched_rule_index, -1);
  assert.deepEqual(bogus.decision.limits, { per_day: 5 });
});


// ---------------------------------------------------------------------------
// v3: policies, integrations, accounts, analytics extras
// ---------------------------------------------------------------------------

test("policy: presets, expression evaluation and local decision traces", () => {
  const p = m.policy;
  const d = m.data;
  assert.deepEqual(p.POLICY_PRESETS.map((x) => x.id), ["balanced", "strict", "privacy", "permissive"]);
  for (const preset of p.POLICY_PRESETS) {
    const cfg = preset.build();
    assert.equal(cfg.version, 1);
    assert.ok(cfg.rules.length > 0, preset.id);
    assert.ok(d.POLICY_DEFAULT_ACTIONS.some((a) => a.value === cfg.default_action), `${preset.id} default_action`);
    for (const [i, rule] of cfg.rules.entries()) {
      assert.equal(rule.priority, i + 1);
      assert.equal(rule.weight, 1);
      assert.deepEqual(rule.limits, { per_minute: 60, per_hour: 1000, per_day: 10000 });
      assert.ok(d.POLICY_ACTIONS.some((a) => a.value === rule.action));
      // Preset expressions must parse.
      assert.doesNotThrow(() => p.evaluateExpression(rule.expression, {}));
    }
  }
  assert.equal(p.policyPreset("nope"), null);
  const balanced = p.policyPreset("balanced");
  const parsed = JSON.parse(p.SAMPLE_POLICY_CONTEXT);
  assert.equal(parsed.risk, 42);
  const ctx = { ...parsed, risk: 10, agent_class: "" };
  const decision = p.evaluatePolicy(balanced, ctx);
  assert.equal(decision.action, "allow");
  assert.equal(decision.matched, true);
  assert.equal(decision.rule_id, "allow_low_risk");
  assert.equal(decision.trace.length, 1);
  assert.equal(decision.trace[0].matched, true);
  assert.equal(decision.trace[0].reason, "low risk human");
  const blocked = p.evaluatePolicy(balanced, { ...parsed, risk: 92 });
  assert.equal(blocked.action, "block");
  assert.equal(blocked.rule_id, "block_automation");
  const fallback = p.evaluatePolicy({ ...balanced, rules: [] }, ctx);
  assert.equal(fallback.action, "challenge");
  assert.equal(fallback.matched, false);
  assert.equal(fallback.rule_id, "");
  const invalid = p.evaluatePolicy({ ...balanced, default_action: "allow", rules: [p.newRule("bad", { expression: "risk >=" })] }, ctx);
  assert.equal(invalid.action, "allow");
  assert.equal(invalid.matched, false);
  assert.ok(invalid.trace[0].error.length > 0);
  assert.equal(p.evaluateExpression("risk >= 20 && agent_class == \"\"", { ...ctx, risk: 42 }), true);
  assert.equal(p.evaluateExpression("country == 'IN' || risk > 100", ctx), true);
  assert.equal(p.evaluateExpression("challenges_per_min < 10", { challenges_per_min: 4 }), true);
  assert.equal(p.evaluateExpression("missing.field == 1", {}), false);
});

test("policy: shared list and weight text parsing", () => {
  const p = m.policy;
  assert.deepEqual(p.parseSharedLists(""), { ok: true, value: {} });
  assert.deepEqual(p.parseSharedLists('{"allow_countries":["IN"," DE ",""]}'), { ok: true, value: { allow_countries: ["IN", "DE"] } });
  assert.equal(p.parseSharedLists("{bad").ok, false);
  assert.equal(p.parseSharedLists("[]").ok, false);
  assert.equal(p.parseSharedLists('{"a":1}').ok, false);
  assert.equal(p.parseSharedLists('{"bad name":["x"]}').ok, false);
  assert.equal(p.formatSharedLists({}), "{}");
  assert.ok(p.formatSharedLists({ a: ["x"] }).includes('"x"'));
  assert.deepEqual(p.parseWeights(""), { ok: true, value: {} });
  assert.deepEqual(p.parseWeights('{"risk.score":1.5,"country":2}'), { ok: true, value: { "risk.score": 1.5, country: 2 } });
  assert.equal(p.parseWeights("{oops").ok, false);
  assert.equal(p.parseWeights('{"risk":11}').ok, false);
  assert.equal(p.parseWeights('{"risk":"x"}').ok, false);
});

test("data: policies config normalizer handles rules, limits, shared lists and weights", () => {
  const d = m.data;
  const cfg = d.normalizePolicyConfig({
    version: 1,
    default_action: "block",
    rules: [
      { id: "r1", description: "Block bots", priority: 2, enabled: false, expression: "risk >= 80", action: "block", weight: 1.5, challenge_provider: "pow", harder: 2, limits: { per_minute: 10, per_hour: 100, per_day: 1000 }, reason: "bot" },
      { id: "", action: "bogus", weight: 99, harder: 9, limits: { per_minute: -5 }, enabled: "yes" },
    ],
    shared_lists: { allow_countries: ["IN", 7, "DE"], "": ["x"] },
    weights: { "risk.score": 1.5, bad: "x" },
  });
  assert.equal(cfg.version, 1);
  assert.equal(cfg.default_action, "block");
  assert.equal(cfg.rules.length, 2);
  assert.equal(cfg.rules[0].priority, 2);
  assert.equal(cfg.rules[0].enabled, false);
  assert.equal(cfg.rules[0].weight, 1.5);
  assert.deepEqual(cfg.rules[0].limits, { per_minute: 10, per_hour: 100, per_day: 1000 });
  assert.equal(cfg.rules[1].id, "rule_2");
  assert.equal(cfg.rules[1].action, "challenge");
  assert.equal(cfg.rules[1].weight, 10);
  assert.equal(cfg.rules[1].harder, 5);
  assert.equal(cfg.rules[1].enabled, true);
  assert.deepEqual(cfg.rules[1].limits, { per_minute: 0, per_hour: 1000, per_day: 10000 });
  assert.deepEqual(cfg.shared_lists, { allow_countries: ["IN", "DE"] });
  assert.deepEqual(cfg.weights, { "risk.score": 1.5 });
  assert.equal(d.normalizePolicyConfig({ default_action: "harder", version: "x" }).default_action, "allow");
  assert.equal(d.normalizeConfig({ policies: { version: 1, default_action: "flag" } }).policies.version, 1);
  assert.equal(d.normalizeFormProxyConfig({ enabled: true, destination: "https://app.example/x", forward_ip: true }).enabled, true);
  assert.equal(d.normalizeConfig({ form_proxy: { enabled: true, destination: "/api/leads" } }).form_proxy.destination, "/api/leads");
});

test("data: policy evaluation, analytics extras, security and integration normalizers", () => {
  const d = m.data;
  const evaluation = d.normalizePolicyEvaluation({
    decision: {
      action: "harder",
      matched: true,
      rule_id: "step_up",
      challenge_provider: "auto",
      harder: 2,
      limits: null,
      score: 64,
      trace: [{ index: 0, rule_id: "step_up", description: "Step up", expression: "risk >= 60", matched: true, action: "harder", reason: "elevated" }],
    },
  });
  assert.equal(evaluation.action, "harder");
  assert.equal(evaluation.matched, true);
  assert.equal(evaluation.rule_id, "step_up");
  assert.equal(evaluation.harder, 2);
  assert.equal(evaluation.challenge_provider, "auto");
  assert.equal(evaluation.score, 64);
  assert.equal(evaluation.trace[0].id, "step_up");
  assert.equal(evaluation.trace[0].reason, "elevated");
  assert.equal(evaluation.reason, "elevated");
  const fallback = d.normalizePolicyEvaluation({ decision: { action: "allow", matched: false, rule_id: "", trace: [] } });
  assert.equal(fallback.matched, false);
  assert.equal(fallback.rule_id, "");
  assert.equal(d.normalizePolicyEvaluation({ matched: false, expression_error: "bad" }).action, "allow");

  const analytics = d.normalizeAnalytics({
    totals: { requests: 100 },
    breakdowns: { countries: [{ key: "IN", count: 60 }, { key: "US", count: 40 }, { key: "", count: 3 }], browsers: [{ name: "chrome", count: 70 }] },
    comparison: { requests: 90, verified: 50, success_rate: 0.84, blocked: 3 },
  });
  assert.equal(analytics.breakdowns.countries.length, 2);
  assert.equal(analytics.breakdowns.countries[0].key, "IN");
  assert.equal(analytics.breakdowns.browsers[0].key, "chrome");
  assert.deepEqual(analytics.breakdowns.os, []);
  assert.deepEqual(analytics.comparison, { requests: 90, verified: 50, success_rate: 0.84, blocked: 3 });
  assert.equal(d.normalizeAnalytics({}).comparison, null);

  const sec = d.normalizeSecurity({ posture: { ip_anonymization: false, audit_retention_days: 90 }, audit: [] });
  assert.equal(sec.posture.ip_anonymization, false);
  assert.equal(sec.posture.audit_retention_days, 90);
  assert.equal(d.normalizeSecurity({}).posture.ip_anonymization, true);

  const keys = d.normalizeApiKeyList({ api_keys: [{ id: "k1", name: "CI", prefix: "vak_abc", scope: "site", created_at: "2026-01-01T00:00:00Z", revoked_at: null }, { id: "k2", scope: "bogus", revoked_at: "2026-01-02T00:00:00Z" }, { name: "no id" }] });
  assert.equal(keys.length, 2);
  assert.equal(keys[0].active, true);
  assert.equal(keys[0].scope, "site");
  assert.equal(keys[1].scope, "read");
  assert.equal(keys[1].active, false);
  const created = d.normalizeApiKeyCreated({ key: { id: "k3", name: "New", scope: "full" }, token: "vak_secret" });
  assert.equal(created.key.id, "k3");
  assert.equal(created.token, "vak_secret");
  assert.equal(d.normalizeApiKeyList([{ id: "flat", name: "Flat" }]).length, 1);

  const hooks = d.normalizeWebhookList({ webhooks: [{ id: "w1", url: "https://x.example/h", events: ["risk.blocked", "bogus"], enabled: true, last_status: 200 }, { url: "no id" }] });
  assert.equal(hooks.length, 1);
  assert.deepEqual(hooks[0].events, ["risk.blocked"]);
  assert.equal(hooks[0].enabled, true);
  assert.equal(hooks[0].last_status, 200);
  const hookCreated = d.normalizeWebhookCreated({ webhook: { id: "w2", url: "https://y.example/h" }, secret: "whsec_x" });
  assert.equal(hookCreated.webhook.id, "w2");
  assert.equal(hookCreated.secret, "whsec_x");

  const links = d.normalizeShareLinkList({ share_links: [{ id: "s1", label: "Partner", url: "https://x/share/s1", views: 4, active: true }, { label: "no id" }] });
  assert.equal(links.length, 1);
  assert.equal(links[0].views, 4);
  assert.equal(d.normalizeShareLinkCreated({ link: { id: "s2", label: "New" } }).id, "s2");
  assert.equal(d.normalizeEdgeInfo({ edge: { algorithm: "ML-DSA-65", key_id: "edge_1", public_key: "pk" } }).algorithm, "ML-DSA-65");
  assert.equal(d.normalizeEdgeInfo({}), null);

  const accounts = d.normalizeAccountList({ accounts: [{ id: "a1", external_id: "usr_1", status: "watch", risk_score: 140, events_count: 3 }, { id: "a2", status: "bogus", risk_score: -5 }, { external_id: "no id" }] });
  assert.equal(accounts.accounts.length, 2);
  assert.equal(accounts.total, 2);
  assert.equal(accounts.accounts[0].risk_score, 100);
  assert.equal(accounts.accounts[1].status, "active");
  assert.equal(accounts.accounts[1].risk_score, 0);
  const normAsset = d.normalizeAsset({ id: "a1", mime: "image/png", digest: "abc123", builtin: false, site_id: "site_nimbus" });
  assert.equal(normAsset.digest, "abc123");
  assert.equal(d.normalizeAsset({ id: "a2" }).digest, "");
  const verdict = d.normalizeAccountVerdict({ verdict: "block", score: 88, reasons: ["bot", 7], account: { id: "a1", external_id: "usr_1" } });
  assert.equal(verdict.verdict, "block");
  assert.deepEqual(verdict.reasons, ["bot"]);
  assert.equal(verdict.account.id, "a1");
  assert.equal(d.normalizeAccountVerdict({}).verdict, "challenge");

  const events = d.normalizeLiveEvents({ events: [{ id: "e1", action: "login", outcome: "verified", risk: 12 }, { action: "no id" }] });
  assert.equal(events.length, 1);
  assert.equal(events[0].action, "login");
  assert.deepEqual(d.normalizeLiveEvents([]), []);
});
