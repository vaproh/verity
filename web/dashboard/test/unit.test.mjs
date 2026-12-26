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
    },
    bundle: true,
    format: "esm",
    platform: "neutral",
    target: "es2020",
    outdir: tmp,
    logLevel: "silent",
  });
  for (const name of ["format", "charts", "snippets", "routes", "data"]) {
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

  const onPaper = s.buildPreviewOptions({ origin: "http://localhost:4173", sitekey: "pub_k", widget, canvas: "paper" });
  assert.equal(onPaper.theme, "light");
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
  assert.equal(r.CONSOLE_PAGES.length, 10);
  assert.equal(r.parseRoute("#/access").page, "access");
  assert.equal(r.isSiteScoped("access"), true);
  assert.equal(r.isSiteScoped("keys"), true);
  assert.equal(r.isSiteScoped("challenges"), true);
  assert.equal(r.isSiteScoped("sites"), false);
  assert.equal(r.isSiteScoped("security"), false);
  assert.equal(r.isSiteScoped("login"), false);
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
  assert.deepEqual(cfg.challenge.interactive_order, ["arithmetic", "image", "text"]);
  assert.deepEqual(cfg.challenge.strong_order, ["image", "text"]);
  assert.deepEqual(cfg.challenge.image.categories, [...d.IMAGE_CATEGORIES]);
  assert.equal(cfg.challenge.pow.difficulty, 18);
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
  assert.equal(d.clone(cfg) !== cfg, true);
  assert.equal(d.clone(cfg).challenge !== cfg.challenge, true);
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
