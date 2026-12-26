// Appearance: widget theme, size, colors, radius, font, logo, background,
// branding and locale — with a live preview rendered by the real /widget.js.

import { api, errorMessage } from "../api";
import { COLOR_KEYS, COLOR_LABELS, clone, defaultWidgetConfig, type ColorKey, type WidgetConfig } from "../data";
import { parseIntStrict, validateHexColor } from "../format";
import { icon } from "../icons";
import { WIDGET_PRESETS, buildPreviewOptions, embedLine, type PreviewCanvas, type WidgetRenderOptions } from "../snippets";
import { store } from "../store";
import type { PageCtx } from "../types";
import {
  btn,
  callout,
  card,
  codeBlock,
  errorState,
  field,
  h,
  input,
  loadingBlock,
  pageHead,
  replace,
  segmented,
  setBusy,
  setFieldError,
  toast,
  toggle,
  uid,
} from "../ui";
import { noSiteState } from "./shared";

interface WidgetHandle {
  destroy?: () => void;
}
interface VerityGlobal {
  render?: (target: Element | string, options: Record<string, unknown>) => WidgetHandle | void;
  destroy?: (target: Element | string) => void;
}
declare global {
  interface Window {
    Verity?: VerityGlobal;
  }
}

let widgetScriptPromise: Promise<boolean> | null = null;

function loadWidgetScript(): Promise<boolean> {
  const ready = (): boolean => Boolean(window.Verity && typeof window.Verity.render === "function");
  if (ready()) return Promise.resolve(true);
  if (widgetScriptPromise) return widgetScriptPromise;
  widgetScriptPromise = new Promise<boolean>((resolve) => {
    const done = (ok: boolean): void => {
      if (!ok) widgetScriptPromise = null;
      resolve(ok && ready());
    };
    const existing = document.querySelector<HTMLScriptElement>("script[data-verity-widget]");
    if (existing) {
      existing.addEventListener("load", () => done(true), { once: true });
      existing.addEventListener("error", () => done(false), { once: true });
      return;
    }
    const s = document.createElement("script");
    s.src = `${location.origin}/widget.js`;
    s.async = true;
    s.dataset.verityWidget = "true";
    s.addEventListener("load", () => done(true), { once: true });
    s.addEventListener("error", () => {
      s.remove();
      done(false);
    });
    document.head.append(s);
  });
  return widgetScriptPromise;
}

// Must match the widget and the server (internal/domain/config.go):
// fonts allow letters, digits, spaces and , " ' - . _ only; backgrounds are at
// most 240 characters with no url(), expression() or javascript:.
const FONT_BAD = /[^A-Za-z0-9 _,"'\-.]/;
const BG_BAD = /[<>{};\\\r\n]|url\s*\(|expression\s*\(|javascript:/i;

function logoError(v: string): string | null {
  if (!v) return null;
  if (v.length > 2048) return "Logo URL is too long (2048 characters max).";
  if (/[<>"'\\]/.test(v)) return "Logo URL contains unsupported characters.";
  if (v.startsWith("/") && !v.startsWith("//")) return null;
  if (/^https?:\/\/[^\s/]+/i.test(v)) return null;
  return "Use an https:// URL or an absolute path starting with /.";
}

const LOCALES: { value: string; label: string }[] = [
  { value: "auto", label: "Auto (visitor’s browser)" },
  { value: "en", label: "English" },
  { value: "hi", label: "Hindi" },
  { value: "es", label: "Spanish" },
  { value: "fr", label: "French" },
  { value: "de", label: "German" },
  { value: "pt", label: "Portuguese" },
];

export function mount(ctx: PageCtx): void {
  const page = h("div", { class: "page" });
  ctx.root.append(page);
  const site = store.selectedSite();
  const head = pageHead({
    overline: "Configure · Appearance",
    title: "Appearance",
    lede: site ? `Theme, colors and shape for the ${site.name} widget. The preview uses the site’s public key and updates as you edit.` : "Theme, colors and shape for the widget.",
  });
  if (!site) {
    page.append(head, noSiteState(ctx.navigate, "widget appearance"));
    return;
  }

  const layoutHost = h("div");
  const saveBar = h("div", { class: "save-bar", attrs: { role: "region", "aria-label": "Save appearance" } });
  const topSave = btn("Save changes", { variant: "primary", disabled: true });
  ctx.setTopAction(topSave);

  let saved: WidgetConfig = defaultWidgetConfig();
  let state: WidgetConfig = clone(saved);
  let canvas: PreviewCanvas = "paper";
  let publicKey = site.public_key;
  let saving = false;
  let loaded = false;
  let destroyed = false;
  let invalidColors = new Set<ColorKey>();
  let fontInvalid: string | null = null;
  let logoInvalid: string | null = null;
  let bgInvalid: string | null = null;

  // Preview handles
  let canvasEl: HTMLElement | null = null;
  let mountEl: HTMLElement | null = null;
  let placeholderEl: HTMLElement | null = null;
  let noteEl: HTMLElement | null = null;
  let widgetHandle: WidgetHandle | null = null;
  let scriptState: "loading" | "ready" | "missing" = "loading";
  let renderToken = 0;

  // Save bar handles
  const statusEl = h("div", { class: "save-bar__status save-bar__status--saved" }, h("span", { class: "save-bar__dot" }), h("span", { text: "All changes saved" }));
  const restoreBtn = btn("Restore defaults", { variant: "ghost", size: "sm", icon: "refresh" });
  const discardBtn = btn("Reset to saved", { variant: "secondary", size: "sm", disabled: true });
  const saveBtn = btn("Save changes", { variant: "primary", size: "sm", icon: "check", disabled: true });
  saveBar.append(statusEl, h("div", { class: "save-bar__actions" }, restoreBtn, discardBtn, saveBtn));

  ctx.onCleanup(() => {
    destroyed = true;
    destroyWidget();
  });

  const isDirty = (): boolean => JSON.stringify(state) !== JSON.stringify(saved);
  const hasErrors = (): boolean => invalidColors.size > 0 || fontInvalid !== null || logoInvalid !== null || bgInvalid !== null;

  const updateBar = (): void => {
    const dirty = isDirty();
    const blocked = saving || !dirty || !loaded;
    saveBtn.disabled = blocked;
    topSave.disabled = blocked;
    discardBtn.disabled = saving || !dirty || !loaded;
    if (saving) {
      statusEl.className = "save-bar__status";
      statusEl.lastElementChild!.textContent = "Saving changes…";
    } else if (hasErrors()) {
      statusEl.className = "save-bar__status save-bar__status--error";
      statusEl.lastElementChild!.textContent = "Fix the highlighted fields before saving";
    } else if (dirty) {
      statusEl.className = "save-bar__status save-bar__status--dirty";
      statusEl.lastElementChild!.textContent = "Unsaved changes";
    } else {
      statusEl.className = "save-bar__status save-bar__status--saved";
      statusEl.lastElementChild!.textContent = "All changes saved";
    }
  };

  // ---- Preview rendering -------------------------------------------------

  function destroyWidget(): void {
    renderToken += 1;
    try {
      if (widgetHandle && typeof widgetHandle.destroy === "function") widgetHandle.destroy();
    } catch {
      // widget teardown is best-effort
    }
    widgetHandle = null;
    if (mountEl) {
      try {
        if (window.Verity && typeof window.Verity.destroy === "function") window.Verity.destroy(mountEl);
      } catch {
        // ignore
      }
      mountEl.replaceChildren();
    }
  }

  function showPlaceholder(title: string, text: string): void {
    if (!placeholderEl || !mountEl) return;
    mountEl.hidden = true;
    placeholderEl.hidden = false;
    placeholderEl.replaceChildren(h("span", { class: "preview-placeholder__icon" }, icon("image", 18)), h("strong", { text: title }), h("span", { text }));
  }

  function hidePlaceholder(): void {
    if (placeholderEl) placeholderEl.hidden = true;
    if (mountEl) mountEl.hidden = false;
  }

  function currentOptions(): WidgetRenderOptions {
    return buildPreviewOptions({ origin: location.origin, sitekey: publicKey, widget: state, canvas });
  }

  function renderPreview(): void {
    if (destroyed || !canvasEl || !mountEl || !placeholderEl || !noteEl) return;
    canvasEl.className = `preview-canvas preview-canvas--${canvas}`;
    const opts = currentOptions();
    noteEl.textContent = state.theme === "auto" ? `Auto → ${opts.theme} on ${canvas} canvas` : `${opts.theme === "dark" ? "Dark" : "Light"} widget on ${canvas} canvas`;
    if (!publicKey) {
      destroyWidget();
      showPlaceholder("No public key yet", "Create a site or rotate its keys, then come back to preview the widget.");
      return;
    }
    if (scriptState === "loading") {
      showPlaceholder("Loading preview…", "Fetching the widget runtime from /widget.js.");
      void loadWidgetScript().then((ok) => {
        if (destroyed) return;
        scriptState = ok ? "ready" : "missing";
        renderPreview();
      });
      return;
    }
    if (scriptState === "missing" || !window.Verity || typeof window.Verity.render !== "function") {
      destroyWidget();
      showPlaceholder("Preview unavailable", "The widget script (/widget.js) could not be loaded. Check that the widget is built and served, then reload this page.");
      return;
    }
    destroyWidget();
    const token = renderToken;
    hidePlaceholder();
    if (mountEl) {
      mountEl.dataset.renderTheme = opts.theme;
      mountEl.dataset.renderPrimary = opts.colors.primary;
      mountEl.dataset.renderSize = opts.size;
      mountEl.dataset.renderRadius = String(opts.radius);
      mountEl.dataset.rendered = "0";
    }
    try {
      const handle = window.Verity.render(mountEl, { ...opts, callback: () => undefined, expired: () => undefined, error: () => undefined });
      if (handle && typeof handle === "object") widgetHandle = handle;
    } catch {
      // Checked below: an empty mount shows the unavailable placeholder.
    }
    const check = (final: boolean): void => {
      if (destroyed || token !== renderToken || !mountEl) return;
      const hasContent = mountEl.childNodes.length > 0 || Boolean(mountEl.shadowRoot && mountEl.shadowRoot.childElementCount > 0);
      if (hasContent) {
        mountEl.dataset.rendered = "1";
        hidePlaceholder();
      } else if (final) {
        showPlaceholder("Preview unavailable", "The widget runtime loaded but rendered nothing. Your saved settings are unaffected — the widget may still be under construction.");
      }
    };
    requestAnimationFrame(() => check(false));
    window.setTimeout(() => check(true), 350);
  }

  function setCanvas(next: PreviewCanvas): void {
    canvas = next;
    renderPreview();
  }

  // ---- Controls rendering ------------------------------------------------

  function renderControls(): void {
    invalidColors = new Set();
    fontInvalid = null;
    logoInvalid = null;
    bgInvalid = null;
    const w = state;

    // Card: theme & size
    const themeSeg = segmented<string>({
      options: [
        { value: "auto", label: "Auto" },
        { value: "light", label: "Light" },
        { value: "dark", label: "Dark" },
      ],
      value: w.theme,
      ariaLabel: "Widget theme",
      onChange: (v) => {
        state.theme = v;
        updateBar();
        renderPreview();
      },
    });
    const sizeSeg = segmented<string>({
      options: [
        { value: "compact", label: "Compact" },
        { value: "normal", label: "Normal" },
        { value: "expanded", label: "Expanded" },
      ],
      value: w.size,
      ariaLabel: "Widget size",
      onChange: (v) => {
        state.size = v;
        updateBar();
        renderPreview();
      },
    });
    const verificationSeg = segmented<string>({
      options: [
        { value: "checkbox", label: "Checkbox + popup" },
        { value: "inline", label: "Inline" },
      ],
      value: w.verification_mode === "inline" ? "inline" : "checkbox",
      ariaLabel: "Verification flow",
      onChange: (v) => {
        state.verification_mode = v;
        updateBar();
        renderPreview();
      },
    });
    const localeSel = h("select", { class: "input select", id: uid("locale"), on: { change: () => { state.locale = localeSel.value; updateBar(); renderPreview(); } } });
    for (const l of LOCALES) localeSel.append(h("option", { text: l.label, attrs: { value: l.value } }));
    localeSel.value = w.locale;
    const brandingToggle = toggle({
      checked: w.branding,
      label: "Show Verity branding",
      description: "A small “Protected by Verity” line beneath the widget.",
      onChange: (v) => {
        state.branding = v;
        updateBar();
        renderPreview();
      },
    });
    const themeCard = card({
      overline: "01 · Theme & size",
      title: "Tone and footprint",
      sub: "Theme “Auto” follows the visitor’s system preference. In the preview it follows the canvas you choose.",
      body: h(
        "div",
        { class: "stack" },
        h(
          "div",
          { class: "form-grid" },
          field({ label: "Theme", control: h("div", { class: "seg-flex" }, themeSeg.el) }),
          field({ label: "Size", control: h("div", { class: "seg-flex" }, sizeSeg.el) }),
          field({ label: "Language", control: localeSel, hint: "Challenge prompts and widget labels." }),
        ),
        field({
          label: "Verification flow",
          control: h("div", { class: "seg-flex" }, verificationSeg.el),
          hint: "Checkbox + popup shows an “I’m not a bot” box; clicking it starts verification and opens every challenge in a popup. Inline starts immediately and renders the challenge inside the widget.",
        }),
        h("hr", { class: "divider" }),
        brandingToggle.el,
      ),
    });

    // Card: palette
    const presetRow = h("div", { class: "preset-row", attrs: { role: "group", "aria-label": "Color presets" } });
    for (const preset of WIDGET_PRESETS) {
      const b = h(
        "button",
        { class: "preset-btn", attrs: { type: "button", "data-preset": preset.id, title: `Apply ${preset.label} colors` } },
        h("span", { class: "preset-btn__swatch", attrs: { "aria-hidden": "true" } }, h("i", { style: { background: preset.colors.primary } }), h("i", { style: { background: preset.colors.background, boxShadow: "inset 0 0 0 1px rgba(20,20,22,.12)" } })),
        preset.label,
      );
      b.addEventListener("click", () => {
        state.colors = { ...preset.colors };
        syncColorInputs();
        updateBar();
        renderPreview();
        toast(`${preset.label} palette applied — save to keep it.`, "info", { duration: 2200 });
      });
      presetRow.append(b);
    }

    const colorRows = h("div", { class: "color-rows" });
    const colorInputs = {} as Record<ColorKey, { swatch: HTMLInputElement; text: HTMLInputElement; row: HTMLElement; err: HTMLElement }>;
    for (const key of COLOR_KEYS) {
      const swatch = h("input", { class: "color-input", attrs: { type: "color", value: w.colors[key], "aria-label": `${COLOR_LABELS[key]} color picker`, "data-color-swatch": key } });
      const text = input({ value: w.colors[key], mono: true, class: "input--color-text", attrs: { "aria-label": `${COLOR_LABELS[key]} hex value`, "data-color-text": key, maxlength: "7", spellcheck: "false", autocomplete: "off" } });
      const err = h("div", { class: "color-row__error", hidden: true });
      const row = h("div", { class: "color-row" }, h("span", { class: "color-row__label", text: COLOR_LABELS[key] }), swatch, text, err);
      swatch.addEventListener("input", () => {
        const v = swatch.value.toLowerCase();
        text.value = v;
        state.colors[key] = v;
        invalidColors.delete(key);
        row.classList.remove("color-row--invalid");
        err.hidden = true;
        text.removeAttribute("aria-invalid");
        updateBar();
        renderPreview();
      });
      text.addEventListener("input", () => {
        const res = validateHexColor(text.value);
        if (res.ok) {
          state.colors[key] = res.value;
          swatch.value = res.value;
          invalidColors.delete(key);
          row.classList.remove("color-row--invalid");
          err.hidden = true;
          text.removeAttribute("aria-invalid");
          renderPreview();
        } else {
          invalidColors.add(key);
          row.classList.add("color-row--invalid");
          err.textContent = res.message + " (e.g. #6366f1)";
          err.hidden = false;
          text.setAttribute("aria-invalid", "true");
        }
        updateBar();
      });
      colorInputs[key] = { swatch, text, row, err };
      colorRows.append(row);
    }
    function syncColorInputs(): void {
      for (const key of COLOR_KEYS) {
        const c = colorInputs[key];
        const v = state.colors[key];
        c.swatch.value = v;
        c.text.value = v;
        c.row.classList.remove("color-row--invalid");
        c.err.hidden = true;
        c.text.removeAttribute("aria-invalid");
        invalidColors.delete(key);
      }
    }
    const paletteCard = card({
      overline: "02 · Palette",
      title: "Colors",
      sub: "Seven tokens style every part of the widget. Hex values accept #rgb or #rrggbb.",
      body: h("div", { class: "stack" }, h("div", {}, h("div", { class: "overline", style: { marginBottom: "7px" }, text: "Presets" }), presetRow), colorRows),
    });

    // Card: shape & type
    const radiusRange = h("input", { class: "range", attrs: { type: "range", min: 0, max: 24, step: 1, value: w.radius, "aria-label": "Corner radius slider" } });
    const radiusNum = input({ value: String(w.radius), inputmode: "numeric", class: "input--number", attrs: { "aria-label": "Corner radius in pixels" } });
    const radiusVal = h("span", { class: "range-row__val", text: `${w.radius} px` });
    const onRadius = (raw: number): void => {
      if (Number.isFinite(raw)) {
        radiusRange.value = String(Math.min(24, Math.max(0, raw)));
        radiusVal.textContent = `${Math.round(Math.min(24, Math.max(0, raw)))} px`;
      } else {
        radiusVal.textContent = "— px";
      }
      state.radius = raw;
      updateBar();
      renderPreview();
    };
    radiusRange.addEventListener("input", () => {
      const v = Number(radiusRange.value);
      radiusNum.value = String(v);
      onRadius(v);
    });
    radiusNum.addEventListener("input", () => {
      const v = parseIntStrict(radiusNum.value);
      if (Number.isInteger(v) && v >= 0 && v <= 24) radiusRange.value = String(v);
      onRadius(Number.isNaN(v) ? NaN : v);
    });

    const fontInput = input({ value: w.font, placeholder: "System UI", attrs: { spellcheck: "false", autocomplete: "off", maxlength: "120" } });
    const fontField = field({ label: "Font family", control: fontInput, optional: true, hint: "Any CSS font stack, e.g. \"IBM Plex Sans\", sans-serif. Leave empty for the system font." });
    fontInput.addEventListener("input", () => {
      const v = fontInput.value;
      state.font = v.trim();
      fontInvalid = FONT_BAD.test(v) || v.length > 120 ? "Use letters, digits, spaces and , ' - . only, up to 120 characters." : null;
      setFieldError(fontField, fontInvalid);
      updateBar();
      renderPreview();
    });

    const logoField = field({ label: "Logo URL", control: input({ value: w.logo, placeholder: "https://example.com/logo.svg", attrs: { spellcheck: "false", autocomplete: "off" } }), optional: true, hint: "Shown beside the widget title. Use an https URL or an absolute path." });
    const logoInput = logoField.querySelector<HTMLInputElement>("input")!;
    logoInput.addEventListener("input", () => {
      const v = logoInput.value.trim();
      state.logo = v;
      logoInvalid = logoError(v);
      setFieldError(logoField, logoInvalid);
      updateBar();
      renderPreview();
    });

    const bgField = field({ label: "Background CSS", control: input({ value: w.background, placeholder: "#ffffff or a CSS gradient", attrs: { spellcheck: "false", autocomplete: "off", maxlength: "240" } }), optional: true, hint: "Custom background for the widget surface (color or gradient). No url(), < > { } ; \\ and at most 240 characters." });
    const bgInput = bgField.querySelector<HTMLInputElement>("input")!;
    bgInput.addEventListener("input", () => {
      const v = bgInput.value.trim();
      state.background = v;
      bgInvalid = BG_BAD.test(v) || v.length > 240 ? "Use a color or gradient (no url()), without < > { } ; \\, up to 240 characters." : null;
      setFieldError(bgField, bgInvalid);
      updateBar();
      renderPreview();
    });

    const radiusField = field({ label: "Corner radius (0–24 px)", control: h("div", { class: "range-row" }, radiusRange, radiusNum, radiusVal) });
    const shapeCard = card({
      overline: "03 · Shape & type",
      title: "Surface details",
      sub: "Radii, fonts and optional logo or background overrides.",
      body: h("div", { class: "stack" }, radiusField, fontField, h("div", { class: "form-grid" }, logoField, bgField)),
    });

    replace(layoutHost, h("div", { class: "appearance-grid" }, h("div", { class: "appearance-controls" }, themeCard, paletteCard, shapeCard), buildPreviewColumn()));
    updateBar();
  }

  function buildPreviewColumn(): HTMLElement {
    canvasEl = h("div", { class: `preview-canvas preview-canvas--${canvas}`, dataset: { canvas } });
    mountEl = h("div", { class: "preview-mount", dataset: { previewMount: "true" } });
    placeholderEl = h("div", { class: "preview-placeholder", hidden: true });
    canvasEl.append(mountEl, placeholderEl);
    noteEl = h("span", { dataset: { previewNote: "true" } });

    const canvasSeg = segmented<string>({
      options: [
        { value: "paper", label: "Paper" },
        { value: "ink", label: "Ink" },
        { value: "checker", label: "Checker" },
      ],
      value: canvas,
      ariaLabel: "Preview canvas background",
      small: true,
      onChange: (v) => setCanvas(v === "ink" ? "ink" : v === "checker" ? "checker" : "paper"),
    });

    const previewCard = h(
      "section",
      { class: "card preview-panel" },
      h("div", { class: "preview-toolbar" }, h("div", { class: "preview-toolbar__title" }, h("span", { class: "live-dot", attrs: { "aria-hidden": "true" } }), h("span", { class: "overline", text: "Live preview" })), h("div", { attrs: { "aria-label": "Preview canvas" } }, canvasSeg.el)),
      canvasEl,
      h("div", { class: "preview-foot" }, h("span", {}, "sitekey ", h("code", { text: publicKey ? publicKey.slice(0, 14) + (publicKey.length > 14 ? "…" : "") : "—" }), " · action ", h("code", { text: "preview" })), noteEl),
    );

    const snippetCard = card({
      overline: "Embed snippet",
      title: "Add it to your page",
      sub: "Appearance is stored with the site, so the snippet stays the same when you change the theme.",
      body: codeBlock(embedLine(location.origin, publicKey || "pub_your_public_key"), { label: "HTML", copy: true, class: "code-card--wrap" }),
    });

    return h("aside", { class: "appearance-preview", attrs: { "aria-label": "Widget preview" } }, previewCard, snippetCard);
  }

  // ---- Load, save, discard ----------------------------------------------

  const load = async (): Promise<void> => {
    replace(layoutHost, loadingBlock("Loading appearance settings…"));
    try {
      const detail = await api.getSite(site.id);
      if (!ctx.isCurrent()) return;
      saved = clone(detail.config.widget);
      state = clone(saved);
      publicKey = detail.public_key || publicKey;
      loaded = true;
      scriptState = window.Verity && typeof window.Verity.render === "function" ? "ready" : "loading";
      renderControls();
      renderPreview();
    } catch (err) {
      if (!ctx.isCurrent()) return;
      replace(layoutHost, errorState(errorMessage(err), () => void load()));
    }
  };

  const save = async (): Promise<void> => {
    if (saving || !loaded) return;
    if (hasErrors()) {
      updateBar();
      toast("Fix the highlighted fields before saving.", "error");
      const firstBad = layoutHost.querySelector<HTMLElement>(".color-row--invalid .input, [aria-invalid='true']");
      firstBad?.focus();
      return;
    }
    if (!Number.isInteger(state.radius) || state.radius < 0 || state.radius > 24) {
      toast("Corner radius must be a whole number between 0 and 24.", "error");
      return;
    }
    saving = true;
    setBusy(saveBtn, true);
    setBusy(topSave, true);
    updateBar();
    try {
      await api.patchSite(site.id, { config: { widget: clone(state) } });
      saved = clone(state);
      saving = false;
      setBusy(saveBtn, false);
      setBusy(topSave, false);
      updateBar();
      toast("Appearance saved.", "success");
    } catch (err) {
      saving = false;
      setBusy(saveBtn, false);
      setBusy(topSave, false);
      updateBar();
      const msg = errorMessage(err);
      toast(msg, "error");
      // Put the server's validation message where the user is looking.
      const existing = page.querySelector<HTMLElement>(".appearance-server-error");
      const note = callout("danger", "Couldn’t save appearance", msg, "appearance-server-error");
      if (existing) existing.replaceWith(note);
      else layoutHost.before(note);
      note.scrollIntoView({ block: "nearest" });
    }
  };

  const discard = (): void => {
    if (!isDirty() || saving) return;
    state = clone(saved);
    renderControls();
    renderPreview();
    toast("Reverted to the saved appearance.", "info", { duration: 2200 });
  };

  const restoreDefaults = (): void => {
    state = clone(defaultWidgetConfig());
    renderControls();
    renderPreview();
    toast("Defaults restored in the editor — save to apply them.", "info", { duration: 3000 });
  };

  saveBtn.addEventListener("click", () => void save());
  topSave.addEventListener("click", () => void save());
  discardBtn.addEventListener("click", discard);
  restoreBtn.addEventListener("click", restoreDefaults);

  page.append(head, layoutHost, saveBar);
  void load();
}

