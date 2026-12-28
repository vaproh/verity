// Challenges: adaptive policy, provider settings and allowed origins/hostnames.
// PATCH sends only the edited sections (challenge, origins, hostnames).

import { api, errorMessage } from "../api";
import {
  ARITHMETIC_OPS,
  AUDIO_LANGUAGES,
  COGNITIVE_CHAINS,
  COGNITIVE_FAMILIES,
  IMAGE_CATEGORIES,
  INTERACTIVE_TYPES,
  TEXT_FONTS,
  clone,
  defaultChallengeConfig,
  validCognitiveFamilies,
  type ChallengeConfig,
} from "../data";
import { fmtNumber, parseHostnames, parseOrigins, parseIntStrict } from "../format";
import { store } from "../store";
import type { PageCtx } from "../types";
import {
  btn,
  callout,
  card,
  chips,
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
  textarea,
  toast,
  toggle,
  uid,
} from "../ui";
import { noSiteState } from "./shared";

interface ChallengeState {
  challenge: ChallengeConfig;
  originsText: string;
  hostnamesText: string;
}

interface GroupBlock {
  el: HTMLElement;
  setError(msg: string | null): void;
}

function groupBlock(opts: { label: string; control: HTMLElement; hint?: string }): GroupBlock {
  const errEl = h("p", { class: "field__error", hidden: true });
  const el = h("div", { class: "field" }, h("span", { class: "field__label", text: opts.label }), opts.control, opts.hint ? h("p", { class: "field__hint", text: opts.hint }) : null, errEl);
  return {
    el,
    setError(msg) {
      errEl.textContent = msg ?? "";
      errEl.hidden = !msg;
    },
  };
}

/** Slider + numeric input kept in sync. onChange receives NaN for blank/invalid text. */
function rangeNumber(opts: { label: string; min: number; max: number; value: number; onChange: (value: number) => void }): { el: HTMLElement } {
  const safe = Number.isFinite(opts.value) ? Math.min(opts.max, Math.max(opts.min, Math.round(opts.value))) : opts.min;
  const range = h("input", { class: "range", attrs: { type: "range", min: opts.min, max: opts.max, step: 1, value: safe, "aria-label": `${opts.label} slider` } });
  const num = input({ value: Number.isFinite(opts.value) ? String(opts.value) : "", inputmode: "numeric", class: "input--number", attrs: { "aria-label": `${opts.label} value` } });
  range.addEventListener("input", () => {
    const v = Number(range.value);
    num.value = String(v);
    opts.onChange(v);
  });
  num.addEventListener("input", () => {
    const v = parseIntStrict(num.value);
    if (!Number.isNaN(v) && v >= opts.min && v <= opts.max) range.value = String(v);
    opts.onChange(Number.isNaN(v) ? NaN : v);
  });
  return { el: h("div", { class: "range-row" }, range, num) };
}

const FORCE_CHALLENGES: { value: string; label: string }[] = [
  { value: "", label: "Off — follow the risk bands" },
  { value: "auto", label: "Any interactive challenge" },
  { value: "image", label: "Image selection" },
  { value: "text", label: "Text recognition" },
  { value: "arithmetic", label: "Arithmetic" },
  { value: "audio", label: "Audio" },
  { value: "cognitive", label: "Cognitive puzzle" },
  { value: "pow", label: "Proof of work" },
];

function optionLabel(type: string): string {
  switch (type) {
    case "arithmetic":
      return "Arithmetic";
    case "image":
      return "Image";
    case "text":
      return "Text";
    case "audio":
      return "Audio";
    case "cognitive":
      return "Cognitive puzzle";
    default:
      return type;
  }
}

export function mount(ctx: PageCtx): void {
  const page = h("div", { class: "page" });
  ctx.root.append(page);
  const site = store.selectedSite();
  const head = pageHead({
    overline: "Configure · Challenges",
    title: "Challenges",
    lede: site ? `Choose how ${site.name} challenges visitors, and where its public key may be used.` : "Choose how visitors are challenged and where the public key may be used.",
  });
  if (!site) {
    page.append(head, noSiteState(ctx.navigate, "challenge settings"));
    return;
  }

  const alertHost = h("div");
  const formHost = h("div", { class: "stack" });
  const statusDot = h("span", { class: "save-bar__dot" });
  const statusText = h("span", { text: "All changes saved" });
  const statusEl = h("div", { class: "save-bar__status save-bar__status--saved" }, statusDot, statusText);
  const discardBtn = btn("Discard", { variant: "ghost", icon: "refresh", disabled: true });
  const saveBtn = btn("Save changes", { variant: "primary", icon: "check", disabled: true });
  const saveBar = h("div", { class: "save-bar", attrs: { role: "region", "aria-label": "Save challenge settings" } }, statusEl, h("div", { class: "save-bar__actions" }, discardBtn, saveBtn));
  const topSave = btn("Save changes", { variant: "primary", disabled: true });
  ctx.setTopAction(topSave);

  let state: ChallengeState = { challenge: defaultChallengeConfig(), originsText: "", hostnamesText: "" };
  let saved: ChallengeState = clone(state);
  let availablePacks: string[] = [];
  let saving = false;
  let validationErrors: string[] = [];
  let serverError: string | null = null;
  let markErrors: (errs: string[]) => void = () => undefined;

  const originsParsed = () => parseOrigins(state.originsText);
  const hostnamesParsed = () => parseHostnames(state.hostnamesText);
  const isDirty = (): boolean => JSON.stringify(state) !== JSON.stringify(saved);

  const updateBar = (): void => {
    const dirty = isDirty();
    const blocked = saving || !dirty;
    saveBtn.disabled = blocked;
    topSave.disabled = blocked;
    discardBtn.disabled = blocked;
    if (saving) {
      statusEl.className = "save-bar__status";
      statusText.textContent = "Saving changes…";
    } else if (serverError) {
      statusEl.className = "save-bar__status save-bar__status--error";
      statusText.textContent = "Couldn’t save — see the message above";
    } else if (validationErrors.length > 0) {
      statusEl.className = "save-bar__status save-bar__status--error";
      statusText.textContent = validationErrors.length === 1 ? validationErrors[0]! : `Fix ${validationErrors.length} highlighted settings`;
    } else if (dirty) {
      statusEl.className = "save-bar__status save-bar__status--dirty";
      statusText.textContent = "Unsaved changes";
    } else {
      statusEl.className = "save-bar__status save-bar__status--saved";
      statusText.textContent = "All changes saved";
    }
  };

  const clearMessages = (): void => {
    validationErrors = [];
    serverError = null;
    alertHost.replaceChildren();
    markErrors([]);
  };

  const validate = (): string[] => {
    const errs: string[] = [];
    const c = state.challenge;
    const int = Number.isInteger;
    if (!FORCE_CHALLENGES.some((o) => o.value === (c.force_challenge ?? ""))) errs.push("Choose a valid always-required challenge.");
    if (c.force_challenge === "audio" && !c.audio_alternative) errs.push("Audio alternative must be enabled to always require the audio challenge.");
    if (c.interactive_order.length === 0) errs.push("Choose at least one interactive challenge.");
    if (c.strong_order.length === 0) errs.push("Choose at least one strong challenge.");
    if (c.arithmetic.operations.length === 0) errs.push("Choose at least one arithmetic operation.");
    if (!int(c.pow.difficulty) || c.pow.difficulty < 4 || c.pow.difficulty > 12) errs.push("Argon2id memory difficulty must be between 4 and 12.");
    if (c.image.categories.length === 0) errs.push("Choose at least one image category.");
    if (!int(c.image.max_attempts) || c.image.max_attempts < 1 || c.image.max_attempts > 10) errs.push("Image max attempts must be between 1 and 10.");
    if (!int(c.text.length) || c.text.length < 4 || c.text.length > 8) errs.push("Text length must be between 4 and 8.");
    if (!int(c.text.max_attempts) || c.text.max_attempts < 1 || c.text.max_attempts > 10) errs.push("Text max attempts must be between 1 and 10.");
    if (!int(c.audio.length) || c.audio.length < 4 || c.audio.length > 8) errs.push("Audio length must be between 4 and 8.");
    if (!int(c.audio.max_attempts) || c.audio.max_attempts < 1 || c.audio.max_attempts > 10) errs.push("Audio max attempts must be between 1 and 10.");
    if (!validCognitiveFamilies(c.cognitive.families)) errs.push("Choose valid cognitive puzzle families.");
    if (!int(c.cognitive.chain) || (c.cognitive.chain !== 1 && c.cognitive.chain !== 2)) errs.push("Cognitive chain must be 1 or 2.");
    if (!int(c.cognitive.max_attempts) || c.cognitive.max_attempts < 1 || c.cognitive.max_attempts > 5) errs.push("Cognitive max attempts must be between 1 and 5.");
    for (const e of originsParsed().errors) errs.push(e.message);
    for (const e of hostnamesParsed().errors) errs.push(e.message);
    return errs;
  };

  const renderForm = (): void => {
    const ch = state.challenge;
    const set = (fn: (c: ChallengeConfig) => void): void => {
      fn(state.challenge);
      clearMessages();
      updateBar();
    };

    // ---- Adaptive policy ----
    const passiveToggle = toggle({
      checked: ch.passive_approval,
      label: "Passive approval",
      description: "Visitors below the passive threshold receive a verification token without interacting. The score is computed server-side.",
      onChange: (v) => set((c) => (c.passive_approval = v)),
    });
    const audioAltToggle = toggle({
      checked: ch.audio_alternative,
      label: "Audio alternative",
      description: "Offer an audio digit challenge as an accessible alternative to visual challenges.",
      onChange: (v) => set((c) => (c.audio_alternative = v)),
    });
    const forceSelect = h("select", {
      class: "input select",
      id: uid("force-challenge"),
      on: {
        change: () => {
          set((c) => (c.force_challenge = forceSelect.value));
          setFieldError(forceField, null);
        },
      },
    });
    for (const o of FORCE_CHALLENGES) forceSelect.append(h("option", { text: o.label, attrs: { value: o.value } }));
    forceSelect.value = ch.force_challenge ?? "";
    const forceField = field({
      label: "Always require a challenge",
      control: forceSelect,
      hint: "Optional manual override. The risk score is still evaluated and logged, but instead of passive approval or the silent proof of work every visitor must complete this challenge. Requests in the block band are still blocked.",
    });
    const interactiveChips = chips({
      options: INTERACTIVE_TYPES.map((t) => ({ value: t as string, label: optionLabel(t) })),
      values: ch.interactive_order,
      ariaLabel: "Interactive challenge order",
      onChange: (values) => {
        set((c) => (c.interactive_order = values));
        interactiveGroup.setError(null);
      },
    });
    const interactiveGroup = groupBlock({ label: "Interactive challenge order", control: interactiveChips.el, hint: "One of the selected challenges is picked at random for visitors in the challenge band. Choose at least one." });
    const strongChips = chips({
      options: INTERACTIVE_TYPES.map((t) => ({ value: t as string, label: optionLabel(t) })),
      values: ch.strong_order,
      ariaLabel: "Strong verification order",
      onChange: (values) => {
        set((c) => (c.strong_order = values));
        strongGroup.setError(null);
      },
    });
    const strongGroup = groupBlock({ label: "Strong verification order", control: strongChips.el, hint: "One of the selected challenges is picked at random for visitors in the strong band. Choose at least one." });

    const policyCard = card({
      overline: "01 · Adaptive policy",
      title: "When to challenge",
      sub: "The risk score decides which band a visitor lands in; these settings decide what each band does.",
      body: h(
        "div",
        { class: "stack" },
        h("div", { class: "toggle-list" }, passiveToggle.el, audioAltToggle.el),
        h("hr", { class: "divider" }),
        forceField,
        h("hr", { class: "divider" }),
        h("div", { class: "form-grid" }, interactiveGroup.el, strongGroup.el),
      ),
    });

    // ---- Provider settings ----
    const powRange = rangeNumber({
      label: "Argon2id memory difficulty",
      min: 4,
      max: 12,
      value: ch.pow.difficulty,
      onChange: (v) => set((c) => (c.pow.difficulty = v)),
    });
    const powGroup = groupBlock({ label: "Memory cost · exponent (4–12)", control: powRange.el, hint: "Higher exponents make the memory-bound Argon2id proof take longer in the visitor’s Web Worker/WASM runtime. 8 is a good default." });

    const arithChips = chips({
      options: ARITHMETIC_OPS.map((o) => ({ value: o.value as string, label: o.label })),
      values: ch.arithmetic.operations,
      ariaLabel: "Arithmetic operations",
      onChange: (values) => {
        set((c) => (c.arithmetic.operations = values));
        arithOpsGroup.setError(null);
      },
    });
    const arithOpsGroup = groupBlock({ label: "Operations", control: arithChips.el, hint: "Choose at least one operation." });
    const arithDiff = segmented<string>({
      options: [
        { value: "easy", label: "Easy" },
        { value: "medium", label: "Medium" },
        { value: "hard", label: "Hard" },
      ],
      value: ch.arithmetic.difficulty,
      ariaLabel: "Arithmetic difficulty",
      onChange: (v) => set((c) => (c.arithmetic.difficulty = v)),
    });
    const arithDiffGroup = groupBlock({ label: "Difficulty", control: h("div", { class: "seg-flex" }, arithDiff.el) });
    const powBlock = h(
      "div",
      { class: "provider-block" },
      h("div", { class: "provider-block__head" }, h("h3", { class: "provider-block__title", text: "Proof of work" }), h("span", { class: "provider-block__tag", text: "Silent" })),
      h("p", { class: "provider-block__desc", text: "An Argon2id memory-bound proof of work solved in a Web Worker/WASM runtime for the monitor band. No interaction, just a short wait." }),
      powGroup.el,
    );
    const arithmeticBlock = h(
      "div",
      { class: "provider-block" },
      h("div", { class: "provider-block__head" }, h("h3", { class: "provider-block__title", text: "Arithmetic" }), h("span", { class: "provider-block__tag", text: "Keyboard" })),
      h("p", { class: "provider-block__desc", text: "Small sums rendered as text. Fast to solve and easy to make accessible." }),
      arithOpsGroup.el,
      arithDiffGroup.el,
    );

    const imageMode = h("select", { class: "input select", id: uid("img-mode"), on: { change: () => set((c) => (c.image.mode = imageMode.value)) } });
    for (const o of [
      { value: "mixed", label: "Mixed (all modes)" },
      { value: "select_category", label: "Select category" },
      { value: "odd_one_out", label: "Odd one out" },
      { value: "pairs", label: "Matching pairs" },
    ]) {
      imageMode.append(h("option", { text: o.label, attrs: { value: o.value } }));
    }
    imageMode.value = ch.image.mode;
    const imageModeField = field({ label: "Mode", control: imageMode });
    const imageGrid = segmented<string>({
      options: [
        { value: "4", label: "4 tiles" },
        { value: "6", label: "6 tiles" },
        { value: "9", label: "9 tiles" },
      ],
      value: String(ch.image.grid_size),
      ariaLabel: "Image grid size",
      onChange: (v) => set((c) => (c.image.grid_size = Number(v))),
    });
    const imageGridGroup = groupBlock({ label: "Grid size", control: h("div", { class: "seg-flex" }, imageGrid.el) });
    const imageAttempts = input({ value: String(ch.image.max_attempts), inputmode: "numeric", class: "input--number" });
    imageAttempts.addEventListener("input", () => set((c) => (c.image.max_attempts = parseIntStrict(imageAttempts.value))));
    const imageAttemptsField = field({ label: "Max attempts (1–10)", control: imageAttempts });
    const imageCats = chips({
      options: IMAGE_CATEGORIES.map((c) => ({ value: c as string, label: c.charAt(0).toUpperCase() + c.slice(1) })),
      values: ch.image.categories,
      ariaLabel: "Image categories",
      onChange: (values) => {
        set((c) => (c.image.categories = values));
        imageCatsGroup.setError(null);
      },
    });
    const imageCatsGroup = groupBlock({ label: "Categories", control: imageCats.el, hint: "Images are drawn from these built-in packs plus this site’s uploads. Choose at least one." });
    const packOptions = Array.from(new Set([...availablePacks, ...ch.image.packs])).sort().map((p) => ({ value: p, label: p }));
    const imagePacks = chips({
      options: packOptions,
      values: ch.image.packs,
      ariaLabel: "Image asset packs",
      onChange: (values) => set((c) => (c.image.packs = values)),
    });
    const imagePacksGroup = groupBlock({
      label: "Asset packs",
      control: imagePacks.el,
      hint: "Optional. Restrict image challenges to specific asset packs (built-in packs and packs uploaded to this site). Leave empty to use every available pack and upload.",
    });
    const imageBlock = h(
      "div",
      { class: "provider-block provider-block--wide" },
      h("div", { class: "provider-block__head" }, h("h3", { class: "provider-block__title", text: "Image" }), h("span", { class: "provider-block__tag", text: "Visual" })),
      h("p", { class: "provider-block__desc", text: "Tile selection over original vector illustrations, plus any images you upload for this site." }),
      h("div", { class: "field-row field-row--3" }, imageModeField, imageGridGroup.el, imageAttemptsField),
      imageCatsGroup.el,
      imagePacksGroup.el,
    );

    const textLength = rangeNumber({ label: "Text length", min: 4, max: 8, value: ch.text.length, onChange: (v) => set((c) => (c.text.length = v)) });
    const textLengthField = groupBlock({ label: "Code length (4–8)", control: textLength.el });
    const textAttempts = input({ value: String(ch.text.max_attempts), inputmode: "numeric", class: "input--number" });
    textAttempts.addEventListener("input", () => set((c) => (c.text.max_attempts = parseIntStrict(textAttempts.value))));
    const textAttemptsField = field({ label: "Max attempts (1–10)", control: textAttempts });
    const textFont = h("select", { class: "input select", id: uid("txt-font"), on: { change: () => set((c) => (c.text.font = textFont.value)) } });
    for (const f of TEXT_FONTS) textFont.append(h("option", { text: f.label, attrs: { value: f.value } }));
    textFont.value = ch.text.font;
    const textFontField = field({ label: "Font", control: textFont });
    const textBg = segmented<string>({
      options: [
        { value: "light", label: "Light" },
        { value: "dark", label: "Dark" },
        { value: "random", label: "Random" },
      ],
      value: ch.text.background,
      ariaLabel: "Text background",
      onChange: (v) => set((c) => (c.text.background = v)),
    });
    const textBgGroup = groupBlock({ label: "Background", control: h("div", { class: "seg-flex" }, textBg.el) });
    const textBlock = h(
      "div",
      { class: "provider-block" },
      h("div", { class: "provider-block__head" }, h("h3", { class: "provider-block__title", text: "Text recognition" }), h("span", { class: "provider-block__tag", text: "Typed" })),
      h("p", { class: "provider-block__desc", text: "Distorted character codes rendered as PNG on the server. The answer never reaches the page." }),
      h("div", { class: "field-row" }, textLengthField.el, textAttemptsField),
      h("div", { class: "field-row" }, textFontField, textBgGroup.el),
    );

    const audioLang = h("select", { class: "input select", id: uid("aud-lang"), on: { change: () => set((c) => (c.audio.language = audioLang.value)) } });
    for (const l of AUDIO_LANGUAGES) audioLang.append(h("option", { text: l.label, attrs: { value: l.value } }));
    audioLang.value = ch.audio.language;
    const audioLangField = field({ label: "Language", control: audioLang });
    const audioLength = rangeNumber({ label: "Audio length", min: 4, max: 8, value: ch.audio.length, onChange: (v) => set((c) => (c.audio.length = v)) });
    const audioLengthField = groupBlock({ label: "Digit count (4–8)", control: audioLength.el });
    const audioAttempts = input({ value: String(ch.audio.max_attempts), inputmode: "numeric", class: "input--number" });
    audioAttempts.addEventListener("input", () => set((c) => (c.audio.max_attempts = parseIntStrict(audioAttempts.value))));
    const audioAttemptsField = field({ label: "Max attempts (1–10)", control: audioAttempts });
    const audioBlock = h(
      "div",
      { class: "provider-block" },
      h("div", { class: "provider-block__head" }, h("h3", { class: "provider-block__title", text: "Audio" }), h("span", { class: "provider-block__tag", text: "Accessible" })),
      h("p", { class: "provider-block__desc", text: "Spoken digit sequences for low-vision and audio-first visitors. A usability fallback, not a high-security challenge." }),
      audioLangField,
      h("div", { class: "field-row" }, audioLengthField.el, audioAttemptsField),
    );

    const cognitiveFamilies = chips({
      options: COGNITIVE_FAMILIES.map((f) => ({ value: f.value as string, label: f.label, description: f.description })),
      values: ch.cognitive.families,
      ariaLabel: "Cognitive puzzle families",
      class: "chips--grid",
      onChange: (values) => {
        set((c) => (c.cognitive.families = values));
        cognitiveFamiliesGroup.setError(null);
      },
    });
    const cognitiveFamiliesGroup = groupBlock({
      label: "Puzzle families",
      control: cognitiveFamilies.el,
      hint: "Choose one or more families, or leave empty to use all eight.",
    });
    const cognitiveChain = segmented<string>({
      options: COGNITIVE_CHAINS.map((c) => ({ value: String(c.value), label: c.label })),
      value: String(ch.cognitive.chain),
      ariaLabel: "Cognitive puzzle chain",
      onChange: (v) => set((c) => (c.cognitive.chain = v === "2" ? 2 : 1)),
    });
    const cognitiveChainGroup = groupBlock({
      label: "Chain",
      control: h("div", { class: "seg-flex" }, cognitiveChain.el),
      hint: "Single puzzle asks one question; a two-puzzle chain asks two consecutive puzzles in one challenge.",
    });
    const cognitiveAttempts = input({ value: String(ch.cognitive.max_attempts), inputmode: "numeric", class: "input--number" });
    cognitiveAttempts.addEventListener("input", () => set((c) => (c.cognitive.max_attempts = parseIntStrict(cognitiveAttempts.value))));
    const cognitiveAttemptsField = field({ label: "Max attempts (1–5)", control: cognitiveAttempts });
    const cognitiveBlock = h(
      "div",
      { class: "provider-block provider-block--wide" },
      h("div", { class: "provider-block__head" }, h("h3", { class: "provider-block__title", text: "Cognitive puzzles" }), h("span", { class: "provider-block__tag", text: "Visual" })),
      h("p", { class: "provider-block__desc", text: "Procedural visual puzzles designed to resist vision agents: hidden object count, trace the line, match rotation, order by size, count the shapes, complete the pattern, slide to fit and sequence recall." }),
      cognitiveFamiliesGroup.el,
      h("div", { class: "field-row" }, cognitiveChainGroup.el, cognitiveAttemptsField),
    );

    const providersCard = card({
      overline: "02 · Provider settings",
      title: "How each challenge behaves",
      sub: "Settings apply whenever the provider is used by an order above. Proof of work runs silently for the monitor band.",
      body: h("div", { class: "provider-grid" }, powBlock, arithmeticBlock, imageBlock, textBlock, audioBlock, cognitiveBlock),
    });

    // ---- Site permissions ----
    const originsErrors = h("div", { class: "stack-sm" });
    const hostnamesErrors = h("div", { class: "stack-sm" });
    const originsCount = h("span", { class: "small muted" });
    const originsInput = textarea({ value: state.originsText, rows: 4, mono: true, placeholder: "https://app.example.com\nhttps://www.example.com", attrs: { spellcheck: "false", autocapitalize: "none" } });
    const originsField = field({
      label: "Allowed origins",
      control: originsInput,
      hint: "One origin per line, for example https://app.example.com. Empty allows any origin for this public key. Requests without an Origin header are not affected.",
    });
    const hostnamesInput = textarea({ value: state.hostnamesText, rows: 2, mono: true, placeholder: "app.example.com", attrs: { spellcheck: "false", autocapitalize: "none" } });
    const hostnamesField = field({
      label: "Extra hostnames",
      control: hostnamesInput,
      optional: true,
      hint: "Accepted when the Origin header is absent — for example server-rendered forms or embedded webviews. One hostname per line.",
    });
    const renderLineErrors = (): void => {
      const po = originsParsed();
      const ph = hostnamesParsed();
      replace(originsErrors, po.errors.map((e) => h("div", { class: "inline-error", text: e.message })));
      setFieldError(originsField, po.errors.length ? `${po.errors.length} invalid ${po.errors.length === 1 ? "origin" : "origins"}` : null);
      replace(hostnamesErrors, ph.errors.map((e) => h("div", { class: "inline-error", text: e.message })));
      setFieldError(hostnamesField, ph.errors.length ? `${ph.errors.length} invalid ${ph.errors.length === 1 ? "hostname" : "hostnames"}` : null);
      const n = po.values.length;
      originsCount.textContent = n === 0 ? "Any origin is allowed for this public key" : `${fmtNumber(n)} ${n === 1 ? "origin" : "origins"} allowed`;
    };
    originsInput.addEventListener("input", () => {
      state.originsText = originsInput.value;
      clearMessages();
      renderLineErrors();
      updateBar();
    });
    hostnamesInput.addEventListener("input", () => {
      state.hostnamesText = hostnamesInput.value;
      clearMessages();
      renderLineErrors();
      updateBar();
    });
    renderLineErrors();

    const permissionsCard = card({
      overline: "03 · Site permissions",
      title: "Where this key may be used",
      sub: "Restrict which pages can create challenges with this site’s public key. Server-to-server requests are not affected by origins.",
      body: h("div", { class: "stack" }, originsField, originsErrors, originsCount, hostnamesField, hostnamesErrors),
    });

    markErrors = (errs: string[]): void => {
      const has = (needle: string): string | null => errs.find((e) => e.includes(needle)) ?? null;
      setFieldError(forceField, has("always-required") ?? has("always require"));
      interactiveGroup.setError(has("interactive challenge"));
      strongGroup.setError(has("strong challenge"));
      arithOpsGroup.setError(has("arithmetic operation"));
      powGroup.setError(has("Proof of work"));
      imageCatsGroup.setError(has("image categor"));
      setFieldError(imageAttemptsField, has("Image max attempts"));
      textLengthField.setError(has("Text length"));
      setFieldError(textAttemptsField, has("Text max attempts"));
      audioLengthField.setError(has("Audio length"));
      setFieldError(audioAttemptsField, has("Audio max attempts"));
      cognitiveFamiliesGroup.setError(has("cognitive puzzle families"));
      cognitiveChainGroup.setError(has("Cognitive chain"));
      setFieldError(cognitiveAttemptsField, has("Cognitive max attempts"));
      if (errs.length > 0) renderLineErrors();
    };

    replace(formHost, policyCard, providersCard, permissionsCard);
  };

  const showAlert = (kind: "danger" | "warn", title: string, lines: string[]): void => {
    const body = lines.length === 1 ? lines[0]! : h("ul", { style: { margin: "0", paddingLeft: "18px" } }, lines.map((l) => h("li", { text: l })));
    replace(alertHost, callout(kind, title, body));
    alertHost.scrollIntoView({ block: "nearest" });
  };

  const save = async (): Promise<void> => {
    if (saving) return;
    const errs = validate();
    validationErrors = errs;
    serverError = null;
    if (errs.length > 0) {
      alertHost.replaceChildren();
      showAlert("warn", "Some settings need attention", errs);
      // Re-render marks: markErrors needs fresh group references, so render then mark.
      renderForm();
      markErrors(errs);
      updateBar();
      return;
    }
    const cs = store.selectedSite();
    if (!cs) return;
    saving = true;
    setBusy(saveBtn, true);
    setBusy(topSave, true);
    updateBar();
    const po = originsParsed();
    const ph = hostnamesParsed();
    try {
      await api.patchSite(cs.id, {
        config: {
          challenge: clone(state.challenge),
          origins: po.values,
          hostnames: ph.values,
        },
      });
      try {
        const detail = await api.getSite(cs.id);
        availablePacks = detail.packs || [];
        state = { challenge: clone(detail.config.challenge), originsText: detail.config.origins.join("\n"), hostnamesText: detail.config.hostnames.join("\n") };
      } catch {
        state = { challenge: clone(state.challenge), originsText: po.values.join("\n"), hostnamesText: ph.values.join("\n") };
      }
      saved = clone(state);
      validationErrors = [];
      saving = false;
      setBusy(saveBtn, false);
      setBusy(topSave, false);
      if (ctx.isCurrent()) {
        alertHost.replaceChildren();
        renderForm();
        updateBar();
        toast("Challenge settings saved.", "success");
      }
    } catch (err) {
      saving = false;
      setBusy(saveBtn, false);
      setBusy(topSave, false);
      const msg = errorMessage(err);
      serverError = msg;
      if (ctx.isCurrent()) {
        showAlert("danger", "Couldn’t save changes", [msg]);
        updateBar();
      }
      toast(msg, "error");
    }
  };

  const discard = (): void => {
    if (!isDirty() || saving) return;
    state = clone(saved);
    clearMessages();
    renderForm();
    updateBar();
    toast("Changes discarded.", "info", { duration: 2200 });
  };

  saveBtn.addEventListener("click", () => void save());
  topSave.addEventListener("click", () => void save());
  discardBtn.addEventListener("click", discard);

  const load = async (): Promise<void> => {
    replace(formHost, loadingBlock("Loading challenge settings…"));
    try {
      const detail = await api.getSite(site.id);
      if (!ctx.isCurrent()) return;
      availablePacks = detail.packs || [];
      state = { challenge: clone(detail.config.challenge), originsText: detail.config.origins.join("\n"), hostnamesText: detail.config.hostnames.join("\n") };
      saved = clone(state);
      validationErrors = [];
      serverError = null;
      alertHost.replaceChildren();
      renderForm();
      updateBar();
    } catch (err) {
      if (!ctx.isCurrent()) return;
      replace(formHost, errorState(errorMessage(err), () => void load()));
    }
  };

  page.append(head, alertHost, formHost, saveBar);
  void load();
}
