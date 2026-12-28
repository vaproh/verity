// DOM helpers and UI primitives: element builder, icons, modals, toasts,
// copy, accessible form controls, tabs, notices and states.

import { icon, type IconName } from "./icons";

// ---------------------------------------------------------------------------
// Element builder
// ---------------------------------------------------------------------------

export type Child = Node | string | number | null | undefined | false | Child[];

type EventHandlers = Partial<{ [K in keyof HTMLElementEventMap]: (ev: HTMLElementEventMap[K]) => void }>;

export interface Props {
  class?: string;
  id?: string;
  text?: string;
  title?: string;
  hidden?: boolean;
  attrs?: Record<string, string | number | boolean | null | undefined>;
  dataset?: Record<string, string | number | boolean | undefined>;
  style?: Record<string, string>;
  on?: EventHandlers;
}

export function append(el: Element, children: Child[]): void {
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    if (Array.isArray(c)) append(el, c);
    else if (c instanceof Node) el.appendChild(c);
    else el.appendChild(document.createTextNode(String(c)));
  }
}

export function h<K extends keyof HTMLElementTagNameMap>(tag: K, props?: Props | null, ...children: Child[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (props) {
    if (props.class) el.className = props.class;
    if (props.id) el.id = props.id;
    if (props.text !== undefined) el.textContent = props.text;
    if (props.title !== undefined) el.title = props.title;
    if (props.hidden) el.hidden = true;
    if (props.attrs) {
      for (const [k, v] of Object.entries(props.attrs)) {
        if (v === null || v === undefined || v === false) continue;
        el.setAttribute(k, v === true ? "" : String(v));
      }
    }
    if (props.dataset) {
      for (const [k, v] of Object.entries(props.dataset)) if (v !== undefined) el.dataset[k] = String(v);
    }
    if (props.style) {
      for (const [k, v] of Object.entries(props.style)) {
        // Accept camelCase keys (marginTop) as well as CSS custom properties (--x).
        const prop = k.startsWith("--") ? k : k.replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`);
        el.style.setProperty(prop, v);
      }
    }
    if (props.on) {
      for (const [k, fn] of Object.entries(props.on)) {
        if (fn) el.addEventListener(k, fn as EventListener);
      }
    }
  }
  append(el, children);
  return el;
}

export function clear(el: Element): void {
  while (el.firstChild) el.removeChild(el.firstChild);
}

export function replace(el: Element, ...children: Child[]): void {
  clear(el);
  append(el, children);
}

let uidCounter = 0;
export function uid(prefix = "v"): string {
  uidCounter += 1;
  return `${prefix}-${uidCounter}`;
}

// ---------------------------------------------------------------------------
// Small display primitives
// ---------------------------------------------------------------------------

export function pill(text: string, tone: "neutral" | "accent" | "ok" | "teal" | "warn" | "danger" = "neutral", dot = false): HTMLSpanElement {
  return h("span", { class: `pill pill--${tone}` }, dot ? h("span", { class: "pill__dot" }) : null, text);
}

export function overline(text: string): HTMLElement {
  return h("div", { class: "overline", text });
}

export interface ButtonOpts {
  variant?: "primary" | "secondary" | "ghost" | "danger" | "quiet-danger";
  size?: "sm" | "md";
  icon?: IconName;
  iconRight?: IconName;
  onClick?: (ev: MouseEvent) => void;
  type?: "button" | "submit";
  disabled?: boolean;
  title?: string;
  class?: string;
  attrs?: Record<string, string>;
  id?: string;
}

export function btn(label: Child, opts: ButtonOpts = {}): HTMLButtonElement {
  const cls = ["btn", `btn-${opts.variant ?? "secondary"}`, opts.size === "sm" ? "btn-sm" : "", opts.class ?? ""].filter(Boolean).join(" ");
  return h(
    "button",
    {
      class: cls,
      id: opts.id,
      title: opts.title,
      attrs: { type: opts.type ?? "button", disabled: opts.disabled || undefined, ...(opts.attrs ?? {}) },
      on: opts.onClick ? { click: opts.onClick } : undefined,
    },
    opts.icon ? icon(opts.icon, 16) : null,
    label,
    opts.iconRight ? icon(opts.iconRight, 16) : null,
  );
}

export function iconBtn(name: IconName, label: string, onClick: (ev: MouseEvent) => void, opts: { class?: string; title?: string; disabled?: boolean } = {}): HTMLButtonElement {
  return h(
    "button",
    {
      class: `icon-btn ${opts.class ?? ""}`.trim(),
      title: opts.title ?? label,
      attrs: { type: "button", "aria-label": label, disabled: opts.disabled || undefined },
      on: { click: onClick },
    },
    icon(name, 18),
  );
}

/** Toggle a button's busy state (disables it and shows an inline spinner). */
export function setBusy(b: HTMLButtonElement, busy: boolean): void {
  b.classList.toggle("is-busy", busy);
  b.disabled = busy;
  b.setAttribute("aria-busy", busy ? "true" : "false");
}

export function callout(tone: "info" | "warn" | "danger" | "ok", title?: string, body?: Child, extraClass = ""): HTMLElement {
  const ico: IconName = tone === "warn" || tone === "danger" ? "alert" : tone === "ok" ? "check" : "info";
  return h(
    "div",
    { class: `callout callout--${tone} ${extraClass}`.trim(), attrs: { role: tone === "danger" ? "alert" : "status" } },
    h("span", { class: "callout__icon" }, icon(ico, 17)),
    h("div", { class: "callout__body" }, title ? h("div", { class: "callout__title", text: title }) : null, body ? h("div", { class: "callout__text" }, body) : null),
  );
}

export function spinner(label = "Loading"): HTMLElement {
  return h("span", { class: "spinner", attrs: { role: "status", "aria-label": label } });
}

/**
 * Animate a numeric text element up to `target`. Respects prefers-reduced-motion
 * and the console motion preference via <html data-animations="off">.
 */
export function countUp(el: HTMLElement, target: number, format: (n: number) => string, duration = 700): void {
  const final = format(target);
  el.dataset.countTarget = String(target);
  if (!Number.isFinite(target) || document.documentElement.dataset.animations === "off" || typeof requestAnimationFrame !== "function") {
    el.textContent = final;
    return;
  }
  const start = performance.now();
  const tick = (now: number): void => {
    const progress = Math.min(1, (now - start) / duration);
    const eased = 1 - (1 - progress) ** 3;
    el.textContent = progress >= 1 ? final : format(target * eased);
    if (progress < 1 && el.isConnected) requestAnimationFrame(tick);
    else if (el.isConnected) el.textContent = final;
  };
  el.textContent = format(0);
  requestAnimationFrame(tick);
}

/** Animated numeric span helper for KPI tiles. */
export function countNumber(value: number, format: (n: number) => string, cls = ""): HTMLSpanElement {
  const el = h("span", { class: `count-num ${cls}`.trim() });
  countUp(el, value, format);
  return el;
}

export function loadingBlock(label = "Loading…"): HTMLElement {
  return h("div", { class: "loading-block", attrs: { role: "status" } }, spinner(label), h("span", { text: label }));
}

export function emptyState(opts: { icon: IconName; title: string; body: Child; action?: Child; class?: string }): HTMLElement {
  return h(
    "div",
    { class: `empty ${opts.class ?? ""}`.trim() },
    h("div", { class: "empty__icon" }, icon(opts.icon, 22)),
    h("h3", { class: "empty__title", text: opts.title }),
    h("div", { class: "empty__body" }, opts.body),
    opts.action ? h("div", { class: "empty__action" }, opts.action) : null,
  );
}

export function errorState(message: string, onRetry: () => void): HTMLElement {
  return h(
    "div",
    { class: "error-state", attrs: { role: "alert" } },
    h("div", { class: "error-state__icon" }, icon("alert", 20)),
    h("h3", { text: "Couldn’t load this page" }),
    h("p", { text: message }),
    btn("Try again", { variant: "secondary", icon: "refresh", onClick: onRetry }),
  );
}

export function pageHead(opts: { overline: string; title: string; lede?: Child; actions?: Child }): HTMLElement {
  return h(
    "header",
    { class: "page-head" },
    h(
      "div",
      { class: "page-head__main" },
      overline(opts.overline),
      h("h1", { class: "page-title", attrs: { tabindex: "-1" }, text: opts.title }),
      opts.lede ? h("p", { class: "lede" }, opts.lede) : null,
    ),
    opts.actions ? h("div", { class: "page-head__actions" }, opts.actions) : null,
  );
}

export interface CardOpts {
  title?: string;
  sub?: Child;
  actions?: Child;
  body?: Child;
  icon?: IconName;
  class?: string;
  id?: string;
  flush?: boolean;
  overline?: string;
}

export function card(opts: CardOpts): HTMLElement {
  const hasHead = Boolean(opts.title || opts.sub || opts.actions || opts.overline);
  return h(
    "section",
    { class: `card ${opts.flush ? "card--flush" : ""} ${opts.class ?? ""}`.trim(), id: opts.id },
    hasHead
      ? h(
          "header",
          { class: "card-head" },
          h(
            "div",
            { class: "card-head__main" },
            opts.overline ? h("div", { class: "overline", text: opts.overline }) : null,
            opts.title ? h("h2", { class: "card-title" }, opts.icon ? icon(opts.icon, 18) : null, h("span", { text: opts.title })) : null,
            opts.sub ? h("div", { class: "card-sub" }, opts.sub) : null,
          ),
          opts.actions ? h("div", { class: "card-head__actions" }, opts.actions) : null,
        )
      : null,
    opts.body !== undefined ? h("div", { class: "card-body" }, opts.body) : null,
  );
}

// ---------------------------------------------------------------------------
// Form primitives
// ---------------------------------------------------------------------------

export interface InputOpts {
  id?: string;
  type?: string;
  value?: string;
  placeholder?: string;
  name?: string;
  autocomplete?: string;
  mono?: boolean;
  required?: boolean;
  min?: number;
  max?: number;
  step?: number | string;
  disabled?: boolean;
  readonly?: boolean;
  inputmode?: "text" | "numeric" | "decimal" | "email" | "url" | "search";
  onInput?: (ev: Event) => void;
  onChange?: (ev: Event) => void;
  onBlur?: (ev: FocusEvent) => void;
  onKeyDown?: (ev: KeyboardEvent) => void;
  attrs?: Record<string, string | number | boolean | null | undefined>;
  class?: string;
}

export function input(opts: InputOpts = {}): HTMLInputElement {
  const el = h("input", {
    class: `input ${opts.mono ? "mono" : ""} ${opts.class ?? ""}`.trim(),
    id: opts.id,
    attrs: {
      type: opts.type ?? "text",
      name: opts.name,
      placeholder: opts.placeholder,
      autocomplete: opts.autocomplete,
      required: opts.required || undefined,
      min: opts.min,
      max: opts.max,
      step: opts.step,
      disabled: opts.disabled || undefined,
      readonly: opts.readonly || undefined,
      inputmode: opts.inputmode,
      spellcheck: "false",
      ...(opts.attrs ?? {}),
    },
    on: { input: opts.onInput, change: opts.onChange, blur: opts.onBlur, keydown: opts.onKeyDown },
  });
  if (opts.value !== undefined) el.value = opts.value;
  return el;
}

export function textarea(opts: { id?: string; value?: string; placeholder?: string; rows?: number; mono?: boolean; onInput?: (ev: Event) => void; attrs?: Record<string, string | number | boolean | null | undefined>; class?: string } = {}): HTMLTextAreaElement {
  const el = h("textarea", {
    class: `input textarea ${opts.mono ? "mono" : ""} ${opts.class ?? ""}`.trim(),
    id: opts.id,
    attrs: { rows: opts.rows ?? 3, placeholder: opts.placeholder, spellcheck: "false", ...(opts.attrs ?? {}) },
    on: { input: opts.onInput },
  });
  if (opts.value !== undefined) el.value = opts.value;
  return el;
}

export function selectBox(opts: { id?: string; value?: string; options: { value: string; label: string }[]; onChange?: (ev: Event) => void; disabled?: boolean; attrs?: Record<string, string | number | boolean | null | undefined>; class?: string }): HTMLSelectElement {
  const el = h("select", {
    class: `input select ${opts.class ?? ""}`.trim(),
    id: opts.id,
    attrs: { disabled: opts.disabled || undefined, ...(opts.attrs ?? {}) },
    on: { change: opts.onChange },
  });
  for (const o of opts.options) el.append(h("option", { text: o.label, attrs: { value: o.value } }));
  if (opts.value !== undefined) el.value = opts.value;
  return el;
}

export interface FieldOpts {
  label: string;
  control: HTMLElement;
  hint?: Child;
  optional?: boolean;
  class?: string;
}

/** Labelled field wrapper with hint + error slots. Use setFieldError() to update. */
export function field(opts: FieldOpts): HTMLElement {
  const control = opts.control;
  if (!control.id) control.id = uid("f");
  const hintId = opts.hint ? `${control.id}-hint` : "";
  const errId = `${control.id}-error`;
  const describedBy = [hintId, errId].filter(Boolean).join(" ");
  control.setAttribute("aria-describedby", describedBy);
  return h(
    "div",
    { class: `field ${opts.class ?? ""}`.trim(), dataset: { field: "true" } },
    h("label", { class: "field__label", attrs: { for: control.id } }, opts.label, opts.optional ? h("span", { class: "field__opt", text: "Optional" }) : null),
    control,
    opts.hint ? h("p", { class: "field__hint", id: hintId }, opts.hint) : null,
    h("p", { class: "field__error", id: errId, hidden: true }),
  );
}

export function setFieldError(fieldEl: HTMLElement, message: string | null): void {
  const err = fieldEl.querySelector<HTMLElement>(".field__error");
  const control = fieldEl.querySelector<HTMLElement>("input, textarea, select");
  if (err) {
    err.textContent = message ?? "";
    err.hidden = !message;
  }
  if (control) {
    if (message) control.setAttribute("aria-invalid", "true");
    else control.removeAttribute("aria-invalid");
  }
}

// ---------------------------------------------------------------------------
// Toggle switch
// ---------------------------------------------------------------------------

export interface ToggleOpts {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label?: string;
  description?: string;
  disabled?: boolean;
  ariaLabel?: string;
  id?: string;
}

export interface ToggleHandle {
  el: HTMLElement;
  set(checked: boolean): void;
  isChecked(): boolean;
  control: HTMLButtonElement;
}

export function toggle(opts: ToggleOpts): ToggleHandle {
  let checked = opts.checked;
  const labelId = uid("tl");
  const descId = opts.description ? uid("td") : "";
  const control = h("button", {
    class: "switch",
    attrs: {
      type: "button",
      role: "switch",
      "aria-checked": String(checked),
      "aria-label": opts.label ? undefined : opts.ariaLabel ?? "Toggle",
      "aria-labelledby": opts.label ? labelId : undefined,
      "aria-describedby": descId || undefined,
      disabled: opts.disabled || undefined,
      id: opts.id,
    },
  });
  control.append(h("span", { class: "switch__knob" }));
  const set = (v: boolean): void => {
    checked = v;
    control.setAttribute("aria-checked", String(v));
    control.classList.toggle("is-on", v);
  };
  control.addEventListener("click", () => {
    if (opts.disabled) return;
    set(!checked);
    opts.onChange(checked);
  });
  set(checked);
  if (!opts.label) return { el: control, set, isChecked: () => checked, control };

  const text = h("div", { class: "toggle-text" }, h("div", { class: "toggle-label", id: labelId, text: opts.label }), opts.description ? h("div", { class: "toggle-desc", id: descId, text: opts.description }) : null);
  text.addEventListener("click", () => control.click());
  const el = h("div", { class: "toggle-row" }, text, control);
  return { el, set, isChecked: () => checked, control };
}

// ---------------------------------------------------------------------------
// Segmented control (native radios, arrow-key navigable)
// ---------------------------------------------------------------------------

export interface SegmentedOpts<T extends string> {
  options: { value: T; label: string; disabled?: boolean }[];
  value: T;
  onChange: (value: T) => void;
  ariaLabel: string;
  small?: boolean;
}

export interface SegmentedHandle<T extends string> {
  el: HTMLElement;
  set(value: T): void;
  value(): T;
}

export function segmented<T extends string>(opts: SegmentedOpts<T>): SegmentedHandle<T> {
  let current = opts.value;
  const name = uid("seg");
  const radios: HTMLInputElement[] = [];
  const root = h("div", { class: `segmented ${opts.small ? "segmented--sm" : ""}`.trim(), attrs: { role: "radiogroup", "aria-label": opts.ariaLabel } });
  for (const o of opts.options) {
    const r = h("input", { attrs: { type: "radio", name, value: o.value, disabled: o.disabled || undefined }, class: "sr-only" });
    r.checked = o.value === current;
    r.addEventListener("change", () => {
      if (!r.checked) return;
      current = o.value;
      opts.onChange(current);
    });
    radios.push(r);
    root.append(h("label", { class: "segmented__opt" }, r, h("span", { text: o.label })));
  }
  const set = (v: T): void => {
    current = v;
    for (const r of radios) r.checked = r.value === v;
  };
  return { el: root, set, value: () => current };
}

// ---------------------------------------------------------------------------
// Multi-select chips (checkbox pills)
// ---------------------------------------------------------------------------

export interface ChipsOpts<T extends string> {
  options: { value: T; label: string; description?: string }[];
  values: T[];
  onChange: (values: T[]) => void;
  ariaLabel: string;
  class?: string;
}

export interface ChipsHandle<T extends string> {
  el: HTMLElement;
  set(values: T[]): void;
  values(): T[];
}

export function chips<T extends string>(opts: ChipsOpts<T>): ChipsHandle<T> {
  const selected = new Set<string>(opts.values);
  const boxes: { value: T; input: HTMLInputElement }[] = [];
  const root = h("div", { class: opts.class ? `chips ${opts.class}` : "chips", attrs: { role: "group", "aria-label": opts.ariaLabel } });
  const emit = (): void => {
    opts.onChange(boxes.filter((b) => b.input.checked).map((b) => b.value));
  };
  for (const o of opts.options) {
    const cb = h("input", { class: "sr-only", attrs: { type: "checkbox", value: o.value } });
    cb.checked = selected.has(o.value);
    cb.addEventListener("change", emit);
    boxes.push({ value: o.value, input: cb });
    const text = o.description
      ? h("span", { class: "chip__stack" }, h("span", { class: "chip__label", text: o.label }), h("span", { class: "chip__desc", text: o.description }))
      : h("span", { text: o.label });
    root.append(h("label", { class: "chip" }, cb, h("span", { class: "chip__inner" }, icon("check", 13, "chip__check"), text)));
  }
  const set = (values: T[]): void => {
    const next = new Set<string>(values);
    for (const b of boxes) b.input.checked = next.has(b.value);
  };
  return { el: root, set, values: () => boxes.filter((b) => b.input.checked).map((b) => b.value) };
}

// ---------------------------------------------------------------------------
// Tabs
// ---------------------------------------------------------------------------

export interface TabsOpts {
  tabs: { id: string; label: string }[];
  active: string;
  onChange: (id: string) => void;
  ariaLabel: string;
  class?: string;
}

export interface TabsHandle {
  el: HTMLElement;
  setActive(id: string): void;
  tabId(id: string): string;
  panelId(id: string): string;
}

export function tabs(opts: TabsOpts): TabsHandle {
  const prefix = uid("tabs");
  let active = opts.active;
  const buttons: HTMLButtonElement[] = [];
  const root = h("div", { class: `tabs ${opts.class ?? ""}`.trim(), attrs: { role: "tablist", "aria-label": opts.ariaLabel } });
  const select = (id: string, focus = false): void => {
    active = id;
    for (const b of buttons) {
      const on = b.dataset.tab === id;
      b.setAttribute("aria-selected", on ? "true" : "false");
      b.tabIndex = on ? 0 : -1;
      if (on && focus) b.focus();
    }
    opts.onChange(id);
  };
  opts.tabs.forEach((t, i) => {
    const b = h("button", { class: "tab", attrs: { type: "button", role: "tab", id: `${prefix}-tab-${t.id}`, "aria-controls": `${prefix}-panel-${t.id}` }, dataset: { tab: t.id } }, t.label);
    b.addEventListener("click", () => select(t.id));
    b.addEventListener("keydown", (ev) => {
      let next = -1;
      if (ev.key === "ArrowRight") next = (i + 1) % opts.tabs.length;
      else if (ev.key === "ArrowLeft") next = (i - 1 + opts.tabs.length) % opts.tabs.length;
      else if (ev.key === "Home") next = 0;
      else if (ev.key === "End") next = opts.tabs.length - 1;
      if (next >= 0) {
        ev.preventDefault();
        select(opts.tabs[next]!.id, true);
      }
    });
    buttons.push(b);
    root.append(b);
  });
  const setActive = (id: string): void => {
    active = id;
    for (const b of buttons) {
      const on = b.dataset.tab === id;
      b.setAttribute("aria-selected", on ? "true" : "false");
      b.tabIndex = on ? 0 : -1;
    }
  };
  setActive(active);
  return { el: root, setActive, tabId: (id) => `${prefix}-tab-${id}`, panelId: (id) => `${prefix}-panel-${id}` };
}

// ---------------------------------------------------------------------------
// Code block + copy
// ---------------------------------------------------------------------------

export function codeBlock(code: string, opts: { label?: string; copy?: boolean; actions?: Child; class?: string } = {}): HTMLElement {
  return h(
    "div",
    { class: `code-card ${opts.class ?? ""}`.trim() },
    h(
      "div",
      { class: "code-card__bar" },
      opts.label ? h("span", { class: "code-card__label", text: opts.label }) : h("span"),
      h("div", { class: "code-card__actions" }, opts.actions ?? null, opts.copy ? copyButton(() => code, { label: "Copy" }) : null),
    ),
    h("pre", { class: "code", attrs: { tabindex: "0" } }, h("code", { text: code })),
  );
}

export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // fall through to the legacy path
  }
  try {
    const ta = h("textarea", { attrs: { readonly: "", "aria-hidden": "true", tabindex: "-1" }, style: { position: "fixed", top: "-1000px", left: "0", opacity: "0" } });
    ta.value = text;
    document.body.append(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  } catch {
    return false;
  }
}

export function copyButton(getText: () => string, opts: { label?: string; title?: string; onCopied?: () => void } = {}): HTMLButtonElement {
  const baseLabel = opts.label ?? "Copy";
  const labelEl = h("span", { class: "copy-label", text: baseLabel });
  const defaultAria = opts.title ?? baseLabel;
  const b = h("button", { class: "btn btn-secondary btn-sm copy-btn", attrs: { type: "button", "aria-label": defaultAria } }, icon("copy", 14), labelEl);
  let timer = 0;
  b.addEventListener("click", async () => {
    const ok = await copyText(getText());
    if (!ok) {
      toast("Couldn’t copy automatically. Select the text and copy it manually.", "error");
      return;
    }
    b.dataset.copied = "true";
    b.classList.add("is-copied");
    replace(b, icon("check", 14), labelEl);
    labelEl.textContent = "Copied";
    b.setAttribute("aria-label", "Copied");
    opts.onCopied?.();
    window.clearTimeout(timer);
    timer = window.setTimeout(() => {
      delete b.dataset.copied;
      b.classList.remove("is-copied");
      replace(b, icon("copy", 14), labelEl);
      labelEl.textContent = baseLabel;
      b.setAttribute("aria-label", defaultAria);
    }, 1800);
  });
  return b;
}

// ---------------------------------------------------------------------------
// Toasts
// ---------------------------------------------------------------------------

export type ToastKind = "success" | "error" | "info";

export function toast(message: string, kind: ToastKind = "info", opts: { duration?: number } = {}): void {
  const root = document.getElementById("toasts");
  if (!root) return;
  const ico = kind === "success" ? "check" : kind === "error" ? "alert" : "info";
  const el = h("div", { class: `toast toast--${kind}`, attrs: { role: kind === "error" ? "alert" : "status" }, dataset: { toast: kind } });
  const close = h("button", { class: "toast__close", attrs: { type: "button", "aria-label": "Dismiss notification" }, on: { click: () => el.remove() } }, icon("x", 15));
  el.append(h("span", { class: "toast__icon" }, icon(ico, 17)), h("div", { class: "toast__msg", text: message }), close);
  root.append(el);
  while (root.children.length > 4) root.firstElementChild?.remove();
  window.setTimeout(() => {
    if (!el.isConnected) return;
    el.classList.add("is-leaving");
    window.setTimeout(() => el.remove(), 180);
  }, opts.duration ?? (kind === "error" ? 6000 : 3800));
}

// ---------------------------------------------------------------------------
// Modals (focus trap, Esc, overlay click, focus return, inert background)
// ---------------------------------------------------------------------------

export interface ModalOpts {
  title: string;
  body?: Child;
  footer?: Child | null;
  size?: "sm" | "md" | "lg" | "drawer";
  onClose?: () => void;
  class?: string;
}

export interface Modal {
  el: HTMLElement;
  panel: HTMLElement;
  bodyEl: HTMLElement;
  footerEl: HTMLElement;
  titleEl: HTMLElement;
  close(): void;
  setTitle(title: string): void;
  setBody(...children: Child[]): void;
  setFooter(...children: Child[]): void;
  setSize(size: "sm" | "md" | "lg" | "drawer"): void;
}

const modalStack: Modal[] = [];
let modalKeyHandlerInstalled = false;

function focusables(container: HTMLElement): HTMLElement[] {
  const sel = 'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
  return Array.from(container.querySelectorAll<HTMLElement>(sel)).filter((el) => !el.hidden && el.getClientRects().length > 0 && el.getAttribute("aria-hidden") !== "true");
}

export function trapTab(panel: HTMLElement, ev: KeyboardEvent): void {
  const items = focusables(panel);
  if (items.length === 0) {
    ev.preventDefault();
    panel.focus();
    return;
  }
  const first = items[0]!;
  const last = items[items.length - 1]!;
  const active = document.activeElement as HTMLElement | null;
  if (ev.shiftKey) {
    if (!active || active === first || !panel.contains(active)) {
      ev.preventDefault();
      last.focus();
    }
  } else if (!active || active === last || !panel.contains(active)) {
    ev.preventDefault();
    first.focus();
  }
}

function syncBackground(): void {
  const app = document.getElementById("app");
  if (modalStack.length > 0) {
    document.documentElement.classList.add("has-modal");
    app?.setAttribute("inert", "");
  } else {
    document.documentElement.classList.remove("has-modal");
    app?.removeAttribute("inert");
  }
}

function installModalKeys(): void {
  if (modalKeyHandlerInstalled) return;
  modalKeyHandlerInstalled = true;
  document.addEventListener(
    "keydown",
    (ev) => {
      const top = modalStack[modalStack.length - 1];
      if (!top) return;
      if (ev.key === "Escape") {
        ev.preventDefault();
        ev.stopPropagation();
        top.close();
      } else if (ev.key === "Tab") {
        trapTab(top.panel, ev);
      }
    },
    true,
  );
}

export function openModal(opts: ModalOpts): Modal {
  installModalKeys();
  const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  const titleId = uid("modal-title");
  let closed = false;

  const titleEl = h("h2", { class: "modal-title", id: titleId, text: opts.title });
  const closeBtn = h("button", { class: "icon-btn modal-close", attrs: { type: "button", "aria-label": "Close dialog" }, on: { click: () => modal.close() } }, icon("x", 18));
  const bodyEl = h("div", { class: "modal-body" });
  const footerEl = h("footer", { class: "modal-foot", hidden: true });
  const panel = h("div", { class: `modal-panel modal-panel--${opts.size ?? "md"} ${opts.class ?? ""}`.trim(), attrs: { role: "dialog", "aria-modal": "true", "aria-labelledby": titleId, tabindex: "-1" } });
  panel.append(h("header", { class: "modal-head" }, titleEl, closeBtn), bodyEl, footerEl);
  if (opts.body !== undefined) append(bodyEl, [opts.body]);
  if (opts.footer !== undefined && opts.footer !== null) {
    append(footerEl, [opts.footer]);
    footerEl.hidden = false;
  }

  const overlay = h("div", { class: `modal-overlay modal-overlay--${opts.size ?? "md"}` }, panel);
  let downOnOverlay = false;
  overlay.addEventListener("pointerdown", (ev) => {
    downOnOverlay = ev.target === overlay;
  });
  overlay.addEventListener("click", (ev) => {
    if (ev.target === overlay && downOnOverlay) modal.close();
    downOnOverlay = false;
  });

  const modal: Modal = {
    el: overlay,
    panel,
    bodyEl,
    footerEl,
    titleEl,
    close() {
      if (closed) return;
      closed = true;
      const idx = modalStack.indexOf(modal);
      if (idx >= 0) modalStack.splice(idx, 1);
      overlay.remove();
      syncBackground();
      if (opener && opener.isConnected && typeof opener.focus === "function") opener.focus();
      opts.onClose?.();
    },
    setTitle(title) {
      titleEl.textContent = title;
    },
    setBody(...children) {
      replace(bodyEl, ...children);
    },
    setFooter(...children) {
      replace(footerEl, ...children);
      footerEl.hidden = footerEl.childNodes.length === 0;
    },
    setSize(size) {
      panel.classList.remove("modal-panel--sm", "modal-panel--md", "modal-panel--lg", "modal-panel--drawer");
      panel.classList.add(`modal-panel--${size}`);
      overlay.classList.remove("modal-overlay--sm", "modal-overlay--md", "modal-overlay--lg", "modal-overlay--drawer");
      overlay.classList.add(`modal-overlay--${size}`);
    },
  };

  document.body.append(overlay);
  modalStack.push(modal);
  syncBackground();
  requestAnimationFrame(() => {
    if (closed) return;
    const auto = panel.querySelector<HTMLElement>("[data-autofocus]");
    if (auto) {
      auto.focus();
      if (auto instanceof HTMLInputElement) auto.select();
    } else {
      const first = focusables(bodyEl)[0] ?? focusables(footerEl)[0] ?? closeBtn;
      first.focus();
    }
  });
  return modal;
}

export interface ConfirmOpts {
  title: string;
  message?: Child;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  requireText?: string;
  requireHint?: string;
}

export function confirmDialog(opts: ConfirmOpts): Promise<boolean> {
  return new Promise((resolve) => {
    let done = false;
    let inputEl: HTMLInputElement | null = null;
    const confirmBtn = h("button", { class: `btn ${opts.danger ? "btn-danger" : "btn-primary"}`, attrs: { type: "button", "data-confirm": "true", disabled: opts.requireText ? true : undefined } }, opts.confirmLabel ?? "Confirm");
    const cancelBtn = btn(opts.cancelLabel ?? "Cancel", { variant: "secondary" });
    const body: Child[] = [];
    if (opts.message) body.push(h("div", { class: "confirm-text" }, opts.message));
    const finish = (value: boolean): void => {
      if (done) return;
      done = true;
      modal.close();
      resolve(value);
    };
    if (opts.requireText) {
      inputEl = input({ placeholder: opts.requireText, autocomplete: "off", attrs: { "data-autofocus": "true", "aria-label": opts.requireHint ? `Type ${opts.requireText} to confirm` : "Confirmation" } });
      inputEl.addEventListener("input", () => {
        confirmBtn.disabled = inputEl!.value.trim() !== opts.requireText;
      });
      inputEl.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" && !confirmBtn.disabled) finish(true);
      });
      body.push(
        h(
          "div",
          { class: "field confirm-require" },
          h("label", { class: "field__label", attrs: { for: inputEl.id || (inputEl.id = uid("cf")) } }, opts.requireHint ?? `Type “${opts.requireText}” to confirm`),
          inputEl,
        ),
      );
    }
    cancelBtn.addEventListener("click", () => finish(false));
    confirmBtn.addEventListener("click", () => finish(true));
    const modal = openModal({
      title: opts.title,
      size: "sm",
      body,
      footer: [cancelBtn, confirmBtn],
      onClose: () => finish(false),
    });
    requestAnimationFrame(() => {
      if (done) return;
      const target = inputEl ?? cancelBtn;
      target.focus();
      inputEl?.select();
    });
  });
}

/** Modal that reveals a one-time secret key. */
export function secretDialog(opts: { title?: string; publicKey?: string; secretKey: string; note?: string; body?: Child; onClose?: () => void }): Modal {
  const secretEl = h("code", { class: "secret-key", text: opts.secretKey, dataset: { secret: "true" } });
  const body = h(
    "div",
    { class: "stack" },
    opts.body ?? null,
    opts.publicKey
      ? h(
          "div",
          { class: "kv" },
          h("span", { class: "kv__k", text: "Public key" }),
          h("div", { class: "kv__v kv__v--row" }, h("code", { class: "mono-wrap", text: opts.publicKey }), copyButton(() => opts.publicKey ?? "", { label: "Copy" })),
        )
      : null,
    h("div", { class: "secret-block" }, h("div", { class: "overline", text: "Secret key (shown once)" }), secretEl, copyButton(() => opts.secretKey, { label: "Copy secret" })),
    callout("warn", "Store this now — it won’t be shown again", opts.note ?? "Verity only keeps a hash of the secret key. If you lose it, rotate the keys to get a new pair."),
  );
  const doneBtn = btn("Done", { variant: "primary" });
  const modal = openModal({
    title: opts.title ?? "Secret key",
    // The modal is sized for the embed snippet below the secret.
    size: "md",
    body,
    footer: doneBtn,
    onClose: opts.onClose,
  });
  doneBtn.addEventListener("click", () => modal.close());
  return modal;
}

/** Icon-only copy button for dense rows; swaps to a check mark briefly. */
export function copyIconButton(getText: () => string, title = "Copy"): HTMLButtonElement {
  const b = h("button", { class: "icon-btn icon-btn--sm copy-icon-btn", attrs: { type: "button", "aria-label": title, title } }, icon("copy", 15));
  let timer = 0;
  b.addEventListener("click", async () => {
    const ok = await copyText(getText());
    if (!ok) {
      toast("Couldn’t copy automatically. Select the text and copy it manually.", "error");
      return;
    }
    b.dataset.copied = "true";
    b.classList.add("is-copied");
    b.replaceChildren(icon("check", 15));
    b.setAttribute("aria-label", "Copied");
    b.title = "Copied";
    window.clearTimeout(timer);
    timer = window.setTimeout(() => {
      delete b.dataset.copied;
      b.classList.remove("is-copied");
      b.replaceChildren(icon("copy", 15));
      b.setAttribute("aria-label", title);
      b.title = title;
    }, 1600);
  });
  return b;
}
