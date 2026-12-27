// Integrations: scoped API keys, webhooks, read-only share links, form proxy
// destination and edge verification key info.

import { api, errorMessage } from "../api";
import {
  API_KEY_SCOPES,
  WEBHOOK_EVENTS,
  clone,
  defaultFormProxyConfig,
  type ApiKeyItem,
  type ApiKeyScope,
  type EdgeInfo,
  type FormProxyConfig,
  type ShareLinkItem,
  type WebhookItem,
} from "../data";
import { fmtDate, fmtNumber, fmtRelative, truncateMiddle } from "../format";
import { store } from "../store";
import type { PageCtx } from "../types";
import {
  btn,
  callout,
  card,
  chips,
  confirmDialog,
  copyButton,
  copyIconButton,
  errorState,
  field,
  h,
  iconBtn,
  input,
  loadingBlock,
  openModal,
  pageHead,
  pill,
  replace,
  selectBox,
  setBusy,
  setFieldError,
  toast,
  toggle,
} from "../ui";
import { noSiteState } from "./shared";

const EXPIRY_OPTIONS = [
  { value: "0", label: "Never expires" },
  { value: "1", label: "1 day" },
  { value: "7", label: "7 days" },
  { value: "30", label: "30 days" },
];

function validWebhookUrl(url: string): boolean {
  if (!/^https?:\/\/[^\s]+$/i.test(url)) return false;
  try {
    const u = new URL(url);
    return (u.protocol === "https:" || u.protocol === "http:") && u.host !== "";
  } catch {
    return false;
  }
}

function validDestination(dest: string): boolean {
  if (!dest) return false;
  if (dest.startsWith("/") && !dest.startsWith("//") && !/\s/.test(dest)) return true;
  return /^https?:\/\/[^\s]+$/i.test(dest);
}

export function mount(ctx: PageCtx): void {
  const page = h("div", { class: "page" });
  ctx.root.append(page);
  const head = pageHead({
    overline: "System · Integrations",
    title: "Integrations",
    lede: "Connect Verity to the rest of your stack: scoped API keys, signed webhooks, read-only share links, form forwarding and edge verification.",
  });
  page.append(head);

  // =========================================================================
  // Scoped API keys
  // =========================================================================
  let keys: ApiKeyItem[] = [];
  let keysLoading = true;
  let keysError: string | null = null;
  const keysHost = h("div");

  const showTokenModal = (title: string, tokenLabel: string, token: string, warning: string): void => {
    const body = h(
      "div",
      { class: "stack" },
      h(
        "div",
        { class: "secret-block" },
        h("div", { class: "overline", text: `${tokenLabel} · shown once` }),
        h("code", { class: "secret-key", dataset: { secret: "true" }, text: token }),
        h("div", { class: "row" }, copyButton(() => token, { label: "Copy token" })),
      ),
      callout("warn", "Store this now — it won’t be shown again", warning),
    );
    const done = btn("Done", { variant: "primary" });
    const modal = openModal({ title, size: "md", body, footer: done });
    done.addEventListener("click", () => modal.close());
  };

  const openCreateKey = (): void => {
    let scope: ApiKeyScope = "read";
    const nameInput = input({ placeholder: "CI deploy token", attrs: { "data-autofocus": "true", maxlength: "80" } });
    const nameField = field({ label: "Key name", control: nameInput, hint: "Shown in the key list and audit log." });
    const scopeField = field({
      label: "Scope",
      control: h("div", { class: "seg-flex" }, segmentedScope()),
      hint: API_KEY_SCOPES.find((s) => s.value === "read")?.description,
    });
    const hintEl = scopeField.querySelector<HTMLElement>(".field__hint")!;
    function segmentedScope(): HTMLElement {
      const wrap = h("div", { class: "segmented", attrs: { role: "radiogroup", "aria-label": "API key scope" } });
      const radios: HTMLInputElement[] = [];
      API_KEY_SCOPES.forEach((opt) => {
        const r = h("input", { class: "sr-only", attrs: { type: "radio", name: `key-scope-${Date.now()}`, value: opt.value } });
        r.checked = opt.value === scope;
        r.addEventListener("change", () => {
          if (!r.checked) return;
          scope = opt.value;
          hintEl.textContent = opt.description;
        });
        radios.push(r);
        wrap.append(h("label", { class: "segmented__opt" }, r, h("span", { text: opt.label })));
      });
      return wrap;
    }
    const err = h("div");
    const submit = btn("Create key", { variant: "primary", icon: "plus", type: "submit" });
    const form = h(
      "form",
      {
        class: "stack",
        attrs: { novalidate: "true" },
        on: {
          submit: async (ev) => {
            ev.preventDefault();
            if (submit.classList.contains("is-busy")) return;
            err.replaceChildren();
            const name = nameInput.value.trim();
            if (!name) {
              setFieldError(nameField, "Enter a name for this key.");
              nameInput.focus();
              return;
            }
            if (name.length > 80) {
              setFieldError(nameField, "Use at most 80 characters.");
              return;
            }
            setFieldError(nameField, null);
            setBusy(submit, true);
            try {
              const created = await api.createApiKey(name, scope);
              modal.close();
              keys = [created.key, ...keys];
              if (ctx.isCurrent()) {
                renderKeys();
                const token = created.token || "(no token returned)";
                showTokenModal("Scoped API key created", "API token", token, "The token is stored only as a SHA3-512 hash. Revoke the key at any time if it leaks.");
                toast("API key created. Copy the token now.", "success");
              }
            } catch (e) {
              setBusy(submit, false);
              const msg = errorMessage(e);
              replace(err, callout("danger", "Couldn’t create key", msg));
            }
          },
        },
      },
      err,
      nameField,
      scopeField,
    );
    const modal = openModal({ title: "New scoped API key", size: "sm", body: form, footer: [btn("Cancel", { variant: "secondary", onClick: () => modal.close() }), submit] });
  };

  const revokeKey = async (key: ApiKeyItem): Promise<void> => {
    const ok = await confirmDialog({
      title: "Revoke API key",
      danger: true,
      confirmLabel: "Revoke key",
      message: `Revoke “${key.name}”? Any automation using ${key.prefix || "this token"} stops working immediately.`,
    });
    if (!ok) return;
    try {
      await api.revokeApiKey(key.id);
      if (!ctx.isCurrent()) return;
      keys = keys.map((k) => (k.id === key.id ? { ...k, active: false, revoked_at: new Date().toISOString() } : k));
      renderKeys();
      toast("API key revoked.", "success");
    } catch (err) {
      toast(errorMessage(err), "error");
    }
  };

  const renderKeys = (): void => {
    let body: HTMLElement;
    if (keysLoading) body = loadingBlock("Loading API keys…");
    else if (keysError) body = errorState(keysError, () => void loadKeys());
    else if (keys.length === 0) body = h("p", { class: "muted small", text: "No scoped API keys yet. Create one for CI, scripts or a dashboard." });
    else {
      body = h(
        "div",
        { class: "table-wrap", dataset: { apiKeys: "true" } },
        h(
          "table",
          { class: "table table--compact", attrs: { "aria-label": "Scoped API keys" } },
          h("thead", {}, h("tr", {}, ["Name", "Scope", "Token prefix", "Created", "Last used", "Status"].map((label) => h("th", { attrs: { scope: "col" }, text: label })), h("th", { attrs: { scope: "col" } }, h("span", { class: "sr-only", text: "Actions" })))),
          h(
            "tbody",
            {},
            keys.map((k) =>
              h(
                "tr",
                { dataset: { apiKeyRow: k.id } },
                h("td", {}, h("span", { class: "cell-title", text: k.name }), k.revoked_at ? h("span", { class: "cell-sub", text: `Revoked ${fmtDate(k.revoked_at)}` }) : null),
                h("td", {}, pill(API_KEY_SCOPES.find((s) => s.value === k.scope)?.label ?? k.scope, k.scope === "full" ? "danger" : k.scope === "site" ? "accent" : "neutral")),
                h("td", { class: "nowrap" }, h("code", { text: k.prefix || "—" })),
                h("td", { class: "nowrap muted" }, fmtDate(k.created_at)),
                h("td", { class: "nowrap muted" }, k.last_used_at ? fmtRelative(k.last_used_at) : "Never"),
                h("td", {}, k.active ? pill("Active", "ok", true) : pill("Revoked", "neutral")),
                h(
                  "td",
                  { class: "nowrap t-right" },
                  k.active ? iconBtn("trash", `Revoke ${k.name}`, () => void revokeKey(k), { title: "Revoke key", class: "icon-btn--sm" }) : h("span", { class: "muted small", text: "—" }),
                ),
              ),
            ),
          ),
        ),
      );
    }
    replace(
      keysHost,
      card({
        overline: "Admin API · Global",
        title: "Scoped API keys",
        icon: "keys",
        sub: "Authenticate scripts and CI against /api/v1/admin. Choose read, site or full scope; tokens are shown once and stored hashed.",
        actions: btn("New API key", { variant: "primary", size: "sm", icon: "plus", onClick: () => openCreateKey() }),
        body,
      }),
    );
  };

  const loadKeys = async (): Promise<void> => {
    keysLoading = true;
    keysError = null;
    renderKeys();
    try {
      const list = await api.listApiKeys();
      if (!ctx.isCurrent()) return;
      keys = list;
      keysLoading = false;
    } catch (err) {
      if (!ctx.isCurrent()) return;
      keysLoading = false;
      keysError = errorMessage(err);
    }
    renderKeys();
  };

  // =========================================================================
  // Webhooks
  // =========================================================================
  let webhooks: WebhookItem[] = [];
  let whLoading = true;
  let whError: string | null = null;
  let whBusy = false;
  let whUrl = "";
  let whDescription = "";
  let whEvents: string[] = WEBHOOK_EVENTS.slice(0, 3).map((e) => e.value);
  let whSecret = "";
  let whUrlError: string | null = null;
  const webhooksHost = h("div");

  const toggleWebhook = async (wh: WebhookItem, enabled: boolean): Promise<void> => {
    try {
      const updated = await api.updateWebhook(wh.id, { enabled });
      if (!ctx.isCurrent()) return;
      webhooks = webhooks.map((w) => (w.id === wh.id ? updated : w));
      toast(enabled ? "Webhook enabled." : "Webhook paused.", "success");
    } catch (err) {
      if (!ctx.isCurrent()) return;
      toast(errorMessage(err), "error");
      renderWebhooks();
    }
  };

  const updateWebhookEvents = async (wh: WebhookItem, events: string[]): Promise<void> => {
    try {
      const updated = await api.updateWebhook(wh.id, { events });
      if (!ctx.isCurrent()) return;
      webhooks = webhooks.map((w) => (w.id === wh.id ? updated : w));
      toast("Webhook events updated.", "success", { duration: 1800 });
    } catch (err) {
      if (!ctx.isCurrent()) return;
      toast(errorMessage(err), "error");
      renderWebhooks();
    }
  };

  const deleteWebhook = async (wh: WebhookItem): Promise<void> => {
    const ok = await confirmDialog({
      title: "Delete webhook",
      danger: true,
      confirmLabel: "Delete webhook",
      message: `Delete the webhook for ${wh.url}? Future events stop being delivered immediately.`,
    });
    if (!ok) return;
    try {
      await api.deleteWebhook(wh.id);
      if (!ctx.isCurrent()) return;
      webhooks = webhooks.filter((w) => w.id !== wh.id);
      renderWebhooks();
      toast("Webhook deleted.", "success");
    } catch (err) {
      toast(errorMessage(err), "error");
    }
  };

  const renderWebhooks = (): void => {
    const urlField = field({ label: "Endpoint URL", control: input({ value: whUrl, placeholder: "https://example.com/hooks/verity", mono: true, onInput: (ev) => { whUrl = (ev.target as HTMLInputElement).value; if (whUrlError) { whUrlError = null; setFieldError(urlField, null); } }, attrs: { autocomplete: "off" } }), hint: "HTTPS endpoint that receives signed POST deliveries." });
    if (whUrlError) setFieldError(urlField, whUrlError);
    const descField = field({ label: "Description", control: input({ value: whDescription, placeholder: "Slack alerts for blocked traffic", onInput: (ev) => { whDescription = (ev.target as HTMLInputElement).value; }, attrs: { maxlength: "120" } }), optional: true });
    const eventChips = chips<string>({
      options: WEBHOOK_EVENTS.map((e) => ({ value: e.value, label: e.label })),
      values: whEvents,
      ariaLabel: "Webhook events",
      onChange: (values) => {
        whEvents = values;
      },
    });
    const createBtn = btn(whBusy ? "Creating…" : "Create webhook", { variant: "primary", icon: "plus", type: "submit", disabled: whBusy });
    const createForm = h(
      "form",
      {
        class: "stack webhook-create",
        attrs: { novalidate: "true", "aria-label": "Create webhook" },
        on: {
          submit: async (ev) => {
            ev.preventDefault();
            if (whBusy) return;
            const url = whUrl.trim();
            if (!url) {
              whUrlError = "Enter an endpoint URL.";
            } else if (!validWebhookUrl(url)) {
              whUrlError = "Use an http(s) URL with a host, e.g. https://example.com/hooks/verity.";
            } else {
              whUrlError = null;
            }
            if (whUrlError) {
              renderWebhooks();
              return;
            }
            if (whEvents.length === 0) {
              toast("Select at least one event for this webhook.", "error");
              return;
            }
            whBusy = true;
            whSecret = "";
            renderWebhooks();
            try {
              const created = await api.createWebhook({ url, description: whDescription.trim(), events: whEvents });
              if (!ctx.isCurrent()) return;
              whBusy = false;
              webhooks = [created.webhook, ...webhooks];
              whSecret = created.secret;
              whUrl = "";
              whDescription = "";
              renderWebhooks();
              toast("Webhook created. Copy its signing secret now.", "success");
            } catch (err) {
              if (!ctx.isCurrent()) return;
              whBusy = false;
              toast(errorMessage(err), "error");
              renderWebhooks();
            }
          },
        },
      },
      h("div", { class: "form-grid" }, urlField, descField),
      field({ label: "Events", control: eventChips.el, hint: "Deliveries are signed with an HMAC-SHA3-512 secret in the X-Verity-Signature header." }),
      h("div", { class: "row" }, createBtn),
    );

    let listBody: HTMLElement;
    if (whLoading) listBody = loadingBlock("Loading webhooks…");
    else if (whError) listBody = errorState(whError, () => void loadWebhooks());
    else if (webhooks.length === 0) listBody = h("p", { class: "muted small", text: "No webhooks yet. Add an endpoint to receive verification, risk and policy events." });
    else {
      listBody = h(
        "div",
        { class: "stack", dataset: { webhooks: "true" } },
        webhooks.map((wh) => {
          const tg = toggle({
            checked: wh.enabled,
            ariaLabel: `Enable webhook ${wh.url}`,
            onChange: (on) => void toggleWebhook(wh, on),
          });
          const whChips = chips<string>({
            options: WEBHOOK_EVENTS.map((e) => ({ value: e.value, label: e.label })),
            values: wh.events,
            ariaLabel: `Events for ${wh.url}`,
            onChange: (values) => void updateWebhookEvents(wh, values),
          });
          return h(
            "div",
            { class: `webhook-row${wh.enabled ? "" : " is-paused"}`, dataset: { webhookRow: wh.id } },
            h(
              "div",
              { class: "webhook-row__head" },
              h(
                "div",
                { class: "webhook-row__main" },
                h("div", { class: "webhook-row__url" }, h("code", { text: wh.url }), wh.enabled ? pill("Active", "ok", true) : pill("Paused", "neutral")),
                h("div", { class: "webhook-row__meta" }, wh.description ? h("span", { text: wh.description }) : null, h("span", { text: `Secret ${wh.secret_prefix || "whsec_"}…` }), wh.last_delivery_at ? h("span", { text: `Last delivery ${fmtRelative(wh.last_delivery_at)}${wh.last_status ? ` · ${wh.last_status}` : ""}` }) : h("span", { text: "No deliveries yet" })),
              ),
              h("div", { class: "webhook-row__actions" }, h("span", { class: "small muted", text: wh.enabled ? "Enabled" : "Paused" }), tg.control, iconBtn("trash", `Delete webhook ${wh.url}`, () => void deleteWebhook(wh), { title: "Delete webhook", class: "icon-btn--sm" })),
            ),
            whChips.el,
          );
        }),
      );
    }

    replace(
      webhooksHost,
      card({
        overline: "Events · Global",
        title: "Webhooks",
        icon: "zap",
        sub: "Deliver verification, risk and policy events to your own endpoints. Each webhook has its own signing secret shown once at creation; pause or pick events per endpoint.",
        body: h(
          "div",
          { class: "stack" },
          whSecret
            ? callout(
                "ok",
                "Webhook created — signing secret shown once",
                h(
                  "div",
                  { class: "stack" },
                  h("code", { class: "secret-key", dataset: { webhookSecret: "true" }, text: whSecret }),
                  h("div", { class: "row" }, copyButton(() => whSecret, { label: "Copy secret" })),
                  h("p", { class: "small", text: "Verify deliveries by recomputing HMAC-SHA3-512 over the raw body with this secret." }),
                ),
              )
            : null,
          listBody,
          h("hr", { class: "divider" }),
          h("div", { class: "overline", text: "New webhook" }),
          createForm,
        ),
      }),
    );
  };

  const loadWebhooks = async (): Promise<void> => {
    whLoading = true;
    whError = null;
    renderWebhooks();
    try {
      const list = await api.listWebhooks();
      if (!ctx.isCurrent()) return;
      webhooks = list;
      whLoading = false;
    } catch (err) {
      if (!ctx.isCurrent()) return;
      whLoading = false;
      whError = errorMessage(err);
    }
    renderWebhooks();
  };

  // =========================================================================
  // Site-scoped: share links, form proxy, edge key
  // =========================================================================
  const siteHost = h("div");
  let links: ShareLinkItem[] = [];
  let linksLoading = false;
  let linksError: string | null = null;
  let linkLabel = "";
  let linkExpiry = "7";
  let linkBusy = false;
  let formProxy: FormProxyConfig = defaultFormProxyConfig();
  let fpSaved: FormProxyConfig = defaultFormProxyConfig();
  let fpBusy = false;
  let fpError: string | null = null;
  let edge: EdgeInfo | null = null;
  let edgeLoading = true;
  let edgeError: string | null = null;

  const renderSiteSections = (): void => {
    const site = store.selectedSite();
    if (!site) {
      replace(siteHost, noSiteState(ctx.navigate, "share links, form forwarding and edge verification"));
      return;
    }
    const siteId = site.id;

    // ---- Share links ----
    let linksBody: HTMLElement;
    if (linksLoading) linksBody = loadingBlock("Loading share links…");
    else if (linksError) linksBody = errorState(linksError, () => void loadSiteData());
    else if (links.length === 0) linksBody = h("p", { class: "muted small", text: "No share links yet. Create a read-only link to show verification stats or a decision without granting console access." });
    else {
      linksBody = h(
        "div",
        { class: "table-wrap", dataset: { shareLinks: "true" } },
        h(
          "table",
          { class: "table table--compact", attrs: { "aria-label": "Share links" } },
          h("thead", {}, h("tr", {}, ["Label", "Link", "Created", "Expires", "Views"].map((label) => h("th", { attrs: { scope: "col" }, text: label })), h("th", { attrs: { scope: "col" } }, h("span", { class: "sr-only", text: "Actions" })))),
          h(
            "tbody",
            {},
            links.map((link) =>
              h(
                "tr",
                { dataset: { shareLinkRow: link.id } },
                h("td", {}, h("span", { class: "cell-title", text: link.label || "Share link" })),
                h("td", {}, h("span", { class: "key-cell" }, h("code", { text: truncateMiddle(link.url.replace(/^https?:\/\//, ""), 34, 8), title: link.url }), copyIconButton(() => link.url, "Copy share link"))),
                h("td", { class: "nowrap muted" }, fmtDate(link.created_at)),
                h("td", { class: "nowrap muted" }, link.expires_at ? fmtDate(link.expires_at) : "Never"),
                h("td", { class: "num mono" }, fmtNumber(link.views)),
                h("td", { class: "nowrap t-right" }, link.active ? iconBtn("trash", `Revoke share link ${link.label || link.id}`, () => void revokeShareLink(siteId, link), { title: "Revoke link", class: "icon-btn--sm" }) : pill("Revoked", "neutral")),
              ),
            ),
          ),
        ),
      );
    }
    const linkLabelInput = input({ value: linkLabel, placeholder: "Partner review", attrs: { maxlength: "80" }, onInput: (ev) => { linkLabel = (ev.target as HTMLInputElement).value; } });
    const linkExpirySelect = selectBox({ value: linkExpiry, options: EXPIRY_OPTIONS, onChange: (ev) => { linkExpiry = (ev.target as HTMLSelectElement).value; } });
    const linkCreate = h(
      "form",
      {
        class: "stack",
        attrs: { novalidate: "true", "aria-label": "Create share link" },
        on: {
          submit: async (ev) => {
            ev.preventDefault();
            if (linkBusy) return;
            const label = linkLabelInput.value.trim();
            if (!label) {
              toast("Enter a label for the share link.", "error");
              linkLabelInput.focus();
              return;
            }
            linkBusy = true;
            renderSiteSections();
            try {
              const days = Number(linkExpiry) > 0 ? Number(linkExpiry) : null;
              const created = await api.createShareLink(site.id, label, days);
              if (!ctx.isCurrent()) return;
              linkBusy = false;
              links = [created, ...links];
              linkLabel = "";
              renderSiteSections();
              toast("Share link created.", "success");
            } catch (err) {
              if (!ctx.isCurrent()) return;
              linkBusy = false;
              toast(errorMessage(err), "error");
              renderSiteSections();
            }
          },
        },
      },
      h("div", { class: "form-grid" }, field({ label: "Label", control: linkLabelInput, hint: "Shown only in this list." }), field({ label: "Expiry", control: linkExpirySelect })),
      h("div", { class: "row" }, btn(linkBusy ? "Creating…" : "Create share link", { variant: "secondary", icon: "plus", type: "submit", disabled: linkBusy })),
    );
    const shareCard = card({
      overline: `Share links · ${site.name}`,
      title: "Read-only share links",
      icon: "external",
      sub: "Time-boxed links that show verification results or a decision trace without console access. Links can be revoked at any time.",
      body: h("div", { class: "stack" }, linksBody, h("hr", { class: "divider" }), linkCreate),
    });

    // ---- Form proxy ----
    const fpDestinationInput = input({
      value: formProxy.destination,
      placeholder: "https://app.example.com/api/contact",
      mono: true,
      onInput: (ev) => {
        formProxy.destination = (ev.target as HTMLInputElement).value.trim();
        fpError = null;
      },
      attrs: { maxlength: "512", autocomplete: "off" },
    });
    const fpDestField = field({
      label: "Destination URL or path",
      control: fpDestinationInput,
      hint: "Where verified form submissions are forwarded after Verity redeems the token. Use an https URL or a path on this Verity host.",
    });
    const fpEnabledToggle = toggle({
      checked: formProxy.enabled,
      label: "Enable form proxy",
      description: "Accept form POSTs at /api/v1/forms/{sitekey}, verify the token server-side, then forward the fields to your destination.",
      onChange: (on) => {
        formProxy.enabled = on;
        renderSiteSections();
      },
    });
    const fpForwardToggle = toggle({
      checked: formProxy.forward_ip,
      label: "Forward client IP",
      description: "Send the original visitor IP as X-Forwarded-For. Leave off to avoid passing raw addresses to your app.",
      onChange: (on) => {
        formProxy.forward_ip = on;
      },
    });
    const fpDirty = (): boolean => JSON.stringify(formProxy) !== JSON.stringify(fpSaved);
    const fpSave = btn("Save form proxy", { variant: "primary", icon: "check", type: "submit", disabled: fpBusy });
    const fpForm = h(
      "form",
      {
        class: "stack",
        attrs: { novalidate: "true", "aria-label": "Form proxy destination" },
        on: {
          submit: async (ev) => {
            ev.preventDefault();
            if (fpBusy) return;
            const dest = formProxy.destination.trim();
            if (formProxy.enabled && !validDestination(dest)) {
              fpError = dest ? "Use an https:// URL or an absolute path starting with /." : "Enter a destination before enabling the form proxy.";
              renderSiteSections();
              return;
            }
            if (dest && !validDestination(dest)) {
              fpError = "Use an https:// URL or an absolute path starting with /.";
              renderSiteSections();
              return;
            }
            fpError = null;
            fpBusy = true;
            setBusy(fpSave, true);
            try {
              await api.patchSite(siteId, { config: { form_proxy: { ...formProxy } } });
              if (!ctx.isCurrent()) return;
              fpSaved = clone(formProxy);
              fpBusy = false;
              toast("Form proxy settings saved.", "success");
              renderSiteSections();
            } catch (err) {
              if (!ctx.isCurrent()) return;
              fpBusy = false;
              setBusy(fpSave, false);
              fpError = errorMessage(err);
              renderSiteSections();
            }
          },
        },
      },
      fpError ? callout("danger", "Couldn’t save form proxy", fpError) : null,
      fpEnabledToggle.el,
      fpDestField,
      fpForwardToggle.el,
      h("div", { class: "row" }, fpSave, fpDirty() ? h("span", { class: "small muted", text: "Unsaved changes" }) : h("span", { class: "small muted", text: "Saved" })),
    );
    const proxyCard = card({
      overline: `Form forwarding · ${site.name}`,
      title: "Form proxy destination",
      icon: "external",
      sub: "Forward verified form submissions to your own backend, with the Verity token already redeemed.",
      body: fpForm,
    });

    // ---- Edge key ----
    let edgeBody: HTMLElement;
    if (edgeLoading) edgeBody = loadingBlock("Loading edge verification key…");
    else if (edgeError) edgeBody = callout("danger", "Couldn’t load edge verification", edgeError);
    else if (!edge) edgeBody = h("p", { class: "muted small", text: "No edge verification key is configured for this site. Rotate site keys or enable edge verification on the server." });
    else {
      edgeBody = h(
        "div",
        { class: "stack", dataset: { edgeInfo: "true" } },
        h(
          "dl",
          { class: "sim-result" },
          h("div", { class: "sim-result__item" }, h("dt", { text: "Algorithm" }), h("dd", {}, pill(edge.algorithm, "accent", true))),
          h("div", { class: "sim-result__item" }, h("dt", { text: "Key id" }), h("dd", {}, h("code", { text: edge.key_id || "—" }))),
          h("div", { class: "sim-result__item" }, h("dt", { text: "Signature header" }), h("dd", {}, h("code", { text: edge.header || "X-Verity-Edge" }))),
          h("div", { class: "sim-result__item" }, h("dt", { text: "Clock skew" }), h("dd", { text: `${fmtNumber(edge.clock_skew_seconds)} s` })),
          edge.verify_url ? h("div", { class: "sim-result__item" }, h("dt", { text: "Verify endpoint" }), h("dd", {}, h("code", { class: "mono-wrap", text: edge.verify_url }))) : null,
        ),
        h(
          "div",
          { class: "kv" },
          h("span", { class: "kv__k", text: "Public key" }),
          h("div", { class: "kv__v kv__v--row" }, h("code", { class: "mono-wrap", text: edge.public_key }), copyButton(() => edge?.public_key ?? "", { label: "Copy key" })),
        ),
        h("p", { class: "field__hint", text: "Requests carry a post-quantum ML-DSA signature bound to the sitekey and timestamp; verify it at the edge without calling Verity." }),
      );
    }
    const edgeCard = card({
      overline: `Edge verification · ${site.name}`,
      title: "Edge verification",
      icon: "shield",
      sub: "Verify signed verification tokens at the edge using Verity’s post-quantum signing key.",
      body: edgeBody,
    });

    replace(
      siteHost,
      h("div", { class: "stack" }, shareCard, h("div", { class: "grid grid--even" }, proxyCard, edgeCard)),
    );
  };

  const revokeShareLink = async (siteId: string, link: ShareLinkItem): Promise<void> => {
    const ok = await confirmDialog({
      title: "Revoke share link",
      danger: true,
      confirmLabel: "Revoke link",
      message: `Revoke “${link.label || "share link"}”? Anyone holding this URL loses access immediately.`,
    });
    if (!ok) return;
    try {
      await api.revokeShareLink(siteId, link.id);
      if (!ctx.isCurrent()) return;
      links = links.map((l) => (l.id === link.id ? { ...l, active: false } : l));
      renderSiteSections();
      toast("Share link revoked.", "success");
    } catch (err) {
      toast(errorMessage(err), "error");
    }
  };

  const loadSiteData = async (): Promise<void> => {
    const site = store.selectedSite();
    if (!site) {
      renderSiteSections();
      return;
    }
    linksLoading = true;
    linksError = null;
    edgeLoading = true;
    edgeError = null;
    renderSiteSections();
    const [linksRes, detailRes, edgeRes] = await Promise.allSettled([api.listShareLinks(site.id), api.getSite(site.id), api.edgeInfo(site.id)]);
    if (!ctx.isCurrent()) return;
    if (linksRes.status === "fulfilled") {
      links = linksRes.value;
      linksError = null;
    } else {
      linksError = errorMessage(linksRes.reason);
    }
    linksLoading = false;
    if (detailRes.status === "fulfilled") {
      formProxy = clone(detailRes.value.config.form_proxy ?? defaultFormProxyConfig());
      fpSaved = clone(formProxy);
    }
    if (edgeRes.status === "fulfilled") {
      edge = edgeRes.value;
      edgeError = null;
    } else {
      edge = null;
      edgeError = null;
    }
    edgeLoading = false;
    renderSiteSections();
  };

  // ---- Mount sections --------------------------------------------------------
  keysHost.append(card({ title: "Scoped API keys", body: loadingBlock("Loading API keys…") }));
  webhooksHost.append(card({ title: "Webhooks", body: loadingBlock("Loading webhooks…") }));
  siteHost.append(card({ title: "Share links", body: loadingBlock("Loading site integrations…") }));
  page.append(h("div", { class: "stack integrations-page" }, keysHost, webhooksHost, siteHost));

  void loadKeys();
  void loadWebhooks();
  void loadSiteData();
}
