// API keys: active public key, rotation (new secret shown once), key history and
// integration snippets (HTML / React / Vue / Svelte / Go / cURL).

import { api, errorMessage } from "../api";
import type { KeyItem, KeyPair } from "../data";
import { fmtDate } from "../format";
import { SNIPPET_TABS, snippetFor, type SnippetTab } from "../snippets";
import { store } from "../store";
import type { PageCtx } from "../types";
import {
  btn,
  callout,
  card,
  codeBlock,
  confirmDialog,
  copyButton,
  copyIconButton,
  errorState,
  h,
  loadingBlock,
  openModal,
  overline,
  pageHead,
  pill,
  replace,
  setBusy,
  tabs,
  toast,
} from "../ui";
import { noSiteState } from "./shared";

function showSecretDialog(opts: { title: string; publicKey: string; secretKey: string; note?: string }): void {
  const body: HTMLElement[] = [];
  if (opts.secretKey) {
    body.push(
      h(
        "div",
        { class: "secret-block" },
        overline("Secret key · shown once"),
        h("code", { class: "secret-key", dataset: { secret: "true" }, text: opts.secretKey }),
        h("div", { class: "row" }, copyButton(() => opts.secretKey, { label: "Copy secret" })),
      ),
    );
    body.push(callout("warn", "Store this now — it won’t be shown again", opts.note ?? "Verity keeps only a SHA3-512 hash of the secret key. Old keys are already revoked."));
  } else {
    body.push(callout("warn", "No secret key was returned", "The server did not include a secret key in its response. Rotate again if you need a new pair."));
  }
  if (opts.publicKey) {
    body.push(
      h(
        "div",
        { class: "kv" },
        h("span", { class: "kv__k", text: "New public key" }),
        h("div", { class: "kv__v kv__v--row" }, h("code", { class: "mono-wrap", text: opts.publicKey }), copyButton(() => opts.publicKey, { label: "Copy key" })),
      ),
    );
  }
  const done = btn("Done", { variant: "primary" });
  const modal = openModal({ title: opts.title, size: "md", body, footer: done });
  done.addEventListener("click", () => modal.close());
}

export function mount(ctx: PageCtx): void {
  const page = h("div", { class: "page" });
  ctx.root.append(page);
  const bodyHost = h("div", { class: "stack" });
  const site = store.selectedSite();

  const head = pageHead({
    overline: "Configure · API keys",
    title: "API keys",
    lede: site ? `Keys and integration snippets for ${site.name}.` : "Public keys embed the widget; secret keys authorize server-side token redemption.",
  });

  if (!site) {
    page.append(head, noSiteState(ctx.navigate, "API keys"));
    return;
  }

  const rotate = async (trigger?: HTMLButtonElement): Promise<void> => {
    const current = store.selectedSite();
    if (!current) return;
    const ok = await confirmDialog({
      title: "Rotate keys",
      danger: true,
      confirmLabel: "Rotate keys",
      message: "A new public and secret key pair is issued now. The current keys are revoked immediately, so any page or server still using them stops working until you deploy the new ones.",
    });
    if (!ok) return;
    if (trigger) setBusy(trigger, true);
    try {
      const pair: KeyPair = await api.rotateKeys(current.id);
      if (pair.public_key) store.upsertSite({ id: current.id, public_key: pair.public_key });
      showSecretDialog({ title: "New keys issued", publicKey: pair.public_key, secretKey: pair.secret_key, note: "Old keys are revoked immediately. Store this secret now — Verity only keeps a hash of it." });
      toast("Keys rotated. Copy the new secret key.", "success");
      await load();
    } catch (err) {
      toast(errorMessage(err), "error");
    } finally {
      if (trigger) setBusy(trigger, false);
    }
  };

  const topRotate = btn("Rotate keys", { variant: "secondary", icon: "refresh" });
  topRotate.addEventListener("click", () => void rotate(topRotate));
  ctx.setTopAction(topRotate);

  const load = async (): Promise<void> => {
    const current = store.selectedSite();
    if (!current) return;
    replace(bodyHost, loadingBlock("Loading keys…"));
    let keys: KeyItem[];
    let publicKey = current.public_key;
    let detailKeys: KeyItem[] = [];
    try {
      const [keyList, detail] = await Promise.all([api.listKeys(current.id), api.getSite(current.id).catch(() => null)]);
      keys = keyList;
      if (detail) {
        detailKeys = detail.keys;
        publicKey = detail.public_key || publicKey;
        if (keys.length === 0) keys = detail.keys;
      }
    } catch (err) {
      if (!ctx.isCurrent()) return;
      replace(bodyHost, errorState(errorMessage(err), () => void load()));
      return;
    }
    if (!ctx.isCurrent()) return;
    if (!publicKey) publicKey = keys.find((k) => k.active)?.public_key ?? detailKeys.find((k) => k.active)?.public_key ?? "";
    const active = keys.find((k) => k.active && k.public_key === publicKey) ?? keys.find((k) => k.active) ?? null;
    const sorted = [...keys].sort((a, b) => {
      if (a.active !== b.active) return a.active ? -1 : 1;
      return (Date.parse(b.created_at) || 0) - (Date.parse(a.created_at) || 0);
    });

    const hero = h(
      "section",
      { class: "card key-hero" },
      h(
        "div",
        { class: "card-body" },
        h(
          "div",
          { class: "key-hero__main" },
          overline("Active public key"),
          publicKey
            ? h("div", { class: "key-hero__value" }, h("code", { dataset: { publicKey: "true" }, text: publicKey }), copyButton(() => publicKey, { label: "Copy key" }))
            : callout("warn", "No active public key", "This site has no active key pair. Rotate keys to issue one."),
          h(
            "div",
            { class: "key-hero__meta" },
            publicKey ? pill("Active", "ok", true) : null,
            active?.created_at ? h("span", { text: `Created ${fmtDate(active.created_at)}` }) : null,
            h("span", { text: "Secret key stored as a SHA3-512 hash only" }),
          ),
        ),
      ),
    );

    const historyCard = card({
      title: "Key history",
      sub: "Public keys issued for this site. Revoked keys stop working immediately.",
      flush: true,
      body: h(
        "div",
        { class: "table-wrap" },
        h(
          "table",
          { class: "table", attrs: { "aria-label": "Key history" } },
          h(
            "thead",
            {},
            h("tr", {}, h("th", { attrs: { scope: "col" }, text: "Public key" }), h("th", { attrs: { scope: "col" }, text: "Created" }), h("th", { attrs: { scope: "col" }, text: "Status" }), h("th", { attrs: { scope: "col" }, text: "Revoked" })),
          ),
          h(
            "tbody",
            {},
            sorted.length === 0
              ? h("tr", {}, h("td", { attrs: { colspan: "4" } }, h("span", { class: "muted small", text: "No keys on record for this site yet." })))
              : sorted.map((k) =>
                  h(
                    "tr",
                    {},
                    h("td", {}, h("span", { class: "key-cell" }, h("code", { text: k.public_key, style: { maxWidth: "none", whiteSpace: "normal", wordBreak: "break-all", minWidth: "220px", display: "inline-block" } }), copyIconButton(() => k.public_key, "Copy public key"))),
                    h("td", { class: "nowrap" }, fmtDate(k.created_at)),
                    h("td", {}, k.active ? pill("Active", "ok", true) : pill("Revoked", "neutral")),
                    h("td", { class: "nowrap muted" }, k.revoked_at ? fmtDate(k.revoked_at) : "—"),
                  ),
                ),
          ),
        ),
      ),
    });

    // Integration snippets with tabs.
    let activeTab: SnippetTab = "html";
    const snippetPanel = h("div", { class: "snippet-panel__body", attrs: { role: "tabpanel" } });
    const initialIndex = SNIPPET_TABS.findIndex((t) => t.id === activeTab);
    const tabHandle = tabs({
      tabs: SNIPPET_TABS.map((t) => ({ id: t.id, label: t.label })),
      active: SNIPPET_TABS[initialIndex]!.id,
      ariaLabel: "Integration snippets",
      onChange: (id) => {
        activeTab = id as SnippetTab;
        renderSnippet();
      },
    });
    const renderSnippet = (): void => {
      const meta = SNIPPET_TABS.find((t) => t.id === activeTab)!;
      snippetPanel.id = tabHandle.panelId(activeTab);
      snippetPanel.setAttribute("aria-labelledby", tabHandle.tabId(activeTab));
      replace(
        snippetPanel,
        codeBlock(snippetFor(activeTab, location.origin, publicKey || "pub_your_public_key"), { label: `${meta.group === "embed" ? "Embed" : "Server verify"} · ${meta.label}`, copy: true }),
        h("div", { class: "snippet-note", text: meta.group === "embed" ? "The widget reads appearance from the site config; Verity.render options override it. Use action to bind the token to your form." : "Send the token from your server, never the browser. Tokens are single-use and expire after about 120 seconds." }),
      );
    };

    const integrationCard = card({
      title: "Integration snippets",
      sub: "Drop the widget into your page, then verify the token on your server. Replace the example action with your own flow.",
      body: h("div", { class: "snippet-panel" }, h("div", { class: "snippet-tabs-row" }, tabHandle.el), snippetPanel),
    });
    renderSnippet();

    const scopedCard = card({
      overline: "Automation",
      title: "Scoped API keys",
      icon: "keys",
      sub: "Create keys with read, site or full scope for CI, scripts and dashboards. Tokens are shown once and can be revoked at any time.",
      body: h(
        "div",
        { class: "row row--between" },
        h("p", { class: "small muted", text: "Site keys above embed the widget and redeem tokens. Scoped API keys authenticate the admin API and do not affect visitors." }),
        btn("Manage scoped API keys", { variant: "secondary", icon: "integrations", onClick: () => ctx.navigate("integrations") }),
      ),
    });
    replace(bodyHost, hero, callout("info", "Secret keys are only shown once", "Verity stores only a SHA3-512 hash of each secret. If you lose a secret, rotate keys to get a new pair — the old public and secret keys stop working immediately."), historyCard, scopedCard, integrationCard);
  };

  page.append(head, bodyHost);
  void load();
}

