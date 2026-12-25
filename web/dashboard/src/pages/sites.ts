// Sites: list, create (secret shown once), detail drawer, delete with typed confirmation.

import { api, errorMessage } from "../api";
import type { SiteDetail, SiteItem } from "../data";
import { fmtDate, fmtDateShort, fmtNumber, shortId, truncateMiddle } from "../format";
import { icon, type IconName } from "../icons";
import { store } from "../store";
import type { PageCtx } from "../types";
import { btn, confirmDialog, copyIconButton, emptyState, errorState, h, iconBtn, loadingBlock, openModal, pageHead, replace, toast } from "../ui";
import { openCreateSiteDialog } from "./createSite";

function statsCell(site: SiteItem, onUpdated: (stats: SiteItem["stats"]) => void): HTMLElement {
  if (!site.stats_known) {
    const cell = h("div", { class: "stat-inline" }, h("span", { class: "muted small", text: "Loading…" }));
    void api
      .getSite(site.id)
      .then((d) => {
        if (!cell.isConnected) return;
        onUpdated(d.stats);
        cell.replaceWith(statsValues(d.stats));
      })
      .catch(() => {
        if (cell.isConnected) cell.replaceChildren(h("span", { class: "muted small", text: "—" }));
      });
    return cell;
  }
  return statsValues(site.stats);
}

function statsValues(stats: SiteItem["stats"]): HTMLElement {
  return h(
    "div",
    { class: "stat-inline" },
    h("span", { class: "stat-inline__item" }, h("span", { class: "stat-inline__num", text: fmtNumber(stats.requests_24h) }), h("span", { class: "stat-inline__lbl", text: "Requests" })),
    h("span", { class: "stat-inline__item" }, h("span", { class: "stat-inline__num", text: fmtNumber(stats.verified_24h) }), h("span", { class: "stat-inline__lbl", text: "Verified" })),
  );
}

async function deleteSiteFlow(site: SiteItem): Promise<boolean> {
  const ok = await confirmDialog({
    title: "Delete site",
    danger: true,
    confirmLabel: "Delete site",
    requireText: site.name,
    requireHint: `Type “${site.name}” to confirm`,
    message: `This permanently deletes “${site.name}” and its keys, challenges, tokens, analytics and uploaded assets. Any page still using its public key stops working immediately.`,
  });
  if (!ok) return false;
  try {
    await api.deleteSite(site.id);
    store.removeSite(site.id);
    toast(`Deleted “${site.name}”.`, "success");
    return true;
  } catch (err) {
    toast(errorMessage(err), "error");
    return false;
  }
}

function openSiteDrawer(siteId: string, ctx: PageCtx, onChanged: () => void): void {
  const bodyHost = h("div", { class: "stack" });
  const footHost = h("div", { class: "row", style: { justifyContent: "flex-end", width: "100%" } });
  const modal = openModal({ title: "Site details", size: "drawer", body: bodyHost, footer: footHost });
  const closeBtn = btn("Close", { variant: "secondary" });
  closeBtn.addEventListener("click", () => modal.close());

  const load = async (): Promise<void> => {
    replace(bodyHost, loadingBlock("Loading site…"));
    replace(footHost, closeBtn);
    let detail: SiteDetail;
    try {
      detail = await api.getSite(siteId);
    } catch (err) {
      replace(bodyHost, errorState(errorMessage(err), () => void load()));
      return;
    }
    if (!modal.el.isConnected) return;
    const selected = store.selectedSiteId === detail.id;
    const goto = (page: Parameters<PageCtx["navigate"]>[0]): void => {
      store.selectSite(detail.id);
      modal.close();
      ctx.navigate(page);
    };
    const linkRow = (iconName: IconName, title: string, sub: string, page: Parameters<PageCtx["navigate"]>[0]): HTMLElement => {
      const row = h("button", { class: "link-row", attrs: { type: "button" } }, h("span", { class: "link-row__icon" }, icon(iconName, 16)), h("span", { class: "link-row__text" }, title, h("span", { class: "link-row__sub", text: sub })), icon("chevronRight", 16));
      row.addEventListener("click", () => goto(page));
      return row;
    };

    const pub = detail.public_key;
    const children: HTMLElement[] = [
      h(
        "div",
        { class: "sheet-head" },
        h("div", { class: "overline", text: "Site" }),
        h("h3", { class: "sheet-title", text: detail.name || detail.id }),
        h(
          "div",
          { class: "sheet-id-row" },
          h("code", { text: detail.id }),
          h("span", { class: "muted small", text: "· created " + fmtDate(detail.created_at) }),
        ),
        selected
          ? h("div", {}, h("span", { class: "pill pill--accent" }, h("span", { class: "pill__dot" }), "Selected site"))
          : (() => {
              const b = btn("Use this site", { variant: "secondary", size: "sm", icon: "check" });
              b.addEventListener("click", () => {
                store.selectSite(detail.id);
                toast(`Selected “${detail.name}”.`, "success");
                modal.close();
              });
              return h("div", {}, b);
            })(),
      ),
      h(
        "div",
        { class: "detail-stats" },
        h("div", { class: "detail-stat" }, h("div", { class: "detail-stat__num", text: fmtNumber(detail.stats.requests_24h) }), h("div", { class: "detail-stat__lbl", text: "Requests 24h" })),
        h("div", { class: "detail-stat" }, h("div", { class: "detail-stat__num", text: fmtNumber(detail.stats.verified_24h) }), h("div", { class: "detail-stat__lbl", text: "Verified 24h" })),
        h("div", { class: "detail-stat" }, h("div", { class: "detail-stat__num", text: fmtNumber(detail.stats.passive_24h) }), h("div", { class: "detail-stat__lbl", text: "Passive 24h" })),
      ),
      h(
        "div",
        { class: "kv" },
        h("span", { class: "kv__k", text: "Active public key" }),
        pub
          ? h("div", { class: "kv__v kv__v--row" }, h("code", { class: "mono-wrap", text: pub }), copyIconButton(() => pub, "Copy public key"))
          : h("div", { class: "kv__v muted", text: "No active key — rotate keys to issue a new pair." }),
      ),
      h(
        "div",
        { class: "kv" },
        h("span", { class: "kv__k", text: "Timeline" }),
        h("div", { class: "kv__v small" }, `Created ${fmtDate(detail.created_at)}`, h("br"), `Last updated ${fmtDate(detail.updated_at)}`),
      ),
      h(
        "div",
        {},
        h("div", { class: "overline", style: { marginBottom: "8px" }, text: "Configure this site" }),
        h(
          "div",
          { class: "link-list" },
          linkRow("analytics", "Analytics", "Traffic, latency and completion percentiles", "analytics"),
          linkRow("keys", "API keys", "Rotate keys and copy integration snippets", "keys"),
          linkRow("challenges", "Challenges", "Policy, provider settings and allowed origins", "challenges"),
          linkRow("appearance", "Appearance", "Theme, colors, radius and live preview", "appearance"),
          linkRow("intelligence", "Browser intelligence", "Risk bands, collectors and recent decisions", "intelligence"),
          linkRow("assets", "Assets", "Upload images for image challenges", "assets"),
        ),
      ),
      h(
        "div",
        { class: "danger-zone" },
        h("div", { class: "danger-zone__text", text: "Deleting a site removes its keys, challenges, tokens, uploads and analytics." }),
        (() => {
          const del = btn("Delete site", { variant: "quiet-danger", size: "sm", icon: "trash" });
          del.addEventListener("click", () => {
            void (async () => {
              const done = await deleteSiteFlow(detail);
              if (done) {
                modal.close();
                onChanged();
              }
            })();
          });
          return del;
        })(),
      ),
    ];
    replace(bodyHost, ...children);
    replace(footHost, closeBtn);
  };
  void load();
}

export function mount(ctx: PageCtx): void {
  const page = h("div", { class: "page" });
  ctx.root.append(page);
  const bodyHost = h("div");
  ctx.setTopAction(
    btn("Create site", {
      variant: "primary",
      icon: "plus",
      onClick: () =>
        openCreateSiteDialog({
          onCreated: () => {
            if (ctx.isCurrent()) void load();
          },
        }),
    }),
  );

  const renderList = (sites: SiteItem[]): void => {
    if (sites.length === 0) {
      replace(
        bodyHost,
        h(
          "div",
          { class: "card" },
          emptyState({
            icon: "sites",
            title: "No sites yet",
            body: "A site is an app or property that embeds the widget. Create one to get a public key and secret key.",
            action: (() => {
              const b = btn("Create your first site", { variant: "primary", icon: "plus" });
              b.addEventListener("click", () => openCreateSiteDialog({ onCreated: () => ctx.isCurrent() && void load() }));
              return b;
            })(),
          }),
        ),
      );
      return;
    }
    const rows = sites.map((site) => {
      const pub = site.public_key;
      const openBtn = h("button", { class: "site-name-btn", attrs: { type: "button", title: "Open site details" } }, site.name || site.id, icon("chevronRight", 15));
      openBtn.addEventListener("click", () => openSiteDrawer(site.id, ctx, () => void load()));

      const keysBtn = iconBtn("keys", `Manage API keys for ${site.name}`, () => {
        store.selectSite(site.id);
        ctx.navigate("keys");
      });
      keysBtn.title = "Manage API keys";
      const delBtn = iconBtn("trash", `Delete ${site.name}`, () => {
        void (async () => {
          const done = await deleteSiteFlow(site);
          if (done && ctx.isCurrent()) await load();
        })();
      }, { class: "icon-btn--danger" });
      delBtn.title = "Delete site";

      const row = h(
        "tr",
        {},
        h("td", {}, openBtn, h("div", { class: "site-id", text: shortId(site.id, 22) })),
        h(
          "td",
          {},
          pub
            ? h("span", { class: "key-cell" }, h("code", { title: pub, text: truncateMiddle(pub, 12, 5) }), copyIconButton(() => pub, "Copy public key"))
            : h("span", { class: "muted small", text: "No active key" }),
        ),
        h("td", {}, statsCell(site, (stats) => store.upsertSite({ id: site.id, stats }))),
        h("td", { class: "nowrap muted" }, fmtDateShort(site.created_at)),
        h("td", { class: "t-right" }, h("span", { class: "row", style: { justifyContent: "flex-end", gap: "2px", flexWrap: "nowrap" } }, keysBtn, delBtn)),
      );
      return row;
    });
    replace(
      bodyHost,
      h(
        "div",
        { class: "card" },
        h(
          "div",
          { class: "table-wrap" },
          h(
            "table",
            { class: "table", attrs: { "aria-label": "Sites" } },
            h("thead", {}, h("tr", {}, h("th", { attrs: { scope: "col" }, text: "Site" }), h("th", { attrs: { scope: "col" }, text: "Public key" }), h("th", { attrs: { scope: "col" }, text: "Last 24 h" }), h("th", { attrs: { scope: "col" }, text: "Created" }), h("th", { class: "t-right", attrs: { scope: "col" }, text: "Actions" }))),
            h("tbody", {}, rows),
          ),
        ),
      ),
      h("p", { class: "small muted", style: { padding: "0 4px" }, text: "24-hour counters refresh when the list loads. Open a site for its keys, configuration shortcuts and full details." }),
    );
  };

  const load = async (): Promise<void> => {
    replace(bodyHost, loadingBlock("Loading sites…"));
    try {
      const sites = await store.loadSites();
      if (!ctx.isCurrent()) return;
      renderList(sites);
    } catch (err) {
      if (!ctx.isCurrent()) return;
      replace(bodyHost, errorState(errorMessage(err), () => void load()));
    }
  };

  page.append(
    pageHead({
      overline: "Configure · Sites",
      title: "Sites",
      lede: "Each site is an app or property that embeds the Verity widget, with its own keys, challenges, appearance and risk policy.",
    }),
    bodyHost,
  );
  void load();
}
