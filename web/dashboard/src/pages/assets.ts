// Assets: built-in library + per-site uploads with scope/category/search/pack
// filters, pagination, upload dialog (single file via multipart) and delete.

import { ApiError, api, errorMessage } from "../api";
import { IMAGE_CATEGORIES, type Asset, type Quota } from "../data";
import { fmtBytes, fmtNumber } from "../format";
import { icon } from "../icons";
import { store } from "../store";
import type { PageCtx } from "../types";
import {
  btn,
  callout,
  confirmDialog,
  emptyState,
  errorState,
  field,
  h,
  iconBtn,
  input,
  openModal,
  pageHead,
  replace,
  segmented,
  selectBox,
  setBusy,
  toast,
  uid,
} from "../ui";

type Scope = "all" | "builtin" | "site";
const PAGE_SIZE = 60;
const MAX_UPLOAD_BYTES = 20 * 1024 * 1024;

const CATEGORY_OPTIONS: { value: string; label: string }[] = [
  ...IMAGE_CATEGORIES.map((c) => ({ value: c, label: c.charAt(0).toUpperCase() + c.slice(1) })),
  { value: "custom", label: "Custom" },
];

function uploadError(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 413) return "That file is too large. ZIP archives are limited to 20 MB and single images to 5 MiB.";
    if (err.status === 415) return "That file type isn’t supported. Upload a PNG, JPEG or WebP image, or a ZIP archive of images.";
    if (err.status === 422) return err.message || "The upload was rejected. Check the file and the fields above.";
    return err.message;
  }
  return errorMessage(err);
}

export function mount(ctx: PageCtx): void {
  const page = h("div", { class: "page" });
  ctx.root.append(page);

  let scope: Scope = "all";
  let category = "all";
  let query = "";
  let pack = "all";
  let items: Asset[] = [];
  let total = 0;
  let loadingMore = false;
  let seq = 0;
  let searchTimer = 0;
  let stats: { builtin: number; uploads: number; quota: Quota } = { builtin: 0, uploads: 0, quota: { used: 0, limit: 500 } };

  const topUpload = btn("Upload", { variant: "primary", icon: "upload" });
  topUpload.addEventListener("click", () => openUploadDialog(() => void refreshAll()));
  ctx.setTopAction(topUpload);
  ctx.onCleanup(() => window.clearTimeout(searchTimer));

  const head = pageHead({
    overline: "Configure · Assets",
    title: "Assets",
    lede: "Image challenges draw from the built-in illustration packs and any images uploaded for the selected site.",
  });
  const statsHost = h("div");
  const countEl = h("span", { class: "asset-count" });
  const gridHost = h("div", { class: "stack" });

  // ---- Filter bar ---------------------------------------------------------
  const scopeSeg = segmented<string>({
    options: [
      { value: "all", label: "All" },
      { value: "builtin", label: "Built-in" },
      { value: "site", label: "Site uploads" },
    ],
    value: scope,
    ariaLabel: "Asset scope",
    onChange: (v) => {
      scope = v === "builtin" ? "builtin" : v === "site" ? "site" : "all";
      void loadGrid(true);
    },
  });
  const searchInput = input({ placeholder: "Search label, pack or category…", attrs: { type: "search", "aria-label": "Search assets", autocomplete: "off" } });
  const clearSearch = iconBtn("x", "Clear search", () => {
    searchInput.value = "";
    clearSearch.hidden = true;
    window.clearTimeout(searchTimer);
    query = "";
    void loadGrid(true);
  });
  clearSearch.hidden = true;
  searchInput.addEventListener("input", () => {
    clearSearch.hidden = searchInput.value === "";
    window.clearTimeout(searchTimer);
    searchTimer = window.setTimeout(() => {
      query = searchInput.value.trim();
      void loadGrid(true);
    }, 250);
  });
  const packSelect = selectBox({ options: [{ value: "all", label: "All packs" }], attrs: { "aria-label": "Filter by pack" } });
  packSelect.addEventListener("change", () => {
    pack = packSelect.value;
    renderGrid();
  });

  const categoryRow = h("div", { class: "filter-bar__group", attrs: { role: "group", "aria-label": "Filter by category" } });
  const categoryButtons: HTMLButtonElement[] = [];
  const setCategory = (next: string): void => {
    category = next;
    for (const b of categoryButtons) b.setAttribute("aria-pressed", b.dataset.cat === next ? "true" : "false");
    void loadGrid(true);
  };
  for (const c of [{ value: "all", label: "All" }, ...CATEGORY_OPTIONS]) {
    const b = h("button", { class: "filter-chip", attrs: { type: "button", "aria-pressed": c.value === category ? "true" : "false" }, dataset: { cat: c.value } }, c.label);
    b.addEventListener("click", () => setCategory(c.value));
    categoryButtons.push(b);
    categoryRow.append(b);
  }

  const filterBar = h(
    "div",
    { class: "filter-bar" },
    h(
      "div",
      { class: "filter-bar__row" },
      scopeSeg.el,
      h("div", { class: "search-box" }, icon("search", 16), searchInput, clearSearch),
      h("div", { class: "filter-select" }, h("span", { class: "filter-bar__label", text: "Pack" }), packSelect),
    ),
    h("div", { class: "filter-bar__row" }, h("span", { class: "filter-bar__label", text: "Category" }), categoryRow, countEl),
  );
  countEl.style.marginLeft = "auto";

  // ---- Stats --------------------------------------------------------------
  const renderStats = (): void => {
    const pct = stats.quota.limit > 0 ? (stats.quota.used / stats.quota.limit) * 100 : 0;
    const site = store.selectedSite();
    replace(
      statsHost,
      h(
        "div",
        { class: "asset-stats" },
        h(
          "div",
          { class: "asset-stat" },
          h("div", { class: "overline", text: "Built-in library" }),
          h("div", { class: "asset-stat__value" }, fmtNumber(stats.builtin), h("small", { text: "images" })),
          h("div", { class: "asset-stat__caption", text: "Read-only packs seeded with Verity" }),
        ),
        h(
          "div",
          { class: "asset-stat" },
          h("div", { class: "overline", text: "Site uploads" }),
          h("div", { class: "asset-stat__value" }, fmtNumber(stats.uploads), h("small", { text: stats.uploads === 1 ? "image" : "images" })),
          h("div", { class: "asset-stat__caption", text: site ? `Uploaded for ${site.name}` : "Select a site to add uploads" }),
        ),
        h(
          "div",
          { class: "asset-stat" },
          h("div", { class: "overline", text: "Upload quota" }),
          h("div", { class: "asset-stat__value" }, fmtNumber(stats.quota.used), h("small", { text: `/ ${fmtNumber(stats.quota.limit)}` })),
          h("div", { class: "asset-stat__bar", attrs: { "aria-hidden": "true" } }, h("span", { style: { width: `${Math.min(100, Math.max(0, pct))}%`, background: pct > 90 ? "var(--danger)" : "var(--accent)" } })),
          h("div", { class: "asset-stat__caption", text: `${pct.toFixed(1)}% of the per-site limit used` }),
        ),
      ),
    );
  };

  // ---- Grid ---------------------------------------------------------------
  const loadStats = async (): Promise<void> => {
    const site = store.selectedSite();
    try {
      const [builtin, uploads] = await Promise.all([
        api.listAssets({ scope: "builtin", limit: 1 }),
        site ? api.listAssets({ scope: "site", site_id: site.id, limit: 1 }) : Promise.resolve(null),
      ]);
      stats = {
        builtin: builtin.total,
        uploads: uploads ? uploads.total : 0,
        quota: uploads?.quota ?? { used: uploads ? uploads.total : 0, limit: 500 },
      };
    } catch {
      // Keep the previous stats; the grid shows its own error state.
    }
    if (ctx.isCurrent()) renderStats();
  };

  const visibleItems = (): Asset[] => {
    return items.filter((a) => {
      if (category === "custom" && a.category.toLowerCase() !== "custom") return false;
      if (pack !== "all" && a.pack !== pack) return false;
      return true;
    });
  };

  const refreshPackOptions = (): void => {
    const unique = Array.from(new Set(items.map((a) => a.pack).filter(Boolean))).sort();
    const current = pack;
    replace(packSelect, h("option", { text: "All packs", attrs: { value: "all" } }), unique.map((p) => h("option", { text: p, attrs: { value: p } })));
    packSelect.value = unique.includes(current) ? current : "all";
    pack = packSelect.value;
  };

  const clearFilters = (): void => {
    category = "all";
    pack = "all";
    query = "";
    searchInput.value = "";
    clearSearch.hidden = true;
    for (const b of categoryButtons) b.setAttribute("aria-pressed", b.dataset.cat === "all" ? "true" : "false");
    packSelect.value = "all";
    void loadGrid(true);
  };

  const skeletonGrid = (): HTMLElement => {
    const g = h("div", { class: "skeleton-grid", attrs: { "aria-hidden": "true" } });
    for (let i = 0; i < 10; i++) {
      g.append(h("div", { class: "skeleton-card" }, h("div", { class: "skeleton skeleton-card__thumb" }), h("div", { class: "skeleton-card__lines" }, h("div", { class: "skeleton", style: { height: "11px", width: "72%" } }), h("div", { class: "skeleton", style: { height: "9px", width: "46%" } }))));
    }
    return g;
  };

  const renderGrid = (): void => {
    const vis = visibleItems();
    const site = store.selectedSite();
    const filtersActive = category !== "all" || pack !== "all" || query !== "";
    const loadedNote = items.length < total ? `${vis.length} shown · ${fmtNumber(items.length)} of ${fmtNumber(total)} loaded` : `${fmtNumber(vis.length)} ${vis.length === 1 ? "asset" : "assets"}`;
    countEl.textContent = filtersActive ? `${loadedNote} · filtered` : loadedNote;

    if (vis.length === 0) {
      replace(
        gridHost,
        h(
          "div",
          { class: "card" },
          emptyState({
            icon: "image",
            title: filtersActive ? "No assets match these filters" : scope === "site" ? "No uploads for this site yet" : "No assets yet",
            body: filtersActive
              ? "Try a broader search, another category, or clear the filters."
              : scope === "site"
                ? site
                  ? `Upload PNG, JPEG or WebP images for ${site.name}, or a ZIP archive of up to 200 images.`
                  : "Select a site in the top bar to see and add its uploads."
                : "Upload images for the selected site to extend the built-in packs.",
            action: filtersActive ? btn("Clear filters", { variant: "secondary", icon: "x", onClick: clearFilters }) : btn("Upload assets", { variant: "primary", icon: "upload", onClick: () => openUploadDialog(() => void refreshAll()) }),
          }),
        ),
      );
      return;
    }

    const grid = h("div", { class: "asset-grid" }, vis.map((a, i) => assetCard(a, i)));
    const more =
      items.length < total
        ? h(
            "div",
            { class: "asset-more" },
            (() => {
              const b = btn(`Load more (${fmtNumber(total - items.length)} remaining)`, { variant: "secondary", icon: "chevronDown" });
              b.addEventListener("click", () => void loadGrid(false));
              return b;
            })(),
          )
        : null;
    replace(gridHost, grid, more);
  };

  const assetCard = (a: Asset, index: number): HTMLElement => {
    const img = h("img", { attrs: { src: `/api/v1/assets/${encodeURIComponent(a.id)}/image`, alt: "", loading: index < 8 ? "eager" : "lazy", decoding: "async", draggable: "false" } });
    img.addEventListener(
      "error",
      () => {
        img.replaceWith(h("div", { class: "asset-placeholder" }, icon("image", 24)));
      },
      { once: true },
    );
    const badge = a.builtin ? h("span", { class: "asset-thumb__badge asset-thumb__badge--lock", title: "Built-in — read-only" }, icon("lock", 11)) : null;
    const thumb = h("div", { class: "asset-thumb" }, img, badge);
    if (!a.builtin) {
      const del = h("button", { class: "icon-btn asset-thumb__delete", attrs: { type: "button", title: "Delete upload", "aria-label": `Delete ${a.label || a.id}` } }, icon("trash", 15));
      del.addEventListener("click", () => void deleteAsset(a));
      thumb.append(del);
    }
    const dims = a.width > 0 && a.height > 0 ? `${a.width}×${a.height}` : "";
    const metaBits = [dims, fmtBytes(a.size_bytes), a.pack].filter(Boolean);
    return h(
      "article",
      { class: "asset-card", dataset: { assetId: a.id, builtin: String(a.builtin) } },
      thumb,
      h(
        "div",
        { class: "asset-body" },
        h("div", { class: "asset-label", text: a.label || a.id, title: a.label || a.id }),
        h("div", { class: "asset-tags" }, h("span", { class: "asset-tag", text: a.category || "uncategorised" }), h("span", { class: `asset-tag ${a.builtin ? "asset-tag--builtin" : "asset-tag--upload"}`, text: a.builtin ? "Built-in" : "Upload" })),
        h("div", { class: "asset-meta", title: metaBits.join(" · "), text: metaBits.join(" · ") }),
      ),
    );
  };

  const loadGrid = async (reset: boolean): Promise<void> => {
    const site = store.selectedSite();
    const mySeq = ++seq;
    if (scope === "site" && !site) {
      // No site selected: show the empty state instead of sending an invalid request.
      items = [];
      total = 0;
      if (reset) renderGrid();
      return;
    }
    if (reset) {
      items = [];
      total = 0;
      replace(gridHost, skeletonGrid());
    } else {
      if (loadingMore) return;
      loadingMore = true;
    }
    try {
      const res = await api.listAssets({
        site_id: scope === "builtin" ? undefined : site?.id,
        scope,
        category: category !== "all" && category !== "custom" ? category : undefined,
        q: query || undefined,
        limit: PAGE_SIZE,
        offset: reset ? 0 : items.length,
      });
      if (mySeq !== seq || !ctx.isCurrent()) return;
      items = reset ? res.assets : [...items, ...res.assets];
      total = res.total;
      refreshPackOptions();
      renderGrid();
    } catch (err) {
      if (mySeq !== seq || !ctx.isCurrent()) return;
      replace(gridHost, errorState(errorMessage(err), () => void loadGrid(true)));
    } finally {
      if (mySeq === seq) loadingMore = false;
    }
  };

  const refreshAll = async (): Promise<void> => {
    await Promise.all([loadGrid(true), loadStats()]);
  };

  // ---- Delete -------------------------------------------------------------
  const deleteAsset = async (a: Asset): Promise<void> => {
    const siteId = a.site_id || store.selectedSiteId;
    if (!siteId) return;
    const siteName = store.siteById(siteId)?.name ?? "this site";
    const ok = await confirmDialog({
      title: "Delete uploaded asset",
      danger: true,
      confirmLabel: "Delete asset",
      message: `“${a.label || a.id}” will be removed from ${siteName}. New image challenges will no longer use it.`,
    });
    if (!ok) return;
    try {
      await api.deleteAsset(a.id, siteId);
      toast("Asset deleted.", "success");
      await refreshAll();
    } catch (err) {
      toast(errorMessage(err), "error");
    }
  };

  // ---- Upload dialog ------------------------------------------------------
  const openUploadDialog = (onDone: () => void): void => {
    const sites = store.sites;
    const siteField = field({
      label: "Site",
      control: selectBox({ options: sites.map((s) => ({ value: s.id, label: s.name || s.id })), value: store.selectedSiteId ?? sites[0]?.id ?? "", attrs: { "aria-label": "Site for the upload" } }),
      hint: "Uploads belong to one site and are only used in that site’s image challenges.",
    });
    const siteSel = siteField.querySelector<HTMLSelectElement>("select")!;
    const categorySel = selectBox({ id: uid("up-cat"), options: CATEGORY_OPTIONS, value: "animals", attrs: { "aria-label": "Category" } });
    const packInput = input({ id: uid("up-pack"), placeholder: "e.g. product-photos", attrs: { maxlength: "64", autocomplete: "off" } });
    const labelInput = input({ id: uid("up-label"), placeholder: "e.g. Red bicycle", attrs: { maxlength: "120", autocomplete: "off" } });
    const fileInput = h("input", { class: "sr-only", attrs: { type: "file", accept: "image/png,image/jpeg,image/webp,.zip", "aria-label": "Choose a file to upload" } });
    const dropTitle = h("span", { class: "drop-zone__title" }, "Drop a PNG, JPEG, WebP or ZIP here, or ", h("u", { text: "browse" }));
    const dropZone = h("label", { class: "drop-zone" }, fileInput, h("span", { class: "drop-zone__icon" }, icon("upload", 19)), dropTitle, h("span", { class: "drop-zone__hint", text: "One file at a time. Images up to 5 MiB (4096 px max); ZIP archives up to 20 MiB with at most 200 images." }));
    const fileHost = h("div");
    const errorSlot = h("div");
    const resultHost = h("div");
    let file: File | null = null;

    const setFile = (f: File | null): void => {
      errorSlot.replaceChildren();
      if (f && f.size > MAX_UPLOAD_BYTES) {
        file = null;
        replace(fileHost);
        errorSlot.replaceChildren(callout("danger", "That file is too large", "The upload limit is 20 MB (ZIP archives) and 5 MiB per image. Choose a smaller file."));
        return;
      }
      file = f;
      if (!f) {
        replace(fileHost);
        return;
      }
      const remove = iconBtn("x", "Remove selected file", () => {
        file = null;
        fileInput.value = "";
        replace(fileHost);
      });
      replace(fileHost, h("div", { class: "file-chip" }, icon("image", 16), h("span", { class: "file-chip__name", text: f.name, title: f.name }), h("span", { class: "file-chip__meta", text: fmtBytes(f.size) }), remove));
    };
    fileInput.addEventListener("change", () => setFile(fileInput.files && fileInput.files[0] ? fileInput.files[0] : null));
    dropZone.addEventListener("dragover", (ev) => {
      ev.preventDefault();
      dropZone.classList.add("is-dragover");
    });
    dropZone.addEventListener("dragleave", () => dropZone.classList.remove("is-dragover"));
    dropZone.addEventListener("drop", (ev) => {
      ev.preventDefault();
      dropZone.classList.remove("is-dragover");
      const f = ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0];
      if (f) setFile(f);
    });

    const cancelBtn = btn("Cancel", { variant: "secondary" });
    const uploadBtn = btn("Upload asset", { variant: "primary", icon: "upload" });
    const modal = openModal({
      title: "Upload assets",
      size: "md",
      body: [
        h("p", { class: "confirm-text", text: "Add an image to the site’s own library, or import a ZIP archive of PNG, JPEG or WebP images. A ZIP with a pack.json manifest installs a multi-category pack: its categories, labels and credits win over the fields below. Files are validated by content on the server." }),
        h("div", { class: "form-grid" }, siteField, field({ label: "Category", control: categorySel, hint: "Used for plain images and ZIPS without a pack.json manifest." })),
        h("div", { class: "form-grid" }, field({ label: "Pack name", control: packInput, optional: true, hint: "Groups uploads together in the asset library." }), field({ label: "Label", control: labelInput, optional: true, hint: "Used for single images; ZIP imports use file names or the pack manifest." })),
        dropZone,
        fileHost,
        errorSlot,
        resultHost,
      ],
      footer: [cancelBtn, uploadBtn],
    });
    cancelBtn.addEventListener("click", () => modal.close());

    let busy = false;
    uploadBtn.addEventListener("click", async () => {
      if (busy) return;
      errorSlot.replaceChildren();
      if (!siteSel.value) {
        errorSlot.replaceChildren(callout("danger", "Choose a site", "Uploads belong to a site. Create a site first if the list is empty."));
        siteSel.focus();
        return;
      }
      if (!file) {
        errorSlot.replaceChildren(callout("danger", "Choose a file", "Select a PNG, JPEG, WebP image or a ZIP archive to upload."));
        fileInput.focus();
        return;
      }
      const form = new FormData();
      form.append("file", file, file.name);
      form.append("site_id", siteSel.value);
      form.append("category", categorySel.value);
      if (packInput.value.trim()) form.append("pack", packInput.value.trim());
      if (labelInput.value.trim()) form.append("label", labelInput.value.trim());
      busy = true;
      setBusy(uploadBtn, true);
      resultHost.replaceChildren();
      try {
        const res = await api.uploadAsset(form);
        busy = false;
        setBusy(uploadBtn, false);
        const parts: HTMLElement[] = [
          h("div", { class: "upload-result__stats" }, h("span", {}, h("strong", { text: String(res.imported) }), " imported"), h("span", {}, h("strong", { text: String(res.skipped) }), " skipped"), h("span", {}, h("strong", { text: String(res.errors.length) }), " errors")),
        ];
        if (res.errors.length > 0) parts.push(h("ul", { class: "upload-result__errors" }, res.errors.map((e) => h("li", { text: e }))));
        replace(resultHost, callout(res.imported > 0 && res.errors.length === 0 ? "ok" : res.imported > 0 ? "warn" : "danger", res.imported > 0 ? `Imported ${res.imported} ${res.imported === 1 ? "asset" : "assets"}` : "Nothing was imported", h("div", { class: "upload-result" }, parts)));
        if (res.imported > 0) {
          toast(`Imported ${res.imported} ${res.imported === 1 ? "asset" : "assets"}.`, "success");
          replace(uploadBtn, icon("upload", 16), "Upload more");
        } else {
          toast(res.errors[0] || "Nothing was imported.", "error");
        }
        file = null;
        fileInput.value = "";
        replace(fileHost);
        onDone();
      } catch (err) {
        busy = false;
        setBusy(uploadBtn, false);
        const msg = uploadError(err);
        errorSlot.replaceChildren(callout("danger", "Upload failed", msg));
        if (err instanceof ApiError && err.status === 429) toast(msg, "error");
      }
    });
    requestAnimationFrame(() => fileInput.focus());
  };

  page.append(head, statsHost, filterBar, gridHost);
  void loadGrid(true);
  void loadStats();
}
