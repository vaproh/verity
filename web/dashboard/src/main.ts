// Verity console shell: boot, auth gate, hash router, sidebar, top bar, drawer.

import { ApiError, api, errorMessage, setUnauthorizedHandler } from "./api";
import { brandMark, icon } from "./icons";
import { NAV_GROUPS, PAGE_META, parseRoute, routeHash, type ConsolePage } from "./routes";
import { store } from "./store";
import { initTheme, themeControls } from "./theme";
import { h, loadingBlock, replace, trapTab } from "./ui";
import type { PageCtx, PageMount } from "./types";
import { renderLogin } from "./pages/login";
import { mount as mountOverview } from "./pages/overview";
import { mount as mountAnalytics } from "./pages/analytics";
import { mount as mountSites } from "./pages/sites";
import { mount as mountKeys } from "./pages/keys";
import { mount as mountChallenges } from "./pages/challenges";
import { mount as mountAppearance } from "./pages/appearance";
import { mount as mountIntelligence } from "./pages/intelligence";
import { mount as mountAssets } from "./pages/assets";
import { mount as mountAccess } from "./pages/access";
import { mount as mountSecurity } from "./pages/security";
import { mount as mountIntegrations } from "./pages/integrations";
import { mount as mountDevices } from "./pages/devices";
import { mount as mountAccounts } from "./pages/accounts";

initTheme();

const PAGE_MOUNTS: Record<ConsolePage, PageMount> = {
  overview: mountOverview,
  analytics: mountAnalytics,
  sites: mountSites,
  keys: mountKeys,
  challenges: mountChallenges,
  appearance: mountAppearance,
  intelligence: mountIntelligence,
  assets: mountAssets,
  access: mountAccess,
  integrations: mountIntegrations,
  devices: mountDevices,
  security: mountSecurity,
  accounts: mountAccounts,
};

interface Shell {
  root: HTMLElement;
  sidebar: HTMLElement;
  scrim: HTMLElement;
  topbar: HTMLElement;
  content: HTMLElement;
  topAction: HTMLElement;
  sitePicker: HTMLElement;
  siteSelect: HTMLSelectElement;
  siteSig: string;
  crumbGroup: HTMLElement;
  crumbPage: HTMLElement;
  navLinks: Map<ConsolePage, HTMLAnchorElement>;
  envChip: HTMLElement;
  adminName: HTMLElement;
  adminRole: HTMLElement;
  adminAvatar: HTMLElement;
  hamburger: HTMLButtonElement;
  footMeta: HTMLElement;
}

let shell: Shell | null = null;
let unsubStore: (() => void) | null = null;
let cleanupFns: (() => void)[] = [];
let mountSeq = 0;
let currentPage: ConsolePage | null = null;
let renderedSiteId: string | null = null;
let intendedHash: string | null = null;
let drawerOpen = false;
let firstRender = true;
let booted = false;

const appEl = (): HTMLElement => document.getElementById("app") as HTMLElement;
const mobileQuery = window.matchMedia("(max-width: 900px)");

function runCleanup(): void {
  const fns = cleanupFns;
  cleanupFns = [];
  for (const fn of fns.reverse()) {
    try {
      fn();
    } catch {
      // teardown must never block navigation
    }
  }
}

// ---------------------------------------------------------------------------
// Drawer (mobile navigation)
// ---------------------------------------------------------------------------

function applySidebarInert(): void {
  if (!shell) return;
  const hide = mobileQuery.matches && !drawerOpen;
  if (hide) shell.sidebar.setAttribute("inert", "");
  else shell.sidebar.removeAttribute("inert");
  if (!mobileQuery.matches && drawerOpen) closeDrawer(false);
}

function drawerKey(ev: KeyboardEvent): void {
  if (!shell || !drawerOpen) return;
  if (ev.key === "Escape") {
    ev.preventDefault();
    closeDrawer();
  } else if (ev.key === "Tab") {
    trapTab(shell.sidebar, ev);
  }
}

function openDrawer(): void {
  if (!shell || drawerOpen) return;
  drawerOpen = true;
  shell.root.classList.add("drawer-open");
  shell.scrim.hidden = false;
  shell.hamburger.setAttribute("aria-expanded", "true");
  shell.sidebar.removeAttribute("inert");
  document.addEventListener("keydown", drawerKey, true);
  requestAnimationFrame(() => {
    if (!shell || !drawerOpen) return;
    const first = shell.sidebar.querySelector<HTMLElement>(".nav-link[aria-current='page']") ?? shell.sidebar.querySelector<HTMLElement>(".nav-link") ?? shell.sidebar.querySelector<HTMLElement>("a, button");
    first?.focus();
  });
}

function closeDrawer(restoreFocus = true): void {
  if (!shell || !drawerOpen) return;
  drawerOpen = false;
  shell.root.classList.remove("drawer-open");
  shell.scrim.hidden = true;
  shell.hamburger.setAttribute("aria-expanded", "false");
  document.removeEventListener("keydown", drawerKey, true);
  applySidebarInert();
  if (restoreFocus) shell.hamburger.focus();
}

// ---------------------------------------------------------------------------
// Shell
// ---------------------------------------------------------------------------

function navLink(page: ConsolePage, label: string, iconName: Parameters<typeof icon>[0]): HTMLAnchorElement {
  const a = h("a", { class: "nav-link", attrs: { href: routeHash(page), "data-page": page } }, icon(iconName, 18), h("span", { text: label }));
  a.addEventListener("click", () => {
    if (drawerOpen) closeDrawer(false);
  });
  return a;
}

function buildShell(): void {
  if (shell) return;
  runCleanup();
  const app = appEl();
  const navLinks = new Map<ConsolePage, HTMLAnchorElement>();

  const envChip = h("span", { class: "env-chip", hidden: true }, h("span", { class: "env-chip__dot" }), h("span", { class: "env-chip__text" }));
  const adminName = h("div", { class: "admin-chip__name", text: "admin" });
  const adminRole = h("div", { class: "admin-chip__role", text: "Administrator" });
  const adminAvatar = h("span", { class: "admin-chip__avatar" }, icon("user", 16));
  const logoutBtn = h("button", { class: "icon-btn", attrs: { type: "button", "aria-label": "Sign out", title: "Sign out" } }, icon("logout", 18));
  logoutBtn.addEventListener("click", () => void handleLogout());
  const adminChip = h("div", { class: "admin-chip" }, adminAvatar, h("div", { class: "admin-chip__text" }, adminName, adminRole), logoutBtn);

  const nav = h("nav", { class: "sidebar__nav", attrs: { "aria-label": "Primary" } });
  for (const group of NAV_GROUPS) {
    const list = h("div", { class: "nav-group" }, h("div", { class: "nav-group__label", text: group.label }));
    for (const item of group.items) {
      const link = navLink(item.page, item.label, item.icon as Parameters<typeof icon>[0]);
      navLinks.set(item.page, link);
      list.append(link);
    }
    nav.append(list);
  }

  const brand = h(
    "a",
    { class: "sidebar__brand", attrs: { href: "#/overview" } },
    brandMark(30),
    h("span", { class: "brand-name", text: "Verity" }),
    h("span", { class: "brand-tag", text: "CONSOLE" }),
    h("span", { class: "brand-tag brand-tag--v3", text: "v3", title: "Verity v3 crypto core" }),
  );
  const sidebar = h(
    "aside",
    { class: "sidebar", id: "sidebar", attrs: { "aria-label": "Sidebar" } },
    brand,
    nav,
    h("div", { class: "sidebar__foot" }, themeControls(), envChip, adminChip),
  );

  const scrim = h("div", { class: "sidebar__scrim", hidden: true });
  scrim.addEventListener("click", () => closeDrawer());

  const hamburger = h("button", { class: "icon-btn hamburger", attrs: { type: "button", "aria-label": "Open navigation", "aria-controls": "sidebar", "aria-expanded": "false" } }, icon("menu", 20));
  hamburger.addEventListener("click", () => openDrawer());

  const crumbGroup = h("span", { class: "crumb-group", text: "Console" });
  const crumbPage = h("span", { class: "crumb-page", text: "Overview" });
  const crumbs = h("div", { class: "crumbs" }, crumbGroup, h("span", { class: "crumb-sep", text: "/" }), crumbPage);

  const siteSelect = h("select", { attrs: { "aria-label": "Selected site" } });
  siteSelect.addEventListener("change", () => {
    store.selectSite(siteSelect.value || null);
  });
  const sitePicker = h(
    "div",
    { class: "site-picker" },
    h("span", { class: "site-picker__label", text: "Site" }),
    h("div", { class: "site-picker__wrap" }, h("span", { class: "site-picker__dot" }), siteSelect, icon("chevronDown", 15)),
  );

  const topAction = h("div", { class: "top-action", id: "top-action" });
  const topbar = h("header", { class: "topbar" }, hamburger, crumbs, h("div", { class: "topbar__right" }, sitePicker, topAction));
  const content = h("main", { class: "content", id: "main", attrs: { tabindex: "-1" } });
  const footMeta = h("span", { text: "Verity console" });
  const footer = h("footer", { class: "app-foot" }, h("span", { text: "Verity · verification console" }), footMeta);
  const root = h("div", { class: "app-shell" }, sidebar, scrim, h("div", { class: "main-col" }, topbar, content, footer));
  app.replaceChildren(root);

  shell = { root, sidebar, scrim, topbar, content, topAction, sitePicker, siteSelect, siteSig: "\u0000unset", crumbGroup, crumbPage, navLinks, envChip, adminName, adminRole, adminAvatar, hamburger, footMeta };
  unsubStore = store.subscribe(() => syncShell());
  syncShell();
  applySidebarInert();
}

function syncShell(): void {
  const s = shell;
  if (!s) return;
  const me = store.me;

  // Environment chip + admin identity.
  const env = (me?.environment ?? "").trim();
  if (env) {
    s.envChip.hidden = false;
    s.envChip.classList.toggle("env-chip--warn", env.toLowerCase() !== "production");
    const txt = s.envChip.querySelector<HTMLElement>(".env-chip__text");
    if (txt) txt.textContent = env;
  } else {
    s.envChip.hidden = true;
  }
  s.adminName.textContent = me?.username ?? "admin";
  s.adminRole.textContent = "Administrator";
  s.adminAvatar.replaceChildren(icon("user", 16));
  s.footMeta.textContent = me?.version ? `Console v${me.version}` : "Verity console";

  // Site selector.
  const sig = store.sites.map((site) => `${site.id}\u0001${site.name}\u0001${site.public_key}`).join("\u0002");
  if (sig !== s.siteSig) {
    s.siteSig = sig;
    replace(
      s.siteSelect,
      store.sites.length === 0
        ? h("option", { text: "No sites yet", attrs: { value: "" } })
        : store.sites.map((site) => h("option", { text: site.name || site.id, attrs: { value: site.id } })),
    );
  }
  s.siteSelect.disabled = store.sites.length === 0;
  s.siteSelect.value = store.selectedSiteId ?? "";
  s.sitePicker.classList.toggle("site-picker--empty", store.sites.length === 0);
  s.topbar.classList.toggle("topbar--site", store.sites.length > 0);

  // Active nav link.
  for (const [page, link] of s.navLinks) {
    if (page === currentPage) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }

  // Selected site changed → reload the current page (except Sites, where
  // creating/deleting sites changes the selection while the page is open).
  if (store.selectedSiteId !== renderedSiteId) {
    renderedSiteId = store.selectedSiteId;
    if (currentPage && currentPage !== "sites") renderPage(currentPage);
  }
}

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------

function showLogin(notice?: string): void {
  runCleanup();
  if (unsubStore) {
    unsubStore();
    unsubStore = null;
  }
  shell = null;
  currentPage = null;
  renderedSiteId = null;
  drawerOpen = false;
  firstRender = true;
  // Notifications belong to the signed-in session; don't carry them onto the login screen.
  document.getElementById("toasts")?.replaceChildren();

  const route = parseRoute(location.hash);
  intendedHash = route.known && route.page !== "login" ? location.hash : null;
  if (location.hash && location.hash !== "#/login") {
    history.replaceState(null, "", "#/login");
  }
  document.title = "Sign in · Verity Console";
  renderLogin(appEl(), {
    notice,
    onSuccess: () => {
      void afterAuth(intendedHash);
    },
  });
}

async function afterAuth(intended: string | null): Promise<void> {
  try {
    const me = await api.me();
    store.setMe(me);
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) {
      showLogin("Your session ended. Sign in again to continue.");
      return;
    }
    // Fall back to the username from login when /me is temporarily unavailable.
    if (!store.me) store.setMe({ username: "admin", csrf_token: "", environment: "", version: "", base_url: "" });
    void err;
  }
  try {
    await store.loadSites();
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) return;
    if (err instanceof DOMException && err.name === "AbortError") return;
  }
  buildShell();
  const target = intended && parseRoute(intended).page !== "login" ? intended : "#/overview";
  if (location.hash === target) handleRoute();
  else location.hash = target;
}

function handleRoute(): void {
  if (!store.me || !shell) return;
  const route = parseRoute(location.hash);
  if (route.page === "login") {
    history.replaceState(null, "", "#/overview");
    renderPage("overview");
    return;
  }
  if (!route.known) {
    history.replaceState(null, "", routeHash(route.page));
  }
  renderPage(route.page);
}

function renderPage(page: ConsolePage): void {
  const s = shell;
  if (!s) return;
  runCleanup();
  safeCloseDrawer();
  mountSeq += 1;
  const seq = mountSeq;
  currentPage = page;
  renderedSiteId = store.selectedSiteId;

  const meta = PAGE_META[page];
  s.crumbGroup.textContent = meta.group;
  s.crumbPage.textContent = meta.title;
  document.title = `${meta.title} · Verity Console`;
  for (const [p, link] of s.navLinks) {
    if (p === page) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  s.topAction.replaceChildren();
  s.content.replaceChildren();

  const root = h("div", { class: "page-root", dataset: { page: page } });
  s.content.append(root);

  const ctx: PageCtx = {
    page,
    root,
    main: s.content,
    isCurrent: () => seq === mountSeq && shell !== null,
    setTopAction: (node) => {
      if (seq !== mountSeq) return;
      replace(s.topAction, node);
    },
    onCleanup: (fn) => {
      if (seq === mountSeq) cleanupFns.push(fn);
    },
    navigate: (target) => {
      if (target === currentPage && seq === mountSeq) renderPage(target);
      else location.hash = routeHash(target);
    },
    reload: () => renderPage(currentPage ?? page),
  };

  try {
    PAGE_MOUNTS[page](ctx);
  } catch (err) {
    root.replaceChildren(h("div", { class: "error-state", attrs: { role: "alert" } }, h("h3", { text: "Something went wrong" }), h("p", { text: errorMessage(err) })));
  }

  window.scrollTo(0, 0);
  if (!firstRender) {
    s.content.focus({ preventScroll: true });
  }
  firstRender = false;
}

function safeCloseDrawer(): void {
  if (drawerOpen) closeDrawer(false);
}

// ---------------------------------------------------------------------------
// Auth transitions
// ---------------------------------------------------------------------------

async function handleLogout(): Promise<void> {
  try {
    await api.logout();
  } catch {
    // The cookie may already be gone; still return to the sign-in screen.
  }
  store.clear();
  showLogin("You have been signed out.");
}

function handleUnauthorized(): void {
  if (!store.me) {
    if (shell) showLogin("Your session ended. Sign in again to continue.");
    return;
  }
  store.clear();
  showLogin("Your session ended. Sign in again to continue.");
}

// ---------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------

function renderBootError(message: string): void {
  const retry = h("button", { class: "btn btn-primary", attrs: { type: "button" } }, "Try again");
  retry.addEventListener("click", () => void boot());
  appEl().replaceChildren(
    h(
      "div",
      { class: "boot-screen" },
      h(
        "div",
        { class: "boot-card", attrs: { role: "alert" } },
        brandMark(34),
        h("h1", { text: "The console couldn’t reach Verity" }),
        h("p", { text: message }),
        h("p", { class: "small muted", text: "Check that the Verity server is running and that you are opening the console from the same origin." }),
        retry,
      ),
    ),
  );
}

async function boot(): Promise<void> {
  appEl().replaceChildren(h("div", { class: "boot-screen" }, loadingBlock("Loading the console…")));
  setUnauthorizedHandler(handleUnauthorized);
  const route = parseRoute(location.hash);
  const bootIntended = route.known && route.page !== "login" ? location.hash : null;
  try {
    const me = await api.me();
    store.setMe(me);
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) {
      showLogin();
      return;
    }
    renderBootError(errorMessage(err));
    return;
  }
  try {
    await store.loadSites();
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) {
      store.clear();
      showLogin();
      return;
    }
    // The shell will show the error state on pages that need data.
  }
  buildShell();
  const target = bootIntended ?? "#/overview";
  if (location.hash === target) handleRoute();
  else location.hash = target;
}

window.addEventListener("hashchange", () => {
  if (!store.me || !shell) return;
  handleRoute();
});

mobileQuery.addEventListener("change", () => {
  applySidebarInert();
});

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", () => {
    if (booted) return;
    booted = true;
    void boot();
  });
} else if (!booted) {
  booted = true;
  void boot();
}
