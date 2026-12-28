// Pure routing table and hash parsing. No DOM access.

export const CONSOLE_PAGES = [
  "overview",
  "analytics",
  "accounts",
  "sites",
  "keys",
  "challenges",
  "appearance",
  "intelligence",
  "assets",
  "access",
  "integrations",
  "devices",
  "security",
] as const;

export type ConsolePage = (typeof CONSOLE_PAGES)[number];
export type RouteName = ConsolePage | "login";

export interface Route {
  /** Resolved page. Unknown hashes resolve to "overview". */
  page: RouteName;
  /** False when the hash was empty or did not name a known page. */
  known: boolean;
  /** The raw hash the route was resolved from. */
  raw: string;
}

export interface NavItem {
  page: ConsolePage;
  label: string;
  icon: string;
  scoped: boolean;
}

export interface NavGroup {
  label: string;
  items: NavItem[];
}

export const NAV_GROUPS: NavGroup[] = [
  {
    label: "Monitor",
    items: [
      { page: "overview", label: "Overview", icon: "overview", scoped: false },
      { page: "analytics", label: "Analytics", icon: "analytics", scoped: true },
      { page: "accounts", label: "Accounts", icon: "accounts", scoped: true },
    ],
  },
  {
    label: "Configure",
    items: [
      { page: "sites", label: "Sites", icon: "sites", scoped: false },
      { page: "keys", label: "API keys", icon: "keys", scoped: true },
      { page: "challenges", label: "Challenges", icon: "challenges", scoped: true },
      { page: "appearance", label: "Appearance", icon: "appearance", scoped: true },
      { page: "intelligence", label: "Browser intelligence", icon: "intelligence", scoped: true },
      { page: "assets", label: "Assets", icon: "assets", scoped: false },
      { page: "access", label: "Access", icon: "lock", scoped: true },
    ],
  },
  {
    label: "System",
    items: [
      { page: "integrations", label: "Integrations", icon: "integrations", scoped: false },
      { page: "devices", label: "Devices", icon: "devices", scoped: false },
      { page: "security", label: "Security", icon: "security", scoped: false },
    ],
  },
];

export const PAGE_META: Record<RouteName, { title: string; group: string }> = {
  login: { title: "Sign in", group: "Console" },
  overview: { title: "Overview", group: "Monitor" },
  analytics: { title: "Analytics", group: "Monitor" },
  accounts: { title: "Accounts", group: "Monitor" },
  sites: { title: "Sites", group: "Configure" },
  keys: { title: "API keys", group: "Configure" },
  challenges: { title: "Challenges", group: "Configure" },
  appearance: { title: "Appearance", group: "Configure" },
  intelligence: { title: "Browser intelligence", group: "Configure" },
  assets: { title: "Assets", group: "Configure" },
  access: { title: "Access", group: "Configure" },
  integrations: { title: "Integrations", group: "System" },
  devices: { title: "Devices", group: "System" },
  security: { title: "Security", group: "System" },
};

const PAGE_SET = new Set<string>(CONSOLE_PAGES);

/** "#/sites" → { page: "sites", known: true }. Unknown or empty → overview. */
export function parseRoute(hash: string): Route {
  const raw = (hash ?? "").trim();
  let path = raw.replace(/^#\/?/, "").split(/[?&]/)[0] ?? "";
  path = path.replace(/\/+$/, "").toLowerCase();
  if (path === "") return { page: "overview", known: raw === "#/overview" || raw === "#/overview/" || raw === "" || raw === "#" || raw === "#/", raw };
  if (path === "login") return { page: "login", known: true, raw };
  if (PAGE_SET.has(path)) return { page: path as ConsolePage, known: true, raw };
  return { page: "overview", known: false, raw };
}

/** Canonical hash for a page. */
export function routeHash(page: RouteName): string {
  return `#/${page}`;
}

/** Pages that read or write the globally selected site. */
export function isSiteScoped(page: RouteName): boolean {
  if (page === "login") return false;
  for (const group of NAV_GROUPS) {
    const item = group.items.find((i) => i.page === page);
    if (item) return item.scoped;
  }
  return false;
}
