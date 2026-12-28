// Hand-drawn inline SVG icon set (24px grid, 1.6px stroke) and the V-check brand mark.
// Markup is static and trusted; no external icon library.

export type IconName =
  | "overview"
  | "analytics"
  | "sites"
  | "keys"
  | "challenges"
  | "appearance"
  | "intelligence"
  | "assets"
  | "security"
  | "logout"
  | "user"
  | "plus"
  | "copy"
  | "check"
  | "x"
  | "trash"
  | "refresh"
  | "upload"
  | "search"
  | "chevronRight"
  | "chevronDown"
  | "external"
  | "menu"
  | "alert"
  | "info"
  | "clock"
  | "eye"
  | "shield"
  | "zap"
  | "code"
  | "sliders"
  | "arrowUpRight"
  | "lock"
  | "image"
  | "accounts"
  | "integrations"
  | "devices"
  | "download"
  | "arrowUp"
  | "arrowDown";

const ICONS: Record<IconName, string> = {
  overview:
    '<rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="4.5" rx="1.5"/><rect x="13.5" y="11" width="7" height="9.5" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/>',
  analytics: '<path d="M4 4v16h16"/><path d="M8.5 16v-4.5"/><path d="M12.5 16V7.5"/><path d="M16.5 16v-6.5"/>',
  sites: '<rect x="3" y="4.5" width="18" height="15" rx="2.5"/><path d="M3 9h18"/><path d="M6.2 6.8h.01"/><path d="M9 6.8h.01"/>',
  keys: '<circle cx="8" cy="15.5" r="3.5"/><path d="M10.6 13 19.5 4.1"/><path d="M15.8 7.8l3 3"/><path d="M13 10.6l2 2"/>',
  challenges: '<path d="M12 3.2 19 6v5.6c0 4.3-2.8 7.8-7 9.4-4.2-1.6-7-5.1-7-9.4V6z"/><path d="M8.8 12.1l2.2 2.2 4.3-4.6"/>',
  appearance:
    '<circle cx="12" cy="12" r="8.5"/><path d="M12 3.5a8.5 8.5 0 0 1 0 17z" fill="currentColor" stroke="none"/>',
  intelligence: '<path d="M3 12h4l2.4-7 4.2 14 2.4-7H21"/>',
  assets: '<rect x="3" y="4.5" width="18" height="15" rx="2.5"/><circle cx="8.5" cy="10" r="1.6"/><path d="M21 15.5l-4.8-4.8L8.5 19.5"/>',
  security:
    '<rect x="4.5" y="10.5" width="15" height="10" rx="2.5"/><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5"/><path d="M12 14.5v2.5"/>',
  logout: '<path d="M9.5 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h3.5"/><path d="M15.5 8l4 4-4 4"/><path d="M19.5 12H9.5"/>',
  user: '<circle cx="12" cy="8" r="3.6"/><path d="M4.8 20c.7-3.7 3.5-5.8 7.2-5.8s6.5 2.1 7.2 5.8"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  copy: '<rect x="8.5" y="8.5" width="11.5" height="11.5" rx="2.2"/><path d="M15.5 8.5V6.2A2.2 2.2 0 0 0 13.3 4H6.2A2.2 2.2 0 0 0 4 6.2v7.1a2.2 2.2 0 0 0 2.2 2.2h2.3"/>',
  check: '<path d="M4.8 12.6l4.6 4.6L19.4 7"/>',
  x: '<path d="M6 6l12 12M18 6L6 18"/>',
  trash:
    '<path d="M4 7h16"/><path d="M9.5 7V5.2A1.2 1.2 0 0 1 10.7 4h2.6a1.2 1.2 0 0 1 1.2 1.2V7"/><path d="M6.2 7l.9 12.1a1.6 1.6 0 0 0 1.6 1.4h6.6a1.6 1.6 0 0 0 1.6-1.4L17.8 7"/><path d="M10 11v6M14 11v6"/>',
  refresh: '<path d="M20.5 12a8.5 8.5 0 1 1-2.5-6"/><path d="M20.5 3.5v5h-5"/>',
  upload: '<path d="M12 16V4.5"/><path d="M7.2 9.2 12 4.4l4.8 4.8"/><path d="M4 16.5v2.3A1.7 1.7 0 0 0 5.7 20.5h12.6a1.7 1.7 0 0 0 1.7-1.7v-2.3"/>',
  search: '<circle cx="10.8" cy="10.8" r="6.3"/><path d="M15.6 15.6 20.5 20.5"/>',
  chevronRight: '<path d="M9 5.5l6.5 6.5L9 18.5"/>',
  chevronDown: '<path d="M5.5 9 12 15.5 18.5 9"/>',
  external: '<path d="M13.5 4.5h6v6"/><path d="M19.5 4.5 11 13"/><path d="M18 13.5v4.7a1.8 1.8 0 0 1-1.8 1.8H5.8A1.8 1.8 0 0 1 4 18.2V7.8A1.8 1.8 0 0 1 5.8 6h4.7"/>',
  menu: '<path d="M4 7h16M4 12h16M4 17h16"/>',
  alert: '<path d="M12 4 21.5 20.2h-19z"/><path d="M12 10v4.4"/><path d="M12 17.3h.01"/>',
  info: '<circle cx="12" cy="12" r="8.5"/><path d="M12 11v5"/><path d="M12 7.6h.01"/>',
  clock: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 1.8"/>',
  eye: '<path d="M2.5 12S6.2 5.5 12 5.5 21.5 12 21.5 12 17.8 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="2.8"/>',
  shield: '<path d="M12 3.2 19 6v5.6c0 4.3-2.8 7.8-7 9.4-4.2-1.6-7-5.1-7-9.4V6z"/>',
  zap: '<path d="M13 2.8 4.8 13.4h6l-1 7.8 8.4-10.8h-6z"/>',
  code: '<path d="M8 8l-4 4 4 4"/><path d="M16 8l4 4-4 4"/><path d="M13.6 5.2l-3.2 13.6"/>',
  sliders: '<path d="M4 7h9"/><path d="M17 7h3"/><path d="M4 17h3"/><path d="M11 17h9"/><circle cx="15" cy="7" r="2.2"/><circle cx="9" cy="17" r="2.2"/>',
  arrowUpRight: '<path d="M7 17 17 7"/><path d="M8 7h9v9"/>',
  lock: '<rect x="5" y="10.5" width="14" height="10" rx="2.2"/><path d="M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5"/><path d="M12 14.5v2.2"/>',
  image: '<rect x="3" y="4.5" width="18" height="15" rx="2.5"/><circle cx="8.5" cy="10" r="1.6"/><path d="M21 15.5l-4.8-4.8L8.5 19.5"/>',
  accounts: '<circle cx="9" cy="8" r="3.2"/><path d="M3.2 19.5c.6-3.1 3-5 5.8-5s5.2 1.9 5.8 5"/><circle cx="17.2" cy="9.2" r="2.4"/><path d="M16.2 14.7c2.4.2 4 1.8 4.5 4.3"/>',
  integrations: '<path d="M9.5 14.5 14.5 9.5"/><path d="M7.6 12.4 5.9 14a3.2 3.2 0 0 0 4.5 4.5l1.6-1.7"/><path d="M16.4 11.6 18.1 10a3.2 3.2 0 0 0-4.5-4.5l-1.6 1.7"/><path d="M4 4l3 .6"/><path d="M20 20l-3-.6"/>',
  devices: '<rect x="2.5" y="5" width="12.5" height="9.5" rx="1.8"/><path d="M6.2 18.5h5"/><path d="M8.8 14.5v4"/><rect x="16.5" y="8" width="5" height="10.5" rx="1.4"/><path d="M18.6 16h.8"/>',
  download: '<path d="M12 4v11"/><path d="M7.5 10.8 12 15.3l4.5-4.5"/><path d="M4.5 19.5h15"/>',
  arrowUp: '<path d="M12 19V5"/><path d="M6.5 10.5 12 5l5.5 5.5"/>',
  arrowDown: '<path d="M12 5v14"/><path d="M6.5 13.5 12 19l5.5-5.5"/>',
};

const SVG_NS = "http://www.w3.org/2000/svg";

export function icon(name: IconName, size = 20, cls = ""): SVGSVGElement {
  const el = document.createElementNS(SVG_NS, "svg");
  el.setAttribute("viewBox", "0 0 24 24");
  el.setAttribute("width", String(size));
  el.setAttribute("height", String(size));
  el.setAttribute("fill", "none");
  el.setAttribute("stroke", "currentColor");
  el.setAttribute("stroke-width", "1.6");
  el.setAttribute("stroke-linecap", "round");
  el.setAttribute("stroke-linejoin", "round");
  el.setAttribute("aria-hidden", "true");
  el.setAttribute("focusable", "false");
  if (cls) el.setAttribute("class", `icon ${cls}`);
  else el.setAttribute("class", "icon");
  el.innerHTML = ICONS[name] ?? "";
  return el;
}

/** The Verity "V-check" mark in a rounded indigo tile. */
export function brandMark(size = 30): SVGSVGElement {
  const el = document.createElementNS(SVG_NS, "svg");
  el.setAttribute("viewBox", "0 0 32 32");
  el.setAttribute("width", String(size));
  el.setAttribute("height", String(size));
  el.setAttribute("aria-hidden", "true");
  el.setAttribute("focusable", "false");
  el.setAttribute("class", "brand-mark");
  el.innerHTML =
    '<rect class="brand-mark__tile" width="32" height="32" rx="9"/><path d="M8.5 9.5 15.5 22 24.5 6.5" fill="none" stroke="#ffffff" stroke-width="2.8" stroke-linecap="round" stroke-linejoin="round"/>';
  return el;
}
