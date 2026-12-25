// Global app state: signed-in admin, sites and the selected site.
// The selection is persisted in localStorage; CSRF tokens never are.

import { api } from "./api";
import type { Me, SiteItem } from "./data";

const STORAGE_KEY = "verity.selectedSite";

type Listener = () => void;

class Store {
  me: Me | null = null;
  sites: SiteItem[] = [];
  selectedSiteId: string | null = null;
  private listeners = new Set<Listener>();

  subscribe(fn: Listener): () => void {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  private emit(): void {
    for (const fn of [...this.listeners]) fn();
  }

  private readStored(): string | null {
    try {
      return window.localStorage.getItem(STORAGE_KEY);
    } catch {
      return null;
    }
  }

  private writeStored(id: string | null): void {
    try {
      if (id) window.localStorage.setItem(STORAGE_KEY, id);
      else window.localStorage.removeItem(STORAGE_KEY);
    } catch {
      // storage can be unavailable (private mode); selection still works in memory
    }
  }

  setMe(me: Me | null): void {
    this.me = me;
    this.emit();
  }

  async loadSites(signal?: AbortSignal): Promise<SiteItem[]> {
    const sites = await api.listSites(signal);
    this.sites = sites;
    this.reconcileSelection();
    this.emit();
    return sites;
  }

  private reconcileSelection(): void {
    const ids = new Set(this.sites.map((s) => s.id));
    if (this.selectedSiteId && ids.has(this.selectedSiteId)) return;
    const stored = this.readStored();
    if (stored && ids.has(stored)) {
      this.selectedSiteId = stored;
      return;
    }
    this.selectedSiteId = this.sites[0]?.id ?? null;
    this.writeStored(this.selectedSiteId);
  }

  selectSite(id: string | null): void {
    if (id !== null && !this.sites.some((s) => s.id === id)) return;
    if (this.selectedSiteId === id) return;
    this.selectedSiteId = id;
    this.writeStored(id);
    this.emit();
  }

  selectedSite(): SiteItem | null {
    return this.sites.find((s) => s.id === this.selectedSiteId) ?? null;
  }

  siteById(id: string): SiteItem | null {
    return this.sites.find((s) => s.id === id) ?? null;
  }

  upsertSite(site: Partial<SiteItem> & { id: string }): void {
    const idx = this.sites.findIndex((s) => s.id === site.id);
    if (idx >= 0) {
      const prev = this.sites[idx]!;
      this.sites[idx] = {
        ...prev,
        ...site,
        public_key: site.public_key || prev.public_key,
        stats: site.stats ?? prev.stats,
        stats_known: site.stats ? true : site.stats_known ?? prev.stats_known,
      };
    } else {
      this.sites.push({
        id: site.id,
        name: site.name ?? "Site",
        created_at: site.created_at ?? new Date().toISOString(),
        updated_at: site.updated_at ?? new Date().toISOString(),
        public_key: site.public_key ?? "",
        stats: site.stats ?? { requests_24h: 0, verified_24h: 0, passive_24h: 0 },
        stats_known: site.stats ? true : site.stats_known ?? false,
      });
    }
    this.reconcileSelection();
    this.emit();
  }

  removeSite(id: string): void {
    this.sites = this.sites.filter((s) => s.id !== id);
    if (this.selectedSiteId === id) this.selectedSiteId = null;
    this.reconcileSelection();
    this.emit();
  }

  clear(): void {
    this.me = null;
    this.sites = [];
    this.selectedSiteId = null;
    this.emit();
  }
}

export const store = new Store();
