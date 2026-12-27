export interface VerityError {
  code: string;
  message: string;
}

export interface VerityWidgetOptions {
  sitekey: string;
  action?: string;
  theme?: string;
  size?: string;
  colors?: Record<string, string>;
  accent?: string;
  shape?: "rounded" | "square" | "pill";
  density?: "compact" | "comfortable" | "spacious";
  position?: "bottom-right" | "bottom-left" | "top-right" | "top-left";
  trigger?: "inline" | "floating";
  radius?: number | string;
  font?: string;
  logo?: string;
  background?: string;
  branding?: boolean;
  locale?: string;
  apiBase?: string;
  preferredType?: string;
  verificationMode?: "checkbox" | "inline";
  reducedMotion?: boolean;
  callback?: (token: string) => void;
  expired?: () => void;
  error?: (err: VerityError) => void;
}

export interface VerityWidgetInstance {
  reset(): void;
  execute(): void;
  getResponse(): string;
  destroy(): void;
}

export interface VerityGlobal {
  render(target: string | HTMLElement, options: VerityWidgetOptions): VerityWidgetInstance;
  reset(target: string | HTMLElement): void;
  destroy(target: string | HTMLElement): void;
  getResponse(target: string | HTMLElement): string;
}

declare global {
  interface Window {
    Verity?: VerityGlobal;
  }
}

export const DEFAULT_API_BASE = "https://captcha.example.com";

const loaders = new Map<string, Promise<VerityGlobal>>();

function absoluteUrl(src: string): string {
  if (typeof document === "undefined") return src;
  try {
    return new URL(src, document.baseURI).href;
  } catch {
    return src;
  }
}

/**
 * Injects the Verity widget script once per URL and resolves with window.Verity.
 * Safe to call from multiple components; rejects on load failure.
 */
export function loadVerity(scriptSrc: string): Promise<VerityGlobal> {
  if (typeof window === "undefined" || typeof document === "undefined") {
    return Promise.reject(new Error("Verity widget can only be loaded in a browser"));
  }
  if (window.Verity) return Promise.resolve(window.Verity);

  const cached = loaders.get(scriptSrc);
  if (cached) return cached;

  const promise = new Promise<VerityGlobal>((resolve, reject) => {
    const existing = Array.from(document.scripts).find(
      (s) => s.src === absoluteUrl(scriptSrc) || s.getAttribute("src") === scriptSrc,
    );
    const script = existing ?? document.createElement("script");
    let settled = false;

    const cleanup = () => {
      script.removeEventListener("load", onLoad);
      script.removeEventListener("error", onError);
    };
    const fail = (message: string) => {
      if (settled) return;
      settled = true;
      cleanup();
      loaders.delete(scriptSrc);
      if (!existing) script.remove();
      reject(new Error(message));
    };
    const onLoad = () => {
      if (settled) return;
      const verity = window.Verity;
      if (!verity) {
        fail(`Verity widget script loaded from ${scriptSrc} but window.Verity is missing`);
        return;
      }
      settled = true;
      cleanup();
      resolve(verity);
    };
    const onError = () => fail(`Failed to load Verity widget script from ${scriptSrc}`);

    script.addEventListener("load", onLoad);
    script.addEventListener("error", onError);

    if (!existing) {
      script.src = scriptSrc;
      script.async = true;
      (document.head || document.documentElement).appendChild(script);
    } else if (window.Verity) {
      onLoad();
    } else if (existing.complete) {
      // The existing tag already finished (successfully or not) before this
      // loader attached, so no load/error event will fire again.
      fail(`Verity widget script ${scriptSrc} was already loaded but window.Verity is missing`);
    }
  });

  loaders.set(scriptSrc, promise);
  return promise;
}
