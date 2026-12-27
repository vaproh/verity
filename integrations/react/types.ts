export interface VerityError {
  code: string;
  message: string;
}

export interface VerityWidgetOptions {
  sitekey: string;
  action?: string;
  theme?: "auto" | "light" | "dark" | (string & {});
  size?: "compact" | "normal" | "expanded" | (string & {});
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
