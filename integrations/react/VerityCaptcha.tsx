import * as React from "react";
import type {
  VerityError,
  VerityGlobal,
  VerityWidgetInstance,
  VerityWidgetOptions,
} from "./types";

export type {
  VerityError,
  VerityGlobal,
  VerityWidgetInstance,
  VerityWidgetOptions,
} from "./types";

const DEFAULT_API_BASE = "https://captcha.example.com";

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

export interface VerityCaptchaHandle {
  reset(): void;
  execute(): void;
  getResponse(): string;
}

export interface VerityCaptchaProps {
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
  scriptSrc?: string;
  className?: string;
  style?: React.CSSProperties;
  onVerify?: (token: string) => void;
  onExpired?: () => void;
  onError?: (err: VerityError) => void;
  onReady?: (instance: VerityWidgetInstance) => void;
}

export const VerityCaptcha = React.forwardRef<VerityCaptchaHandle, VerityCaptchaProps>(
  function VerityCaptcha(props, ref) {
    const {
      sitekey,
      action,
      theme,
      size,
      colors,
      accent,
      shape,
      density,
      position,
      trigger,
      radius,
      font,
      logo,
      background,
      branding,
      locale,
      apiBase,
      preferredType,
      verificationMode,
      reducedMotion,
      scriptSrc,
      className,
      style,
    } = props;

    const containerRef = React.useRef<HTMLDivElement>(null);
    const instanceRef = React.useRef<VerityWidgetInstance | null>(null);
    const callbacksRef = React.useRef({
      onVerify: props.onVerify,
      onExpired: props.onExpired,
      onError: props.onError,
      onReady: props.onReady,
    });
    callbacksRef.current = {
      onVerify: props.onVerify,
      onExpired: props.onExpired,
      onError: props.onError,
      onReady: props.onReady,
    };

    React.useImperativeHandle(
      ref,
      () => ({
        reset() {
          const inst = instanceRef.current;
          if (inst) inst.reset();
          else if (containerRef.current && typeof window !== "undefined") {
            window.Verity?.reset(containerRef.current);
          }
        },
        execute() {
          instanceRef.current?.execute();
        },
        getResponse() {
          const inst = instanceRef.current;
          if (inst) return inst.getResponse() ?? "";
          if (containerRef.current && typeof window !== "undefined") {
            return window.Verity?.getResponse(containerRef.current) ?? "";
          }
          return "";
        },
      }),
      [],
    );

    const resolvedScriptSrc =
      scriptSrc ?? `${(apiBase || DEFAULT_API_BASE).replace(/\/+$/, "")}/widget.js`;

    const optionsKey = JSON.stringify([
      sitekey,
      action,
      theme,
      size,
      colors,
      accent,
      shape,
      density,
      position,
      trigger,
      radius,
      font,
      logo,
      background,
      branding,
      locale,
      apiBase,
      preferredType,
      verificationMode,
      reducedMotion,
    ]);

    React.useEffect(() => {
      const el = containerRef.current;
      if (!el) return;
      let cancelled = false;
      let instance: VerityWidgetInstance | null = null;

      const options: VerityWidgetOptions = { sitekey };
      if (action !== undefined) options.action = action;
      if (theme !== undefined) options.theme = theme;
      if (size !== undefined) options.size = size;
      if (colors !== undefined) options.colors = colors;
      if (accent !== undefined) options.accent = accent;
      if (shape !== undefined) options.shape = shape;
      if (density !== undefined) options.density = density;
      if (position !== undefined) options.position = position;
      if (trigger !== undefined) options.trigger = trigger;
      if (radius !== undefined) options.radius = radius;
      if (font !== undefined) options.font = font;
      if (logo !== undefined) options.logo = logo;
      if (background !== undefined) options.background = background;
      if (branding !== undefined) options.branding = branding;
      if (locale !== undefined) options.locale = locale;
      if (apiBase !== undefined) options.apiBase = apiBase;
      if (preferredType !== undefined) options.preferredType = preferredType;
      if (verificationMode !== undefined) options.verificationMode = verificationMode;
      if (reducedMotion !== undefined) options.reducedMotion = reducedMotion;
      options.callback = (token: string) => {
        callbacksRef.current.onVerify?.(token);
      };
      options.expired = () => {
        callbacksRef.current.onExpired?.();
      };
      options.error = (err: VerityError) => {
        callbacksRef.current.onError?.(err);
      };

      loadVerity(resolvedScriptSrc)
        .then((verity) => {
          if (cancelled) return;
          instance = verity.render(el, options);
          instanceRef.current = instance;
          callbacksRef.current.onReady?.(instance);
        })
        .catch((err: unknown) => {
          if (cancelled) return;
          callbacksRef.current.onError?.({
            code: "script_load_failed",
            message: err instanceof Error ? err.message : String(err),
          });
        });

      return () => {
        cancelled = true;
        if (instance) {
          instance.destroy();
          instance = null;
        }
        instanceRef.current = null;
      };
      // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [optionsKey, resolvedScriptSrc]);

    return <div ref={containerRef} className={className} style={style} />;
  },
);

export default VerityCaptcha;
