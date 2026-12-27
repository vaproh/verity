<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import {
    DEFAULT_API_BASE,
    loadVerity,
    type VerityError,
    type VerityWidgetInstance,
    type VerityWidgetOptions,
  } from "./verity";

  export let sitekey: string;
  export let action: string | undefined = undefined;
  export let theme: string | undefined = undefined;
  export let size: string | undefined = undefined;
  export let colors: Record<string, string> | undefined = undefined;
  export let accent: string | undefined = undefined;
  export let shape: "rounded" | "square" | "pill" | undefined = undefined;
  export let density: "compact" | "comfortable" | "spacious" | undefined = undefined;
  export let position: "bottom-right" | "bottom-left" | "top-right" | "top-left" | undefined = undefined;
  export let trigger: "inline" | "floating" | undefined = undefined;
  export let radius: number | string | undefined = undefined;
  export let font: string | undefined = undefined;
  export let logo: string | undefined = undefined;
  export let background: string | undefined = undefined;
  export let branding: boolean | undefined = undefined;
  export let locale: string | undefined = undefined;
  export let apiBase: string | undefined = undefined;
  export let preferredType: string | undefined = undefined;
  export let verificationMode: "checkbox" | "inline" | undefined = undefined;
  export let reducedMotion: boolean | undefined = undefined;
  export let scriptSrc: string | undefined = undefined;
  export let onVerify: ((token: string) => void) | undefined = undefined;
  export let onExpired: (() => void) | undefined = undefined;
  export let onError: ((err: VerityError) => void) | undefined = undefined;

  let className: string | undefined = undefined;
  export { className as class };

  let container: HTMLDivElement;
  let instance: VerityWidgetInstance | null = null;
  let mounted = false;
  let generation = 0;

  $: resolvedScriptSrc =
    scriptSrc ?? `${(apiBase || DEFAULT_API_BASE).replace(/\/+$/, "")}/widget.js`;

  $: optionsKey = JSON.stringify([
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
    resolvedScriptSrc,
  ]);

  async function mountWidget() {
    if (!container) return;
    const gen = ++generation;
    if (instance) {
      instance.destroy();
      instance = null;
    }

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
    options.callback = (token: string) => onVerify?.(token);
    options.expired = () => onExpired?.();
    options.error = (err: VerityError) => onError?.(err);

    try {
      const verity = await loadVerity(resolvedScriptSrc);
      if (gen !== generation) return;
      instance = verity.render(container, options);
    } catch (err: unknown) {
      if (gen !== generation) return;
      onError?.({
        code: "script_load_failed",
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }

  // Re-render whenever the sitekey, visual options or script URL change after mount.
  $: if (mounted) {
    optionsKey;
    mountWidget();
  }

  onMount(() => {
    mounted = true;
  });

  onDestroy(() => {
    mounted = false;
    generation++;
    if (instance) {
      instance.destroy();
      instance = null;
    }
  });

  export function reset(): void {
    const inst = instance;
    if (inst) inst.reset();
    else if (container && typeof window !== "undefined") window.Verity?.reset(container);
  }

  export function execute(): void {
    instance?.execute();
  }

  export function getResponse(): string {
    const inst = instance;
    if (inst) return inst.getResponse() ?? "";
    if (container && typeof window !== "undefined") {
      return window.Verity?.getResponse(container) ?? "";
    }
    return "";
  }
</script>

<div bind:this={container} class={className}></div>
