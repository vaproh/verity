<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import {
  DEFAULT_API_BASE,
  loadVerity,
  type VerityError,
  type VerityWidgetInstance,
  type VerityWidgetOptions,
} from "./verity";

const props = defineProps<{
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
}>();

const emit = defineEmits<{
  verify: [token: string];
  expired: [];
  error: [err: VerityError];
}>();

const container = ref<HTMLDivElement | null>(null);
let instance: VerityWidgetInstance | null = null;
let generation = 0;
let isMounted = false;

const resolvedScriptSrc = computed(
  () => props.scriptSrc ?? `${(props.apiBase || DEFAULT_API_BASE).replace(/\/+$/, "")}/widget.js`,
);

const optionsKey = computed(() =>
  JSON.stringify([
    props.sitekey,
    props.action,
    props.theme,
    props.size,
    props.colors,
    props.accent,
    props.shape,
    props.density,
    props.position,
    props.trigger,
    props.radius,
    props.font,
    props.logo,
    props.background,
    props.branding,
    props.locale,
    props.apiBase,
    props.preferredType,
    props.verificationMode,
    props.reducedMotion,
    resolvedScriptSrc.value,
  ]),
);

async function mountWidget() {
  const el = container.value;
  if (!el) return;
  const gen = ++generation;
  if (instance) {
    instance.destroy();
    instance = null;
  }

  const options: VerityWidgetOptions = { sitekey: props.sitekey };
  if (props.action !== undefined) options.action = props.action;
  if (props.theme !== undefined) options.theme = props.theme;
  if (props.size !== undefined) options.size = props.size;
  if (props.colors !== undefined) options.colors = props.colors;
  if (props.accent !== undefined) options.accent = props.accent;
  if (props.shape !== undefined) options.shape = props.shape;
  if (props.density !== undefined) options.density = props.density;
  if (props.position !== undefined) options.position = props.position;
  if (props.trigger !== undefined) options.trigger = props.trigger;
  if (props.radius !== undefined) options.radius = props.radius;
  if (props.font !== undefined) options.font = props.font;
  if (props.logo !== undefined) options.logo = props.logo;
  if (props.background !== undefined) options.background = props.background;
  if (props.branding !== undefined) options.branding = props.branding;
  if (props.locale !== undefined) options.locale = props.locale;
  if (props.apiBase !== undefined) options.apiBase = props.apiBase;
  if (props.preferredType !== undefined) options.preferredType = props.preferredType;
  if (props.verificationMode !== undefined) options.verificationMode = props.verificationMode;
  if (props.reducedMotion !== undefined) options.reducedMotion = props.reducedMotion;
  options.callback = (token: string) => emit("verify", token);
  options.expired = () => emit("expired");
  options.error = (err: VerityError) => emit("error", err);

  try {
    const verity = await loadVerity(resolvedScriptSrc.value);
    if (gen !== generation) return;
    instance = verity.render(el, options);
  } catch (err: unknown) {
    if (gen !== generation) return;
    emit("error", {
      code: "script_load_failed",
      message: err instanceof Error ? err.message : String(err),
    });
  }
}

onMounted(() => {
  isMounted = true;
  void mountWidget();
});

watch(optionsKey, () => {
  if (isMounted) void mountWidget();
});

onBeforeUnmount(() => {
  isMounted = false;
  generation++;
  if (instance) {
    instance.destroy();
    instance = null;
  }
});

function reset() {
  const inst = instance;
  if (inst) inst.reset();
  else if (container.value && typeof window !== "undefined") window.Verity?.reset(container.value);
}

function execute() {
  instance?.execute();
}

function getResponse(): string {
  const inst = instance;
  if (inst) return inst.getResponse() ?? "";
  if (container.value && typeof window !== "undefined") {
    return window.Verity?.getResponse(container.value) ?? "";
  }
  return "";
}

defineExpose({ reset, execute, getResponse });
</script>

<template>
  <div ref="container" :class="className"></div>
</template>
