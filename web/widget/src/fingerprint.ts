export interface Fingerprint {
  v: number;
  platform: string;
  tz: string;
  langs: string;
  lang: string;
  screen: string;
  hw: number;
  mem: number;
  touch: number;
  webdriver: boolean;
  canvas: string;
  webgl: string;
  colorDepth: number;
  trusted: number;
  ptr: number;
  key: number;
  focus: number;
  vis: number;
  elapsed: number;
}

export interface BehaviorSummary {
  trusted: number;
  ptr: number;
  key: number;
  focus: number;
  vis: number;
  elapsed: number;
}

export interface BehaviorTracker {
  snapshot(): BehaviorSummary;
  destroy(): void;
}

const BEHAVIOR_ELAPSED_CAP_MS = 600000;

function bucket4(n: number): number {
  return n < 2 ? 0 : n < 10 ? 1 : n < 40 ? 2 : 3;
}

function nowMs(): number {
  try {
    if (typeof performance !== "undefined" && performance.now) return performance.now();
  } catch {
    /* ignore */
  }
  return Date.now();
}

/** Collects aggregate-only interaction statistics; raw coordinates and keys are never stored. */
export function createBehaviorTracker(): BehaviorTracker {
  const started = nowMs();
  let pointerDown = 0;
  let pointerTrusted = 0;
  let keyDown = 0;
  let keyTrusted = 0;
  let keyTicks = 0;
  let ptrTicks = 0;
  let focusEvents = 0;
  let destroyed = false;
  let visibility = "visible";
  let visibleSince = started;
  let visibleAccum = 0;

  const readVisibility = (): string => {
    try {
      if (typeof document !== "undefined" && document.visibilityState) return document.visibilityState;
    } catch {
      /* ignore */
    }
    return "visible";
  };

  const onPointerDown = (ev: Event) => {
    pointerDown++;
    if (ev.isTrusted === true) {
      pointerTrusted++;
      ptrTicks++;
    }
  };
  const onPointerMove = (ev: Event) => {
    if (ev.isTrusted === true) ptrTicks++;
  };
  const onKeyDown = (ev: Event) => {
    keyDown++;
    if (ev.isTrusted === true) {
      keyTrusted++;
      keyTicks++;
    }
  };
  const onVisibility = () => {
    focusEvents++;
    const next = readVisibility();
    if (next !== visibility) {
      const t = nowMs();
      if (visibility !== "hidden") visibleAccum += Math.max(0, t - visibleSince);
      if (next !== "hidden") visibleSince = t;
      visibility = next;
    }
  };
  const onFocusBlur = () => {
    focusEvents++;
  };

  visibility = readVisibility();
  visibleSince = started;

  const listeners: Array<[EventTarget | null, string, (ev: Event) => void]> = [];
  const listen = (target: EventTarget | null, type: string, fn: (ev: Event) => void) => {
    if (!target || typeof target.addEventListener !== "function") return;
    try {
      target.addEventListener(type, fn, { passive: true });
      listeners.push([target, type, fn]);
    } catch {
      try {
        target.addEventListener(type, fn);
        listeners.push([target, type, fn]);
      } catch {
        /* ignore */
      }
    }
  };
  try {
    if (typeof window !== "undefined") {
      listen(window, "pointerdown", onPointerDown);
      listen(window, "pointermove", onPointerMove);
      listen(window, "keydown", onKeyDown);
      listen(window, "blur", onFocusBlur);
      listen(window, "focus", onFocusBlur);
    }
    if (typeof document !== "undefined") {
      listen(document, "visibilitychange", onVisibility);
    }
  } catch {
    /* ignore */
  }

  return {
    snapshot(): BehaviorSummary {
      let vis = 2;
      let elapsed = Math.max(0, Math.floor(nowMs() - started));
      if (elapsed > BEHAVIOR_ELAPSED_CAP_MS) elapsed = BEHAVIOR_ELAPSED_CAP_MS;
      try {
        const cur = readVisibility();
        if (cur !== visibility) {
          const t = nowMs();
          if (visibility !== "hidden") visibleAccum += Math.max(0, t - visibleSince);
          if (cur !== "hidden") visibleSince = t;
          visibility = cur;
        }
        const good = visibility !== "hidden" ? Math.max(0, nowMs() - visibleSince) : 0;
        const totalVisible = visibleAccum + good;
        const frac = elapsed > 0 ? totalVisible / elapsed : 1;
        vis = frac >= 2 / 3 ? 2 : frac >= 1 / 3 ? 1 : 0;
      } catch {
        vis = 2;
      }
      const seen = pointerDown + keyDown;
      const trusted = seen > 0 ? Math.min(100, Math.max(0, Math.round((pointerTrusted + keyTrusted) * 100 / seen))) : 0;
      return {
        trusted,
        ptr: bucket4(ptrTicks),
        key: bucket4(keyTicks),
        focus: bucket4(focusEvents),
        vis,
        elapsed,
      };
    },
    destroy() {
      if (destroyed) return;
      destroyed = true;
      for (const [target, type, fn] of listeners) {
        try {
          target!.removeEventListener(type, fn);
        } catch {
          /* ignore */
        }
      }
      listeners.length = 0;
    },
  };
}

function boundedStr(v: unknown, max: number): string {
  if (typeof v !== "string") return "";
  return v.length > max ? v.slice(0, max) : v;
}

function boundedInt(v: unknown, max: number): number {
  const n = Number(v);
  if (!isFinite(n) || n < 0) return 0;
  return Math.min(max, Math.floor(n));
}

export function fnv1a32Hex(input: string): string {
  let h = 0x811c9dc5;
  const s = typeof input === "string" ? input : String(input ?? "");
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i) & 0xff;
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return (h >>> 0).toString(16).padStart(8, "0");
}

/** Best-effort, privacy-friendly browser fingerprint. Never throws; never sends raw canvas data. */
export function collectFingerprint(behavior?: BehaviorSummary): Fingerprint {
  const out: Fingerprint = {
    v: 1,
    platform: "",
    tz: "",
    langs: "",
    lang: "",
    screen: "0x0@1",
    hw: 0,
    mem: 0,
    touch: 0,
    webdriver: false,
    canvas: "",
    webgl: "",
    colorDepth: 0,
    trusted: behavior ? behavior.trusted : 0,
    ptr: behavior ? behavior.ptr : 0,
    key: behavior ? behavior.key : 0,
    focus: behavior ? behavior.focus : 0,
    vis: behavior ? behavior.vis : 0,
    elapsed: behavior ? behavior.elapsed : 0,
  };
  try {
    out.platform = boundedStr((navigator as any).platform || "", 128);
  } catch {
    /* ignore */
  }
  try {
    out.tz = boundedStr(Intl.DateTimeFormat().resolvedOptions().timeZone || "", 64);
  } catch {
    /* ignore */
  }
  try {
    const nav = navigator as any;
    if (nav.languages) out.langs = boundedStr(Array.from(nav.languages as ArrayLike<string>).slice(0, 6).join(","), 256);
    else out.langs = boundedStr(nav.language || "", 64);
    out.lang = boundedStr(nav.language || "", 32);
  } catch {
    /* ignore */
  }
  try {
    const win = typeof window !== "undefined" ? (window as any) : {};
    const sw = Number(screen.width);
    const sh = Number(screen.height);
    const dpr = Number(win.devicePixelRatio);
    out.screen = boundedStr(
      (isFinite(sw) ? Math.max(0, sw) : 0) + "x" + (isFinite(sh) ? Math.max(0, sh) : 0) + "@" + (isFinite(dpr) && dpr > 0 ? Math.min(16, dpr) : 1),
      40
    );
    out.colorDepth = boundedInt(screen.colorDepth, 128);
  } catch {
    /* ignore */
  }
  try {
    out.hw = boundedInt((navigator as any).hardwareConcurrency, 4096);
  } catch {
    /* ignore */
  }
  try {
    out.mem = boundedInt((navigator as any).deviceMemory, 4096);
  } catch {
    /* ignore */
  }
  try {
    out.touch = boundedInt((navigator as any).maxTouchPoints, 65535);
  } catch {
    /* ignore */
  }
  try {
    out.webdriver = (navigator as any).webdriver === true;
  } catch {
    /* ignore */
  }
  try {
    if (typeof document !== "undefined") {
      const c = document.createElement("canvas");
      c.width = 32;
      c.height = 16;
      const ctx = c.getContext("2d");
      if (ctx) {
        ctx.textBaseline = "top";
        ctx.font = "10px sans-serif";
        ctx.fillStyle = "#f60";
        ctx.fillRect(0, 0, 32, 16);
        ctx.fillStyle = "#069";
        ctx.fillText("Verity", 2, 2);
        const data = c.toDataURL();
        if (typeof data === "string" && data) out.canvas = "h" + fnv1a32Hex(data);
      }
    }
  } catch {
    /* canvas unavailable or blocked */
  }
  try {
    if (typeof document !== "undefined") {
      const c = document.createElement("canvas");
      const gl = (c.getContext("webgl") || c.getContext("experimental-webgl")) as any;
      if (gl) {
        const parts: string[] = [];
        try {
          const ext = gl.getExtension("WEBGL_debug_renderer_info");
          if (ext) {
            const r = gl.getParameter(ext.UNMASKED_RENDERER_WEBGL);
            const v = gl.getParameter(ext.UNMASKED_VENDOR_WEBGL);
            if (r !== undefined && r !== null) parts.push(String(r));
            if (v !== undefined && v !== null) parts.push(String(v));
          }
        } catch {
          /* ignore debug info */
        }
        if (!parts.length) {
          for (const p of [gl.VENDOR, gl.RENDERER, gl.VERSION, gl.SHADING_LANGUAGE_VERSION]) {
            try {
              const val = gl.getParameter(p);
              if (val !== undefined && val !== null) parts.push(String(val));
            } catch {
              /* ignore */
            }
          }
        }
        if (parts.length) out.webgl = "h" + fnv1a32Hex(parts.join("|"));
      }
    }
  } catch {
    /* webgl unavailable or blocked */
  }
  return out;
}
