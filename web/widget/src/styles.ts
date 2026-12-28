/**
 * Theme defaults and the complete shadow-DOM stylesheet.
 *
 * Precedence (lowest -> highest):
 *   1. built-in theme defaults (below, light / dark via --d-* aliases)
 *   2. server site config, emitted as a :host rule inside the shadow <style>
 *   3. page CSS custom properties set on the host element (--v-primary, ...)
 *   4. explicit render() options, applied as inline styles on the host
 *
 * Dark mode + server colors: primary/success/error accents always apply.
 * Server background/text/border/muted colors are a light palette; in dark
 * mode they are ignored unless the site customized at least one of them away
 * from the API defaults (then the full server palette is honored so text and
 * background stay consistent). Explicit render() colors are always honored.
 */
export type ColorKey = "primary" | "background" | "text" | "border" | "muted" | "success" | "error";

export const API_DEFAULT_COLORS: Record<ColorKey, string> = {
  primary: "#6366f1",
  background: "#ffffff",
  text: "#18181b",
  border: "#e4e4e7",
  muted: "#71717a",
  success: "#16a34a",
  error: "#dc2626",
};

export const THEME = {
  light: {
    primary: "#4f46e5",
    background: "#ffffff",
    text: "#18181b",
    border: "#e4e4e7",
    muted: "#71717a",
    success: "#15803d",
    error: "#b91c1c",
    onPrimary: "#ffffff",
    onMark: "#ffffff",
  },
  dark: {
    primary: "#818cf8",
    background: "#0f172a",
    text: "#f1f5f9",
    border: "#334155",
    muted: "#94a3b8",
    success: "#4ade80",
    error: "#f87171",
    onPrimary: "#000000",
    onMark: "#000000",
  },
} as const;

export const DEFAULT_RADIUS = 12;

export const BASE_CSS = `
:host{all:initial;display:block;width:100%;box-sizing:border-box}
:host(.verity-size-compact){max-width:320px}
:host(.verity-size-normal){max-width:360px}
:host(.verity-size-expanded){max-width:420px}
.v-root{--d-p:${THEME.light.primary};--d-bg:${THEME.light.background};--d-tx:${THEME.light.text};--d-bd:${THEME.light.border};--d-mu:${THEME.light.muted};--d-ok:${THEME.light.success};--d-er:${THEME.light.error};--d-on-p:${THEME.light.onPrimary};--d-on-m:${THEME.light.onMark};--d-in:#ffffff;--d-sh:0 1px 2px rgba(16,24,40,.05),0 10px 28px -14px rgba(16,24,40,.22);--p:var(--v-primary,var(--d-p));--on-p:var(--v-on-primary,var(--d-on-p));--on-m:var(--v-on-mark,var(--d-on-m));--bg:var(--v-background,var(--d-bg));--tx:var(--v-text,var(--d-tx));--bd:var(--v-border,var(--d-bd));--mu:var(--v-muted,var(--d-mu));--ok:var(--v-success,var(--d-ok));--er:var(--v-error,var(--d-er));--in-bg:var(--v-input-background,var(--d-in));--card-bg:var(--v-card-background,var(--bg));--rad:var(--v-radius,var(--v-shape-radius,${DEFAULT_RADIUS}px));--font:var(--v-font,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif);--mono:var(--v-font-mono,ui-monospace,SFMono-Regular,Menlo,Consolas,monospace);box-sizing:border-box;display:block;width:100%;position:relative;overflow:hidden;background:var(--card-bg);border:1px solid var(--bd);border-radius:var(--rad);box-shadow:var(--d-sh);color:var(--tx);font-family:var(--font);font-size:14px;line-height:1.45;font-weight:400;letter-spacing:normal;text-align:left;-webkit-font-smoothing:antialiased}
.v-root[data-theme=dark]{--d-p:${THEME.dark.primary};--d-bg:${THEME.dark.background};--d-tx:${THEME.dark.text};--d-bd:${THEME.dark.border};--d-mu:${THEME.dark.muted};--d-ok:${THEME.dark.success};--d-er:${THEME.dark.error};--d-on-p:${THEME.dark.onPrimary};--d-on-m:${THEME.dark.onMark};--d-in:var(--bg);--d-in:color-mix(in srgb,var(--bg) 90%,var(--tx) 10%);--d-sh:0 1px 2px rgba(0,0,0,.35),0 16px 36px -16px rgba(0,0,0,.65)}
.v-root *,.v-root *::before,.v-root *::after{box-sizing:border-box}
.v-root [hidden]{display:none!important}
.v-root:focus{outline:none}
.v-root button:focus-visible,.v-root input:focus-visible{outline:2px solid var(--p);outline-offset:2px}
.v-head{display:flex;flex-direction:column;gap:10px;padding:18px 18px 0}
.v-brand{display:flex;align-items:center;gap:8px;min-width:0}
.v-mark{display:block;width:28px;height:28px;flex:none}
.v-logo{display:block;max-height:32px;max-width:180px;width:auto;height:auto;object-fit:contain}
.v-wordmark{font-size:15px;font-weight:700;letter-spacing:-.01em;line-height:1;color:var(--tx)}
.v-headtext{min-width:0;display:flex;flex-direction:column;gap:4px}
.v-title{margin:0;padding:0;font-size:17px;font-weight:600;line-height:1.25;letter-spacing:-.015em;color:var(--tx);display:flex;align-items:center;gap:6px;overflow-wrap:anywhere}
.v-title-check{display:inline-flex;flex:none;color:var(--ok)}
.v-title-check svg{display:block;width:17px;height:17px}
.v-hint{margin:0;font-size:12.5px;line-height:1.4;color:var(--mu)}
.v-body{display:flex;flex-direction:column;gap:12px;padding:14px 18px 16px}
.v-body:empty{display:none}
.v-foot{display:flex;align-items:center;justify-content:space-between;gap:8px;padding:0 18px 14px;font-size:11.5px;line-height:1.3;color:var(--mu)}
.v-branding{color:inherit;font:inherit;text-decoration:none;text-underline-offset:2px;border-radius:3px;cursor:pointer}
.v-branding:hover{text-decoration:underline}
.v-branding:focus-visible{text-decoration:underline;outline:2px solid var(--p);outline-offset:2px}
.v-meta{display:flex;align-items:center;gap:8px;margin-left:auto;font-variant-numeric:tabular-nums;white-space:nowrap}
.v-timer{font-family:var(--mono);font-size:.95em}
.v-root[data-size=compact] .v-head{flex-direction:row;align-items:center;justify-content:space-between;gap:10px;padding:10px 12px;min-height:44px}
.v-root[data-size=compact] .v-brand{gap:6px;flex:none}
.v-root[data-size=compact] .v-mark{width:24px;height:24px}
.v-root[data-size=compact] .v-wordmark{font-size:13.5px}
.v-root[data-size=compact] .v-logo{max-height:26px;max-width:130px}
.v-root[data-size=compact] .v-headtext{flex:1;align-items:flex-end;gap:0;min-width:0}
.v-root[data-size=compact] .v-title{font-size:12.5px;font-weight:500;justify-content:flex-end;text-align:right;line-height:1.25}
.v-root[data-size=compact] .v-body{padding:10px 12px 12px;gap:9px}
.v-root[data-size=compact] .v-foot{padding:0 12px 8px;font-size:10.5px}
.v-root[data-size=compact] .v-prompt{font-size:13.5px}
.v-root[data-size=expanded] .v-head{padding:22px 22px 0;gap:12px}
.v-root[data-size=expanded] .v-mark{width:32px;height:32px}
.v-root[data-size=expanded] .v-wordmark{font-size:16px}
.v-root[data-size=expanded] .v-title{font-size:20px}
.v-root[data-size=expanded] .v-hint{font-size:13px}
.v-root[data-size=expanded] .v-body{padding:18px 22px 20px;gap:14px}
.v-root[data-size=expanded] .v-foot{padding:0 22px 18px;font-size:12px}
.v-root[data-size=expanded] .v-prompt{font-size:16.5px}
.v-center{display:flex;align-items:center;gap:10px;min-height:28px;color:var(--tx);font-size:14px}
.v-spin{display:inline-block;width:20px;height:20px;flex:none;border-radius:50%;border:2.5px solid var(--bd);border-top-color:var(--p);animation:v-spin .75s linear infinite}
.v-spin-sm{display:inline-block;width:14px;height:14px;flex:none;border-radius:50%;border:2px solid currentColor;border-top-color:transparent;animation:v-spin .75s linear infinite}
@keyframes v-spin{to{transform:rotate(360deg)}}
.v-pow{display:flex;flex-direction:column;gap:10px}
.v-bar{height:4px;border-radius:99px;background:var(--bd);overflow:hidden;position:relative}
.v-bar i{display:block;height:100%;width:40%;background:linear-gradient(90deg,var(--p),var(--p) 60%,transparent);border-radius:inherit;animation:v-shimmer 1.15s ease-in-out infinite}
@keyframes v-shimmer{0%{transform:translateX(-130%)}100%{transform:translateX(300%)}}
.v-success{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:6px;padding:4px 0 6px;text-align:center;min-height:96px;animation:v-success-in .28s ease both}
@keyframes v-success-in{from{transform:translateY(5px)}to{transform:none}}
.v-checkmark{display:block;width:52px;height:52px;animation:v-pop .38s cubic-bezier(.2,1.4,.4,1) both}
@keyframes v-pop{from{transform:scale(.72)}to{transform:scale(1)}}
.v-checkmark .v-c{stroke-dasharray:145;stroke-dashoffset:0;animation:v-draw .5s ease both}
.v-checkmark .v-k{stroke-dasharray:34;stroke-dashoffset:0;animation:v-draw-k .3s .25s ease both}
@keyframes v-draw{from{stroke-dashoffset:145}}
@keyframes v-draw-k{from{stroke-dashoffset:34}}
.v-success-txt{font-size:14px;font-weight:600;color:var(--tx)}
.v-prompt{margin:0;font-size:15px;font-weight:500;line-height:1.4;color:var(--tx);overflow-wrap:anywhere}
.v-challenge{display:flex;flex-direction:column;gap:10px}
.v-state{display:flex;flex-direction:column;gap:12px}
.v-msg{margin:0;font-size:14px;line-height:1.45;color:var(--tx)}
.v-err{margin:0;font-size:13px;line-height:1.35;font-weight:500;color:var(--tx);display:flex;gap:6px;align-items:flex-start}
.v-err::before{content:"";flex:none;width:13px;height:13px;margin-top:2px;border-radius:50%;border:2px solid var(--er)}
.v-input{display:block;width:100%;height:46px;padding:0 12px;margin:0;border:1px solid var(--bd);border-radius:calc(var(--rad)*.62);background:var(--in-bg);color:var(--tx);font-family:inherit;font-size:16px;line-height:1.2;appearance:none;-webkit-appearance:none;transition:border-color .15s ease,box-shadow .15s ease}
.v-input:hover:not(:disabled){border-color:var(--mu)}
.v-input:focus{border-color:var(--p);box-shadow:0 0 0 3px rgba(127,127,127,.2)}
.v-input:disabled{opacity:.65}
.v-input[aria-invalid=true]{border-color:var(--er)}
.v-grid{display:grid;grid-template-columns:repeat(var(--v-cols,3),minmax(0,1fr));gap:8px}
.v-tile{position:relative;display:block;width:100%;aspect-ratio:1/1;min-width:0;margin:0;padding:0;border:1px solid var(--bd);border-radius:calc(var(--rad)*.62);background:var(--in-bg);overflow:hidden;cursor:pointer;appearance:none;-webkit-appearance:none;line-height:0;touch-action:manipulation;transition:transform .16s ease,border-color .16s ease,box-shadow .16s ease}
.v-tile img{display:block;width:100%;height:100%;object-fit:cover;pointer-events:none;user-select:none;-webkit-user-select:none;-webkit-user-drag:none;transition:transform .3s ease}
.v-tile:not(:disabled):hover img{transform:scale(1.04)}
.v-tile:not(:disabled):hover{transform:translateY(-2px);box-shadow:0 8px 18px -8px rgba(0,0,0,.35)}
.v-tile:not(:disabled):active{transform:scale(.97)}
.v-tile[aria-pressed=true],.v-tile[aria-pressed=true]:not(:disabled):hover{transform:scale(.97);border-color:var(--p);box-shadow:0 0 0 2px var(--p)}
.v-tile:disabled{cursor:not-allowed;opacity:.7}
.v-tick{position:absolute;top:6px;right:6px;width:22px;height:22px;border-radius:50%;background:var(--p);color:var(--on-p);display:flex;align-items:center;justify-content:center;opacity:0;transform:scale(.5);transition:opacity .15s ease,transform .15s ease;pointer-events:none;box-shadow:0 1px 3px rgba(0,0,0,.3)}
.v-tick svg{display:block;width:13px;height:13px}
.v-tile[aria-pressed=true] .v-tick{opacity:1;transform:scale(1)}
.v-textimg{display:block;max-width:100%;height:auto;border-radius:calc(var(--rad)*.62);border:1px solid var(--bd);background:#ffffff;user-select:none;-webkit-user-select:none;-webkit-user-drag:none}
.v-audio{display:flex;align-items:center;justify-content:center;gap:8px;width:100%;min-height:52px;padding:0 14px;margin:0;border:1.5px dashed var(--p);border-radius:calc(var(--rad)*.7);background:transparent;color:var(--tx);font-family:inherit;font-size:14px;font-weight:600;cursor:pointer;appearance:none;-webkit-appearance:none;transition:background-color .15s ease,transform .15s ease}
.v-audio:not(:disabled):hover{background:rgba(127,127,127,.08)}
.v-audio:not(:disabled):active{transform:scale(.99)}
.v-audio.is-playing{border-style:solid}
.v-audio.is-playing .v-icon{animation:v-bounce .8s ease-in-out infinite}
.v-audio:disabled{opacity:.7;cursor:not-allowed}
@keyframes v-bounce{0%,100%{transform:translateY(0)}50%{transform:translateY(-3px)}}
.v-actions{display:flex;flex-direction:column;gap:8px;margin-top:2px}
.v-row{display:flex;gap:8px;flex-wrap:wrap}
.v-btn{appearance:none;-webkit-appearance:none;display:inline-flex;align-items:center;justify-content:center;gap:6px;min-height:44px;padding:0 16px;margin:0;border:1px solid transparent;border-radius:calc(var(--rad)*.62);font-family:inherit;font-size:14px;font-weight:600;line-height:1;letter-spacing:0;cursor:pointer;transition:transform .15s ease,box-shadow .15s ease,background-color .15s ease;user-select:none;-webkit-user-select:none;white-space:nowrap}
.v-primary.is-verifying{background-image:linear-gradient(90deg,transparent 0,rgba(255,255,255,.3) 50%,transparent 100%);background-size:200% 100%;animation:v-btn-shimmer 1.1s linear infinite}
@keyframes v-btn-shimmer{from{background-position:200% 0}to{background-position:-200% 0}}
.v-btn:disabled{opacity:.55;cursor:not-allowed}
.v-primary{width:100%;background:var(--p);color:var(--on-p);box-shadow:0 1px 2px rgba(0,0,0,.1)}
.v-primary:not(:disabled):hover{transform:translateY(-1px);box-shadow:0 4px 12px -4px rgba(0,0,0,.3)}
.v-primary:not(:disabled):active{transform:translateY(0)}
.v-secondary{flex:1 1 0;min-width:0;min-height:42px;padding:0 10px;background:transparent;color:var(--tx);border-color:var(--bd);font-size:13px;font-weight:500}
.v-secondary:not(:disabled):hover{background:rgba(127,127,127,.1)}
.v-secondary:not(:disabled):active{transform:scale(.98)}
.v-icon{display:block;width:16px;height:16px;flex:none}
.v-live{position:absolute!important;width:1px!important;height:1px!important;margin:-1px!important;padding:0!important;overflow:hidden!important;clip:rect(0 0 0 0)!important;clip-path:inset(50%)!important;white-space:nowrap!important;border:0!important}
.v-root[data-modal=open]{overflow:visible;z-index:2147483646}
.v-turnstile{display:flex;align-items:center;gap:12px;width:100%;min-height:62px;padding:10px 14px;margin:0;border:1px solid var(--bd);border-radius:calc(var(--rad)*.62);background:var(--card-bg);color:var(--tx);font-family:inherit;font-size:15px;font-weight:500;line-height:1.3;text-align:left;cursor:pointer;appearance:none;-webkit-appearance:none;transition:border-color .15s ease,box-shadow .15s ease,background-color .15s ease,transform .15s ease}
.v-turnstile:not(:disabled):hover{border-color:var(--p);box-shadow:0 4px 14px -8px rgba(0,0,0,.35)}
.v-turnstile:not(:disabled):active{transform:scale(.99)}
.v-turnstile:disabled{cursor:default}
.v-checkbox{display:inline-flex;align-items:center;justify-content:center;flex:none;width:28px;height:28px;border:2px solid var(--mu);border-radius:calc(var(--rad)*.32);background:var(--bg);color:var(--p);transition:border-color .18s ease,background-color .18s ease,transform .18s ease}
.v-turnstile:not(:disabled):hover .v-checkbox{border-color:var(--p);transform:scale(1.04)}
.v-turnstile[aria-checked=true] .v-checkbox{border-color:var(--p)}
.v-turnstile-label{flex:1;min-width:0;overflow-wrap:anywhere}
.v-turnstile-brand{display:inline-flex;align-items:center;gap:5px;flex:none;color:var(--mu)}
.v-turnstile-brand .v-mark{width:20px;height:20px}
.v-overlay{position:fixed;inset:0;z-index:2147483647;display:flex;align-items:center;justify-content:center;padding:16px;background:rgba(8,12,24,.58);-webkit-backdrop-filter:blur(2px);backdrop-filter:blur(2px)}
@keyframes v-overlay-in{from{transform:none}to{transform:none}}
.v-dialog{width:min(420px,100%);max-height:calc(100vh - 32px);max-height:calc(100dvh - 32px);overflow:auto;display:flex;flex-direction:column;gap:12px;padding:16px 18px 18px;background:var(--bg);color:var(--tx);border:1px solid var(--bd);border-radius:var(--rad);box-shadow:0 24px 60px -16px rgba(0,0,0,.55);font-family:var(--font);font-size:14px;line-height:1.45;text-align:left;animation:v-dialog-in .18s ease both}
@keyframes v-dialog-in{from{transform:translateY(8px) scale(.97)}to{transform:none}}
.v-dialog *{box-sizing:border-box}
.v-dialog__head{display:flex;align-items:flex-start;justify-content:space-between;gap:10px}
.v-dialog__title{margin:0;font-size:16px;font-weight:600;line-height:1.3;letter-spacing:-.01em;color:var(--tx)}
.v-close{display:inline-flex;align-items:center;justify-content:center;flex:none;width:36px;height:36px;margin:-4px -6px 0 0;padding:0;border:0;border-radius:calc(var(--rad)*.5);background:transparent;color:var(--mu);font-family:inherit;font-size:24px;line-height:1;cursor:pointer;appearance:none;-webkit-appearance:none;transition:background-color .15s ease,color .15s ease,transform .15s ease}
.v-close:hover{background:rgba(127,127,127,.12);color:var(--tx)}
.v-close:not(:disabled):active{transform:scale(.92)}
.v-close:disabled{opacity:.45;cursor:default}
.v-root[data-size=compact] .v-turnstile{min-height:52px;padding:8px 10px;font-size:14px;gap:10px}
.v-root[data-size=compact] .v-checkbox{width:24px;height:24px}
.v-root[data-size=expanded] .v-turnstile{min-height:68px;padding:12px 16px;font-size:16px}

.v-root[data-shape=rounded]{--v-shape-radius:12px}
.v-root[data-shape=square]{--v-shape-radius:0px}
.v-root[data-shape=pill]{--v-shape-radius:999px}
.v-root[data-density=compact] .v-head{padding:12px 14px 0;gap:8px}
.v-root[data-density=compact] .v-body{padding:10px 14px 12px;gap:10px}
.v-root[data-density=compact] .v-foot{padding:0 14px 10px}
.v-root[data-density=compact] .v-turnstile{min-height:54px;padding:8px 12px}
.v-root[data-density=compact] .v-input{height:42px}
.v-root[data-density=compact] .v-btn{min-height:40px}
.v-root[data-density=compact] .v-secondary{min-height:38px}
.v-root[data-density=spacious] .v-head{padding:22px 22px 0;gap:12px}
.v-root[data-density=spacious] .v-body{padding:18px 22px 20px;gap:14px}
.v-root[data-density=spacious] .v-foot{padding:0 22px 16px}
.v-root[data-density=spacious] .v-turnstile{min-height:68px;padding:12px 16px}
.v-root[data-density=spacious] .v-input{height:50px}
.v-shake{animation:v-shake .34s ease both}
@keyframes v-shake{0%,100%{transform:translateX(0)}20%{transform:translateX(-5px)}40%{transform:translateX(5px)}60%{transform:translateX(-3px)}80%{transform:translateX(3px)}}
.v-root[data-trigger=floating]{background:transparent;border:0;border-radius:0;box-shadow:none;overflow:visible;pointer-events:none}
.v-fab{position:fixed;z-index:2147483645;display:inline-flex;align-items:center;justify-content:center;width:54px;height:54px;padding:0;margin:0;border:0;border-radius:50%;background:var(--p);color:var(--on-p);box-shadow:0 8px 24px -8px rgba(0,0,0,.45);cursor:pointer;pointer-events:auto;appearance:none;-webkit-appearance:none;transition:transform .16s ease,box-shadow .16s ease}
.v-fab .v-mark{width:28px;height:28px}
.v-fab:hover{transform:translateY(-2px) scale(1.03);box-shadow:0 12px 28px -8px rgba(0,0,0,.5)}
.v-fab:active{transform:scale(.94)}
.v-root[data-position=bottom-right] .v-fab{right:18px;bottom:18px}
.v-root[data-position=bottom-left] .v-fab{left:18px;bottom:18px}
.v-root[data-position=top-right] .v-fab{right:18px;top:18px}
.v-root[data-position=top-left] .v-fab{left:18px;top:18px}
.v-float-panel{position:fixed;z-index:2147483646;width:min(360px,calc(100vw - 24px));max-height:calc(100vh - 108px);overflow:visible;pointer-events:auto;display:flex;flex-direction:column;background:var(--card-bg);border:1px solid var(--bd);border-radius:var(--rad);box-shadow:0 24px 60px -16px rgba(0,0,0,.45),0 8px 24px -12px rgba(0,0,0,.25);color:var(--tx);font-family:var(--font);font-size:14px;line-height:1.45;text-align:left;animation:v-float-in .18s ease both}
@keyframes v-float-in{from{transform:translateY(8px) scale(.97)}to{transform:none}}
.v-root[data-size=compact] .v-float-panel{width:min(320px,calc(100vw - 24px))}
.v-root[data-size=expanded] .v-float-panel{width:min(420px,calc(100vw - 24px))}
.v-root[data-position=bottom-right] .v-float-panel{right:18px;bottom:84px}
.v-root[data-position=bottom-left] .v-float-panel{left:18px;bottom:84px}
.v-root[data-position=top-right] .v-float-panel{right:18px;top:84px}
.v-root[data-position=top-left] .v-float-panel{left:18px;top:84px}
.v-float-panel .v-head{padding-right:44px}
.v-float-close{position:absolute;top:8px;right:8px;z-index:2;display:inline-flex;align-items:center;justify-content:center;width:32px;height:32px;padding:0;margin:0;border:0;border-radius:50%;background:transparent;color:var(--mu);font-family:inherit;font-size:22px;line-height:1;cursor:pointer;appearance:none;-webkit-appearance:none;transition:background-color .15s ease,color .15s ease,transform .15s ease}
.v-float-close:hover{background:rgba(127,127,127,.14);color:var(--tx);transform:scale(1.05)}
.v-float-close:not(:disabled):active{transform:scale(.94)}
.v-float-close:disabled{opacity:.45;cursor:default}
.v-root[data-success-anim=false] .v-success,.v-root[data-success-anim=false] .v-checkmark,.v-root[data-success-anim=false] .v-checkmark .v-c,.v-root[data-success-anim=false] .v-checkmark .v-k{animation:none!important;stroke-dashoffset:0!important}
.v-cog-click,.v-cog-rotate{display:flex;flex-direction:column;gap:8px;min-width:0;max-width:100%}
.v-cog-step{margin:0;font-size:11.5px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;color:var(--mu)}
.v-cog-stage{position:relative;display:block;width:100%;max-width:100%;margin:0;border-radius:calc(var(--rad)*.62);overflow:hidden;background:var(--in-bg);box-shadow:0 0 0 1px var(--bd);cursor:crosshair;touch-action:manipulation;user-select:none;-webkit-user-select:none}
.v-cog-stage:focus-visible{outline:2px solid var(--p);outline-offset:2px}
.v-cog-img{display:block;width:100%;height:auto;max-width:100%;pointer-events:none;user-select:none;-webkit-user-select:none;-webkit-user-drag:none}
.v-cog-slider-stage{cursor:default}
.v-cog-piece{position:absolute;top:50%;display:block;max-width:none;height:auto;pointer-events:none;user-select:none;-webkit-user-select:none;-webkit-user-drag:none;transform:translate(-50%,-50%);filter:drop-shadow(0 2px 6px rgba(0,0,0,.35))}
.v-cog-pins{position:absolute;inset:0;pointer-events:none}
.v-cog-pin{position:absolute;display:inline-flex;align-items:center;justify-content:center;width:28px;height:28px;padding:0;margin:0;transform:translate(-50%,-50%);border:2px solid #fff;border-radius:50%;background:var(--p);color:var(--on-p);font-family:inherit;font-size:12.5px;font-weight:700;line-height:1;cursor:pointer;pointer-events:auto;appearance:none;-webkit-appearance:none;box-shadow:0 2px 6px rgba(0,0,0,.35);touch-action:manipulation}
.v-cog-pin:not(:disabled):hover{transform:translate(-50%,-50%) scale(1.08)}
.v-cog-pin:disabled{opacity:.6;cursor:not-allowed}
.v-cog-tools{display:flex;justify-content:flex-end;min-height:34px}
.v-root .v-cog-tools .v-cog-clear{min-height:34px;padding:0 12px;font-size:12.5px;flex:none}
.v-cog-pair{display:flex;align-items:center;justify-content:center;gap:10px;flex-wrap:wrap;min-width:0;max-width:100%}
.v-cog-ref{display:block;flex:0 0 auto;width:72px;max-width:26%;height:auto;border-radius:calc(var(--rad)*.5);background:var(--in-bg);box-shadow:0 0 0 1px var(--bd);user-select:none;-webkit-user-select:none;-webkit-user-drag:none}
.v-cog-orbit{position:relative;flex:1 1 120px;min-width:0;max-width:200px;aspect-ratio:1/1;display:flex;align-items:center;justify-content:center}
.v-cog-subject{display:block;flex:none;max-width:none;transform-origin:center center;user-select:none;-webkit-user-select:none;-webkit-user-drag:none}
.v-cog-slider-row{display:flex;align-items:center;gap:10px;min-width:0}
.v-cog-slider{flex:1;min-width:0;width:100%;height:28px;margin:0;accent-color:var(--p);cursor:pointer}
.v-cog-slider:disabled{opacity:.6;cursor:not-allowed}
.v-cog-deg{flex:none;min-width:4ch;text-align:right;font-family:var(--mono);font-size:12.5px;color:var(--mu);font-variant-numeric:tabular-nums}
.v-cog-figure{display:block;width:100%;max-width:100%;border-radius:calc(var(--rad)*.62);overflow:hidden;background:var(--in-bg);box-shadow:0 0 0 1px var(--bd);user-select:none;-webkit-user-select:none}
.v-cog-pin-fixed{pointer-events:none;cursor:default}
.v-cog-options{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;min-width:0}
.v-cog-opt{position:relative;display:block;width:100%;aspect-ratio:1/1;min-width:0;margin:0;padding:0;border:1px solid var(--bd);border-radius:calc(var(--rad)*.62);background:var(--in-bg);overflow:hidden;cursor:pointer;appearance:none;-webkit-appearance:none;line-height:0;touch-action:manipulation;transition:border-color .16s ease,box-shadow .16s ease}
.v-cog-opt img{display:block;width:100%;height:100%;object-fit:contain;pointer-events:none;user-select:none;-webkit-user-select:none;-webkit-user-drag:none}
.v-cog-opt:not(:disabled):hover,.v-cog-opt[aria-pressed=true]{border-color:var(--p)}
.v-cog-opt[aria-pressed=true]{box-shadow:0 0 0 2px var(--p)}
.v-cog-opt:disabled{cursor:not-allowed;opacity:.7}
@media (max-width:380px){.v-cog-options{grid-template-columns:repeat(2,minmax(0,1fr))}}
.v-cog-seq{display:flex;flex-direction:column;gap:8px;min-width:0;max-width:100%}
.v-cog-seq-bar{display:flex;align-items:center;justify-content:space-between;gap:8px;min-height:34px}
.v-cog-seq-status{margin:0;font-size:12.5px;font-weight:600;line-height:1.35;color:var(--mu);min-width:0;overflow-wrap:anywhere}
.v-root .v-cog-seq-bar .v-cog-seq-replay{flex:none;min-height:34px;padding:0 12px;font-size:12.5px}
.v-cog-seq-stage{cursor:default}
.v-cog-seq-grid{position:absolute;inset:0;display:grid;grid-template-columns:repeat(var(--v-seq-cols,3),minmax(0,1fr));grid-template-rows:repeat(var(--v-seq-rows,3),minmax(0,1fr));gap:4px;padding:4px}
.v-cog-seq-cell{position:relative;display:flex;align-items:center;justify-content:center;width:100%;height:100%;min-width:0;min-height:0;padding:0;margin:0;border:1.5px solid rgba(255,255,255,.55);border-radius:calc(var(--rad)*.4);background:rgba(0,0,0,.08);color:var(--on-p);cursor:pointer;appearance:none;-webkit-appearance:none;touch-action:manipulation;transition:border-color .15s ease,background-color .15s ease,box-shadow .15s ease,transform .15s ease}
.v-cog-seq-cell:not(:disabled):hover{border-color:var(--p);background:rgba(127,127,127,.22)}
.v-cog-seq-cell:not(:disabled):active{transform:scale(.97)}
.v-cog-seq-cell:disabled{cursor:not-allowed;background:rgba(0,0,0,.32)}
.v-cog-seq-cell[aria-pressed=true]{border-color:var(--p);background:rgba(127,127,127,.28);box-shadow:0 0 0 2px var(--p)}
.v-cog-seq-pin{display:inline-flex;align-items:center;justify-content:center;width:28px;height:28px;border:2px solid #fff;border-radius:50%;background:var(--p);color:var(--on-p);font-family:inherit;font-size:12.5px;font-weight:700;line-height:1;box-shadow:0 2px 6px rgba(0,0,0,.35)}
@media (prefers-reduced-motion:reduce){
.v-root *{animation-duration:.001ms!important;animation-iteration-count:1!important;transition-duration:.001ms!important}
.v-root .v-tile,.v-root .v-tile[aria-pressed=true],.v-root .v-tile:not(:disabled):hover,.v-root .v-tile:not(:disabled):hover img,.v-root .v-btn,.v-root .v-primary:not(:disabled):hover,.v-root .v-audio,.v-root .v-fab,.v-root .v-fab:hover,.v-root .v-turnstile:not(:disabled):active,.v-root .v-turnstile:not(:disabled):hover .v-checkbox,.v-root .v-close:not(:disabled):active,.v-root .v-float-close:not(:disabled):active,.v-root .v-secondary:not(:disabled):active{transform:none!important}
.v-spin,.v-spin-sm{animation:none!important}
}
.v-root[data-reduced=true] *{animation:none!important;transition:none!important}
.v-root[data-reduced=true] .v-tile,.v-root[data-reduced=true] .v-tile[aria-pressed=true],.v-root[data-reduced=true] .v-tile:not(:disabled):hover,.v-root[data-reduced=true] .v-tile:not(:disabled):hover img,.v-root[data-reduced=true] .v-btn,.v-root[data-reduced=true] .v-primary:not(:disabled):hover,.v-root[data-reduced=true] .v-audio,.v-root[data-reduced=true] .v-fab,.v-root[data-reduced=true] .v-fab:hover,.v-root[data-reduced=true] .v-turnstile:not(:disabled):active,.v-root[data-reduced=true] .v-turnstile:not(:disabled):hover .v-checkbox,.v-root[data-reduced=true] .v-close:not(:disabled):active,.v-root[data-reduced=true] .v-float-close:not(:disabled):active,.v-root[data-reduced=true] .v-secondary:not(:disabled):active{transform:none!important}
`.trim();

/** Optional standalone host defaults written to dist/widget.css. Never required by widget.js. */
export function hostCss(): string {
  return `/*
 * Verity widget optional host defaults (not required by widget.js).
 * Variables declared here sit on the host element and therefore override
 * server-side site colors. Omit this file to let site config apply.
 */
.verity-host {
  display: inline-block;
  width: 100%;
  --v-primary: ${THEME.light.primary};
  --v-background: ${THEME.light.background};
  --v-text: ${THEME.light.text};
  --v-border: ${THEME.light.border};
  --v-muted: ${THEME.light.muted};
  --v-success: ${THEME.light.success};
  --v-error: ${THEME.light.error};
  --v-on-mark: ${THEME.light.onMark};
  --v-radius: ${DEFAULT_RADIUS}px;
}
.verity-host.verity-size-compact { max-width: 320px; }
.verity-host.verity-size-normal { max-width: 360px; }
.verity-host.verity-size-expanded { max-width: 420px; }
`;
}
