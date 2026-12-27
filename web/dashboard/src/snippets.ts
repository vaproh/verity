// Pure integration snippet generators and widget preview option builders.

import type { WidgetConfig } from "./data";

export type SnippetTab = "html" | "react" | "vue" | "svelte" | "go" | "curl";

export const SNIPPET_TABS: { id: SnippetTab; label: string; group: "embed" | "verify" }[] = [
  { id: "html", label: "HTML", group: "embed" },
  { id: "react", label: "React", group: "embed" },
  { id: "vue", label: "Vue", group: "embed" },
  { id: "svelte", label: "Svelte", group: "embed" },
  { id: "go", label: "Verify (Go)", group: "verify" },
  { id: "curl", label: "Verify (cURL)", group: "verify" },
];

/** Trim a trailing slash from an origin; falls back to the documented example host. */
export function normalizeOrigin(origin: string): string {
  const v = (origin ?? "").trim().replace(/\/+$/, "");
  return /^https?:\/\/[^\s]+$/i.test(v) ? v : "https://captcha.example.com";
}

export function htmlSnippet(origin: string, sitekey: string): string {
  const o = normalizeOrigin(origin);
  return `<script src="${o}/widget.js" defer></script>

<form action="/signup" method="post">
  <div id="verity-captcha"></div>
  <input type="hidden" name="verity_token" id="verity_token" />

  <button type="submit">Create account</button>
</form>

<script>
  window.addEventListener("DOMContentLoaded", function () {
    Verity.render("#verity-captcha", {
      sitekey: "${sitekey}",
      action: "signup",
      theme: "auto",
      callback: function (token) {
        document.getElementById("verity_token").value = token;
      },
      expired: function () {
        document.getElementById("verity_token").value = "";
      }
    });
  });
</script>`;
}

export function reactSnippet(origin: string, sitekey: string): string {
  const o = normalizeOrigin(origin);
  return `import { useState } from "react";
// Copy integrations/react/VerityCaptcha.tsx and integrations/react/types.ts next to this file.
import { VerityCaptcha } from "./VerityCaptcha";

export function SignupForm() {
  const [token, setToken] = useState("");

  return (
    <form action="/signup" method="post">
      <VerityCaptcha
        apiBase="${o}"
        sitekey="${sitekey}"
        action="signup"
        onVerify={(token) => setToken(token)}
        onExpired={() => setToken("")}
      />
      <input type="hidden" name="verity_token" value={token} />
      <button type="submit" disabled={!token}>Create account</button>
    </form>
  );
}`;
}

export function vueSnippet(origin: string, sitekey: string): string {
  const o = normalizeOrigin(origin);
  return `<script setup>
import { ref } from "vue";
// Copy integrations/vue/VerityCaptcha.vue and integrations/vue/verity.ts next to this file.
import VerityCaptcha from "./VerityCaptcha.vue";

const token = ref("");
</script>

<template>
  <form action="/signup" method="post">
    <VerityCaptcha
      api-base="${o}"
      sitekey="${sitekey}"
      action="signup"
      @verify="token = $event"
      @expired="token = ''"
    />
    <input type="hidden" name="verity_token" :value="token" />
    <button type="submit" :disabled="!token">Create account</button>
  </form>
</template>`;
}

export function svelteSnippet(origin: string, sitekey: string): string {
  const o = normalizeOrigin(origin);
  return `<script>
  // Copy integrations/svelte/VerityCaptcha.svelte and integrations/svelte/verity.ts next to this file.
  import VerityCaptcha from "./VerityCaptcha.svelte";

  let token = "";
</script>

<form action="/signup" method="post">
  <VerityCaptcha
    apiBase="${o}"
    sitekey="${sitekey}"
    action="signup"
    onVerify={(value) => (token = value)}
    onExpired={() => (token = "")}
  />
  <input type="hidden" name="verity_token" value={token} />
  <button type="submit" disabled={!token}>Create account</button>
</form>`;
}

export function verifyGoSnippet(origin: string): string {
  const o = normalizeOrigin(origin);
  return `package main

import (
    "net/http"
    "time"

    "github.com/vaproh/verity/sdk/go/verity"
)

func main() {
    cfg := verity.Config{
        SecretKey: "vsk_...", // shown once when the site is created or rotated
        Action:    "signup",
        ServerURL: "${o}",
        Timeout:   5 * time.Second,
    }

    mux := http.NewServeMux()
    mux.Handle("/protected", verity.Middleware(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        w.Write([]byte("Verified"))
    })))
    http.ListenAndServe(":3000", mux)
}`;
}

export function verifyCurlSnippet(origin: string): string {
  const o = normalizeOrigin(origin);
  return `curl -s ${o}/api/v1/siteverify \\
  --data-urlencode "secret=vsk_..." \\
  --data-urlencode "response=vfy_..." \\
  --data-urlencode "remoteip=203.0.113.10"

# {"success":true,"sitekey":"pub_...","action":"signup",
#  "hostname":"app.example.com","challenge_type":"image","error-codes":[]}`;
}

export function snippetFor(tab: SnippetTab, origin: string, sitekey: string): string {
  switch (tab) {
    case "html":
      return htmlSnippet(origin, sitekey);
    case "react":
      return reactSnippet(origin, sitekey);
    case "vue":
      return vueSnippet(origin, sitekey);
    case "svelte":
      return svelteSnippet(origin, sitekey);
    case "go":
      return verifyGoSnippet(origin);
    case "curl":
      return verifyCurlSnippet(origin);
  }
}

/** The short "render this site" line used in Quick start cards. */
export function embedLine(origin: string, sitekey: string): string {
  // No \`defer\`: the inline script below runs immediately and needs window.Verity.
  return `<script src="${normalizeOrigin(origin)}/widget.js"></script>
<div id="verity-captcha"></div>
<script>
  Verity.render("#verity-captcha", { sitekey: "${sitekey}", action: "signup" });
</script>`;
}

export type PreviewCanvas = "paper" | "ink" | "checker";

export interface WidgetRenderOptions {
  sitekey: string;
  action: string;
  theme: "light" | "dark";
  size: string;
  colors: WidgetConfig["colors"];
  radius: number;
  font?: string;
  logo?: string;
  background?: string;
  branding: boolean;
  locale: string;
  apiBase: string;
  /** Renders the verified state only: the preview never fetches or creates challenges. */
  preview: boolean;
  verificationMode?: "checkbox" | "inline";
  trigger?: WidgetConfig["trigger"];
  density?: WidgetConfig["density"];
  shape?: WidgetConfig["shape"];
  position?: WidgetConfig["position"];
  accent?: string;
  successAnimation?: boolean;
}

/**
 * Options passed to Verity.render for the live appearance preview.
 * "auto" resolves against the preview canvas: ink canvas → dark, otherwise light.
 */
export function buildPreviewOptions(args: {
  origin: string;
  sitekey: string;
  widget: WidgetConfig;
  canvas: PreviewCanvas;
  action?: string;
}): WidgetRenderOptions {
  const { widget, canvas } = args;
  const theme: "light" | "dark" = widget.theme === "auto" ? (canvas === "ink" ? "dark" : "light") : widget.theme === "dark" ? "dark" : "light";
  const opts: WidgetRenderOptions = {
    sitekey: args.sitekey,
    action: args.action ?? "preview",
    theme,
    size: widget.size,
    verificationMode: widget.verification_mode === "inline" ? "inline" : "checkbox",
    trigger: widget.trigger === "floating" ? "floating" : "inline",
    density: widget.density === "compact" || widget.density === "spacious" ? widget.density : "comfortable",
    shape: widget.shape === "square" || widget.shape === "pill" ? widget.shape : "rounded",
    position: widget.position,
    successAnimation: widget.success_animation !== false,
    colors: { ...widget.colors },
    radius: widget.radius,
    branding: widget.branding,
    locale: widget.locale,
    apiBase: normalizeOrigin(args.origin),
    preview: true,
  };
  if (widget.font) opts.font = widget.font;
  if (widget.logo) opts.logo = widget.logo;
  if (widget.background) opts.background = widget.background;
  if (widget.accent) opts.accent = widget.accent;
  return opts;
}

export const WIDGET_PRESETS: { id: string; label: string; colors: WidgetConfig["colors"]; theme?: string }[] = [
  {
    id: "indigo",
    label: "Indigo",
    colors: { primary: "#6366f1", background: "#ffffff", text: "#18181b", border: "#e4e4e7", muted: "#71717a", success: "#16a34a", error: "#dc2626" },
  },
  {
    id: "emerald",
    label: "Emerald",
    colors: { primary: "#059669", background: "#ffffff", text: "#14201b", border: "#dce7e1", muted: "#5d7168", success: "#15803d", error: "#dc2626" },
  },
  {
    id: "rose",
    label: "Rose",
    colors: { primary: "#e11d48", background: "#fffafa", text: "#231518", border: "#f1dfe3", muted: "#7c5c64", success: "#16a34a", error: "#b91c1c" },
  },
  {
    id: "mono",
    label: "Mono",
    colors: { primary: "#18181b", background: "#ffffff", text: "#09090b", border: "#dedede", muted: "#71717a", success: "#15803d", error: "#b91c1c" },
  },
];
