// Security: change password, posture tiles, rate limits, hardening checklist
// and the audit log with level filters and expandable JSON payloads.

import { api, errorMessage } from "../api";
import { RATE_LIMIT_LABELS, type AuditEntry, type SecurityInfo, type SecurityPosture } from "../data";
import { fmtDate, fmtNumber, fmtRelative, fmtTtl, humanize, shortId, validateAdminPassword, type Tone } from "../format";
import { icon } from "../icons";
import { store } from "../store";
import type { PageCtx } from "../types";
import {
  btn,
  callout,
  card,
  emptyState,
  errorState,
  field,
  h,
  input,
  loadingBlock,
  pageHead,
  pill,
  replace,
  setBusy,
  setFieldError,
  toast,
  toggle,
} from "../ui";
import { parseIntStrict } from "../format";

type AuditFilter = "all" | "warn" | "error";

const CHECKLIST: string[] = [
  "Run the console behind HTTPS and set base_url to the public origin.",
  "Rotate site keys immediately if a secret key leaks — old keys stop working at once.",
  "Restrict every site to the origins that actually embed it; leave hostnames empty unless needed.",
  "List only your reverse proxy in trusted_proxies; never trust X-Forwarded-For from the internet.",
  "Supply the admin password from a secret manager or environment variable, not a checked-in file.",
  "Keep /data on a persistent volume with restrictive permissions, and back up the database and uploads.",
  "Keep audit retention long enough to investigate abuse, and review warnings and errors regularly.",
  "Watch rate_limited, risk_blocked and token_reuse events for early signs of abuse.",
  "Consider requiring the Verity sign-in challenge under Sign-in protection so bots must pass a challenge before admin passwords are checked.",
];

function csvEscape(value: string): string {
  const quoted = /[",\r\n]/.test(value);
  const body = value.replace(/"/g, '""');
  return quoted ? `"${body}"` : body;
}

/** Build a CSV export of audit entries (newest first, data included as JSON). */
export function buildAuditCsv(entries: AuditEntry[]): string {
  const header = ["time", "level", "event", "actor", "site_id", "message", "data"];
  const lines = [header.join(",")];
  for (const e of entries) {
    let data = "";
    if (e.data !== null && e.data !== undefined) {
      try {
        data = typeof e.data === "string" ? e.data : JSON.stringify(e.data);
      } catch {
        data = String(e.data);
      }
    }
    lines.push([e.ts, e.level, e.event, e.actor, e.site_id, e.message, data].map((v) => csvEscape(String(v ?? ""))).join(","));
  }
  return `${lines.join("\r\n")}\r\n`;
}

function exportAuditCsv(entries: AuditEntry[], query: string): void {
  const needle = query.trim().toLowerCase();
  const rows = needle
    ? entries.filter((e) => {
        const site = store.siteById(e.site_id);
        return [e.event, e.actor, e.message, e.level, site?.name ?? "", e.site_id].join(" ").toLowerCase().includes(needle);
      })
    : entries;
  if (rows.length === 0) {
    toast("No audit entries match the current filters — nothing to export.", "info");
    return;
  }
  const csv = buildAuditCsv(rows);
  const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const stamp = new Date().toISOString().slice(0, 10);
  const a = document.createElement("a");
  a.href = url;
  a.download = `verity-audit-${stamp}.csv`;
  a.hidden = true;
  document.body.append(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  toast(`Exported ${rows.length} audit ${rows.length === 1 ? "entry" : "entries"} as CSV.`, "success");
}

function dash(v: string | null | undefined): string {
  return v && v.trim() ? v : "—";
}

function postureTiles(p: SecurityPosture): { key?: string; label: string; value: Node | string; sub?: string }[] {
  const env = p.environment || "";
  const envTone: Tone = env.toLowerCase() === "production" ? "accent" : env ? "warn" : "neutral";
  const tlsLabel = p.tls_mode === "behind_proxy" ? "Behind reverse proxy" : p.tls_mode === "direct" ? "Direct TLS" : p.tls_mode === "off" ? "Off" : dash(p.tls_mode);
  const cookieSecure = p.cookie_secure === null ? "—" : p.cookie_secure ? "Secure" : "Not secure";
  return [
    { label: "Environment", value: env ? pill(humanize(env), envTone, true) : "—" },
    { label: "HTTPS", value: p.https === null ? "—" : pill(p.https ? "Enabled" : "Disabled", p.https ? "ok" : "danger", true) },
    { label: "TLS mode", value: tlsLabel },
    { label: "Base URL", value: h("code", { text: dash(p.base_url) }) },
    { label: "Cookie security", value: cookieSecure, sub: p.cookie_samesite ? `SameSite=${p.cookie_samesite}` : "SameSite=—" },
    { label: "Admin username", value: h("code", { text: dash(p.admin_username) }) },
    { label: "Password source", value: p.admin_password_source ? humanize(p.admin_password_source) : "—" },
    { key: "login_challenge", label: "Sign-in challenge", value: p.login_challenge_enabled ? pill("Enabled", "accent", true) : pill("Disabled", "neutral", true), sub: p.login_challenge_enabled ? "Verity verification required" : "Password only" },
    { label: "Trusted proxies", value: p.trusted_proxies === null ? "—" : fmtNumber(p.trusted_proxies), sub: "trusted reverse-proxy hops" },
    { label: "Token TTL", value: p.token_ttl_seconds === null ? "—" : fmtTtl(p.token_ttl_seconds), sub: p.token_ttl_seconds === null ? undefined : `${fmtNumber(p.token_ttl_seconds)} seconds` },
    { label: "Session TTL", value: p.session_ttl_seconds === null ? "—" : fmtTtl(p.session_ttl_seconds), sub: p.session_ttl_seconds === null ? undefined : `${fmtNumber(p.session_ttl_seconds)} seconds` },
    { label: "Audit retention", value: p.audit_retention_days === null ? "—" : `${fmtNumber(p.audit_retention_days)} ${p.audit_retention_days === 1 ? "day" : "days"}` },
    { key: "ip_anonymization", label: "IP anonymization", value: p.ip_anonymization ? pill("On", "ok", true) : pill("Off", "warn", true), sub: "IPv4 and IPv6 /64 stored as keyed hashes" },
    { label: "Network feeds", value: p.network_feeds === null ? "—" : fmtNumber(p.network_feeds), sub: p.network_feeds === 0 ? "Reputation not configured" : p.network_feeds === null ? undefined : "Static feeds loaded" },
    { label: "Version", value: h("code", { text: p.version ? `v${p.version}` : "—" }) },
    { label: "Rate limits", value: p.rate_limits.length > 0 ? `${fmtNumber(p.rate_limits.length)} rules` : "—", sub: "Fixed one-minute windows" },
    { label: "Console", value: "Verity admin" },
  ].map((t) => ({ key: (t as { key?: string }).key, label: t.label, value: t.value as Node | string, sub: (t as { sub?: string }).sub }));
}

export function mount(ctx: PageCtx): void {
  const page = h("div", { class: "page" });
  ctx.root.append(page);
  const bodyHost = h("div", { class: "stack" });
  const refreshTop = btn("Refresh", { variant: "secondary", icon: "refresh", onClick: () => void load() });
  ctx.setTopAction(refreshTop);

  page.append(
    pageHead({
      overline: "System · Security",
      title: "Security",
      lede: "Posture, rate limits and the audit trail for this Verity instance. Secrets and tokens are never shown here.",
    }),
    bodyHost,
  );

  // ---- Change password -------------------------------------------------------
  const buildPasswordCard = (username: string): HTMLElement => {
    const alertSlot = h("div");
    const current = input({ type: "password", autocomplete: "current-password", attrs: { spellcheck: "false" } });
    const next = input({ type: "password", autocomplete: "new-password", attrs: { spellcheck: "false" } });
    const confirm = input({ type: "password", autocomplete: "new-password", attrs: { spellcheck: "false" } });
    const currentField = field({ label: "Current password", control: current });
    const nextField = field({ label: "New password", control: next, hint: "12–200 characters, at least two of: upper case, lower case, digits, symbols; must not contain your username." });
    const confirmField = field({ label: "Confirm new password", control: confirm });
    const submit = btn("Update password", { variant: "primary", icon: "lock", type: "submit" });
    const form = h("form", { class: "password-form", attrs: { novalidate: "true" } }, alertSlot, currentField, nextField, confirmField, h("div", { class: "row" }, submit));
    const clearErrors = (): void => {
      setFieldError(currentField, null);
      setFieldError(nextField, null);
      setFieldError(confirmField, null);
    };
    for (const f of [current, next, confirm]) f.addEventListener("input", () => clearErrors());
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (submit.classList.contains("is-busy")) return;
      clearErrors();
      alertSlot.replaceChildren();
      const cur = current.value;
      const np = next.value;
      let bad = false;
      let firstBad: HTMLInputElement | null = null;
      if (!cur) {
        setFieldError(currentField, "Enter your current password.");
        bad = true;
        firstBad = current;
      }
      const passwordError = validateAdminPassword(np, username);
      if (passwordError) {
        setFieldError(nextField, passwordError);
        bad = true;
        if (!firstBad) firstBad = next;
      }
      if (confirm.value !== np || !confirm.value) {
        setFieldError(confirmField, "The new passwords don’t match.");
        bad = true;
        if (!firstBad) firstBad = confirm;
      }
      if (bad) {
        firstBad?.focus();
        return;
      }
      setBusy(submit, true);
      try {
        await api.changePassword(cur, np);
        setBusy(submit, false);
        current.value = "";
        next.value = "";
        confirm.value = "";
        replace(alertSlot, callout("ok", "Password updated", "Use the new password the next time you sign in. All other admin sessions have been signed out."));
        toast("Password updated.", "success");
      } catch (err) {
        setBusy(submit, false);
        const msg = errorMessage(err);
        replace(alertSlot, callout("danger", "Couldn’t update the password", msg));
        const lower = msg.toLowerCase();
        if (lower.includes("current")) setFieldError(currentField, msg);
        else if (lower.includes("new") || lower.includes("password")) setFieldError(nextField, msg);
        toast(msg, "error");
      }
    });
    return card({
      title: "Change password",
      icon: "lock",
      sub: "The administrator password protects this console. It is stored as an Argon2id hash, never in plain text.",
      body: form,
    });
  };

  // ---- Sign-in protection ----------------------------------------------------
  const buildProtectionCard = (posture: SecurityPosture, onState: (enabled: boolean) => void): HTMLElement => {
    let current = posture.login_challenge_enabled;
    let busy = false;
    const alertSlot = h("div");
    const status = h("p", { class: "field__hint", attrs: { "aria-live": "polite" } });
    const syncStatus = (): void => {
      status.textContent = current ? "Enabled — the next sign-in requires a Verity verification. Sign out to test it." : "Disabled — sign-in uses the password only.";
    };
    const tg = toggle({
      checked: current,
      label: "Require a Verity challenge on admin sign-in",
      description: "Real browsers usually pass automatically while bots must solve a challenge. Applies to the next sign-in — sign out to test it.",
      id: "login-challenge-toggle",
      onChange: (checked) => {
        if (busy) {
          tg.set(current);
          return;
        }
        busy = true;
        alertSlot.replaceChildren();
        tg.control.disabled = true;
        void (async () => {
          try {
            const res = await api.setLoginChallenge(checked);
            current = res.login_challenge_enabled;
            tg.set(current);
            syncStatus();
            onState(current);
            toast(current ? "Sign-in challenge enabled. Sign out to test it." : "Sign-in challenge disabled.", "success");
          } catch (err) {
            tg.set(current);
            const msg = errorMessage(err);
            replace(alertSlot, callout("danger", "Couldn’t update sign-in protection", msg));
            toast(msg, "error");
          } finally {
            busy = false;
            tg.control.disabled = false;
          }
        })();
      },
    });
    syncStatus();
    return card({
      title: "Sign-in protection",
      icon: "shield",
      sub: "Require a real Verity verification before the administrator password is checked.",
      body: h("div", { class: "signin-protection" }, alertSlot, tg.el, status),
    });
  };

  // ---- Privacy & retention ---------------------------------------------------
  const buildRetentionCard = (posture: SecurityPosture, onSaved: () => void): HTMLElement => {
    const alertSlot = h("div");
    const daysInput = input({ type: "number", value: posture.audit_retention_days !== null ? String(posture.audit_retention_days) : "30", min: 7, max: 365, inputmode: "numeric" });
    const daysField = field({ label: "Audit retention (days)", control: daysInput, hint: "7–365 days. Older audit entries and expired challenges are removed by cleanup." });
    const anon = toggle({
      checked: posture.ip_anonymization,
      label: "Anonymize client IP addresses",
      description: "Store keyed IP hashes (IPv6 bucketed to /64) instead of raw addresses in decisions and audit data.",
      id: "ip-anonymization-toggle",
      onChange: () => undefined,
    });
    const submit = btn("Save privacy settings", { variant: "primary", icon: "check", type: "submit" });
    const form = h(
      "form",
      {
        class: "stack",
        attrs: { novalidate: "true", "aria-label": "Retention and IP anonymization" },
        on: {
          submit: async (ev) => {
            ev.preventDefault();
            if (submit.classList.contains("is-busy")) return;
            const days = parseIntStrict(daysInput.value);
            if (Number.isNaN(days) || days < 7 || days > 365) {
              setFieldError(daysField, "Enter a whole number from 7 to 365 days.");
              daysInput.focus();
              return;
            }
            setFieldError(daysField, null);
            alertSlot.replaceChildren();
            setBusy(submit, true);
            try {
              const updated = await api.setSecurityRetention(days, anon.isChecked());
              if (!ctx.isCurrent()) return;
              setBusy(submit, false);
              replace(alertSlot, callout("ok", "Privacy settings saved", `Audit entries are retained for ${fmtNumber(updated.posture.audit_retention_days ?? days)} days; IP anonymization is ${updated.posture.ip_anonymization ? "on" : "off"}.`));
              toast("Privacy settings saved.", "success");
              onSaved();
            } catch (err) {
              if (!ctx.isCurrent()) return;
              setBusy(submit, false);
              const msg = errorMessage(err);
              replace(alertSlot, callout("danger", "Couldn’t save privacy settings", msg));
              toast(msg, "error");
            }
          },
        },
      },
      alertSlot,
      daysField,
      anon.el,
      h("div", { class: "row" }, submit),
    );
    return card({
      title: "Privacy & retention",
      icon: "clock",
      sub: "Control how long audit data stays and whether client addresses are stored as keyed hashes.",
      body: form,
    });
  };

  // ---- Audit log -------------------------------------------------------------
  const buildAuditCard = (info: SecurityInfo, filter: AuditFilter, query: string, onFilter: (f: AuditFilter) => void, onQuery: (q: string) => void, onRefresh: () => void): HTMLElement => {
    const q = query.trim().toLowerCase();
    const matchQuery = (e: SecurityInfo["audit"][number]): boolean => {
      if (!q) return true;
      const site = store.siteById(e.site_id);
      return [e.event, e.actor, e.message, e.level, site?.name ?? "", e.site_id].join(" ").toLowerCase().includes(q);
    };
    const exportBtn = btn("Export CSV", { variant: "secondary", size: "sm", icon: "download" });
    exportBtn.dataset.auditExport = "true";
    exportBtn.addEventListener("click", () => exportAuditCsv(filteredLevel, q));
    const entries = info.audit;
    const filteredLevel = entries.filter((e) => {
      const lv = e.level.toLowerCase();
      if (filter === "warn") return lv === "warn" || lv === "warning";
      if (filter === "error") return lv === "error" || lv === "critical";
      return true;
    });
    const filtered = filteredLevel.filter(matchQuery);
    const filterBtn = (value: AuditFilter, label: string, count: number): HTMLButtonElement => {
      const b = h("button", { class: "audit-filter", attrs: { type: "button", "aria-pressed": filter === value ? "true" : "false" }, dataset: { auditFilter: value } }, label, h("span", { class: "audit-count", text: String(count) }));
      b.addEventListener("click", () => onFilter(value));
      return b;
    };
    const warnCount = entries.filter((e) => ["warn", "warning"].includes(e.level.toLowerCase())).length;
    const errCount = entries.filter((e) => ["error", "critical"].includes(e.level.toLowerCase())).length;
    const refreshBtn = btn("Refresh", { variant: "secondary", size: "sm", icon: "refresh" });
    refreshBtn.addEventListener("click", onRefresh);
    refreshBtn.setAttribute("aria-label", "Refresh audit log");

    const tbody = h("tbody");
    if (filtered.length === 0) {
      tbody.append(
        h(
          "tr",
          {},
          h(
            "td",
            { attrs: { colspan: "7" } },
            h("div", { class: "empty", style: { padding: "26px 12px" } }, h("div", { class: "empty__icon" }, icon("shield", 20)), h("h3", { class: "empty__title", text: entries.length === 0 ? "No audit entries yet" : `No ${filter === "warn" ? "warning" : "error"} entries` }), h("p", { class: "empty__body", text: entries.length === 0 ? "Administrative actions and security events will appear here as they happen." : "Try another filter to see the rest of the audit trail." })),
          ),
        ),
      );
    }
    entries.forEach((e) => {
      if (!filtered.includes(e)) return;
      const lv = e.level.toLowerCase();
      const tone: Tone = lv === "error" || lv === "critical" ? "danger" : lv === "warn" || lv === "warning" ? "warn" : "neutral";
      const hasData = e.data !== null && e.data !== undefined && e.data !== "";
      let pretty = "";
      if (hasData) {
        if (typeof e.data === "string") {
          pretty = e.data;
        } else {
          try {
            pretty = JSON.stringify(e.data, null, 2);
          } catch {
            pretty = String(e.data);
          }
        }
      }
      const site = store.siteById(e.site_id);
      const rowId = `audit-data-${e.id || Math.random().toString(36).slice(2)}`;
      const expander = h("button", { class: "row-expander", attrs: { type: "button", "aria-expanded": "false", "aria-controls": rowId, "aria-label": `Show data for ${e.event || "event"}` } }, icon("chevronRight", 15));
      const searchText = [e.event, e.actor, e.message, e.level, site?.name ?? "", e.site_id].join(" ").toLowerCase();
      const row = h(
        "tr",
        { class: "audit-row", dataset: { auditSearch: searchText } },
        h("td", { class: "audit-expander-cell" }, hasData ? expander : null),
        h("td", { class: "nowrap" }, h("span", { text: fmtRelative(e.ts) }), h("span", { class: "cell-sub", text: fmtDate(e.ts) })),
        h("td", {}, pill(e.level ? humanize(e.level) : "Info", tone, true)),
        h("td", {}, h("span", { class: "audit-event", text: e.event || "—" })),
        h("td", { class: "nowrap" }, e.actor || "—"),
        h("td", { class: "nowrap" }, site ? site.name : e.site_id ? shortId(e.site_id, 12) : "—"),
        h("td", {}, h("div", { class: "audit-msg", text: e.message || "—" })),
      );
      const detailRow = h("tr", { class: "audit-detail-row", attrs: { hidden: true }, dataset: { auditSearch: searchText } }, h("td", { attrs: { colspan: "7" } }));
      tbody.append(row);
      if (hasData) {
        let built = false;
        const toggle = (): void => {
          const open = row.classList.toggle("is-open");
          expander.setAttribute("aria-expanded", open ? "true" : "false");
          detailRow.hidden = !open;
          if (open && !built) {
            built = true;
            detailRow.firstElementChild!.append(h("pre", { class: "audit-json", id: rowId, attrs: { tabindex: "0", "aria-label": `Data for ${e.event || "event"}` }, text: pretty }));
          }
        };
        expander.addEventListener("click", (ev) => {
          ev.stopPropagation();
          toggle();
        });
        row.addEventListener("click", (ev) => {
          const target = ev.target as HTMLElement | null;
          if (target && target.closest("button, a, input, select, textarea")) return;
          toggle();
        });
        tbody.append(detailRow);
      }
    });

    const emptyNote = h("p", { class: "muted small audit-no-results", hidden: true, text: "No audit entries match the current search and filter." });
    const applyRowFilter = (raw: string): void => {
      const needle = raw.trim().toLowerCase();
      let visibleCount = 0;
      for (const row of tbody.querySelectorAll<HTMLElement>("tr.audit-row")) {
        const match = !needle || (row.dataset.auditSearch ?? "").includes(needle);
        row.hidden = !match;
        if (match) visibleCount += 1;
        const detail = row.nextElementSibling as HTMLElement | null;
        if (detail && detail.classList.contains("audit-detail-row")) {
          if (!match) detail.hidden = true;
          else if (row.classList.contains("is-open")) detail.hidden = false;
        }
      }
      emptyNote.hidden = visibleCount > 0 || entries.length === 0;
    };

    const table =
      entries.length === 0
        ? null
        : h(
            "div",
            { class: "table-wrap" },
            h(
              "table",
              { class: "table audit-table", attrs: { "aria-label": "Audit log" } },
              h("thead", {}, h("tr", {}, h("th", { class: "audit-expander-cell", attrs: { scope: "col" } }, h("span", { class: "sr-only", text: "Details" })), h("th", { attrs: { scope: "col" }, text: "Time" }), h("th", { attrs: { scope: "col" }, text: "Level" }), h("th", { attrs: { scope: "col" }, text: "Event" }), h("th", { attrs: { scope: "col" }, text: "Actor" }), h("th", { attrs: { scope: "col" }, text: "Site" }), h("th", { attrs: { scope: "col" }, text: "Message" }))),
              tbody,
            ),
          );

    return h(
      "section",
      { class: "card", id: "audit-log" },
      h(
        "header",
        { class: "card-head" },
        h(
          "div",
          { class: "card-head__main" },
          h("div", { class: "overline", text: "Audit log" }),
          h("h2", { class: "card-title", text: "Recent activity" }),
          h("div", { class: "card-sub", text: `Newest first · ${fmtNumber(entries.length)} entries loaded${info.posture.audit_retention_days !== null ? ` · retained for ${fmtNumber(info.posture.audit_retention_days)} days` : ""}. Select a row with a chevron to see its data.` }),
        ),
        h(
          "div",
          { class: "card-head__actions audit-tools" },
          input({
            type: "search",
            value: query,
            placeholder: "Search audit…",
            class: "input--sm audit-search",
            attrs: { "aria-label": "Search audit log", "data-audit-search": "true", autocomplete: "off" },
            onInput: (ev) => {
              const next = (ev.target as HTMLInputElement).value;
              onQuery(next);
              applyRowFilter(next);
            },
          }),
          h("div", { class: "audit-filters", attrs: { role: "group", "aria-label": "Filter audit log by level" } }, filterBtn("all", "All", entries.length), filterBtn("warn", "Warn", warnCount), filterBtn("error", "Error", errCount)),
          exportBtn,
          refreshBtn,
        ),
      ),
      table ? h("div", { style: { marginTop: "12px" } }, table, emptyNote) : emptyState({ icon: "shield", title: "No audit entries yet", body: "Administrative actions and security events will appear here as they happen." }),
    );
  };

  // ---- Page render -----------------------------------------------------------
  let auditFilter: AuditFilter = "all";
  let auditQuery = "";
  let lastInfo: SecurityInfo | null = null;

  const render = (info: SecurityInfo): void => {
    lastInfo = info;
    const tiles = postureTiles(info.posture);
    const syncChallengeTile = (enabled: boolean): void => {
      const valueEl = bodyHost.querySelector<HTMLElement>('[data-posture-key="login_challenge"] .posture-tile__value');
      if (valueEl) replace(valueEl, enabled ? pill("Enabled", "accent", true) : pill("Disabled", "neutral", true));
    };

    const postureCard = card({
      title: "Security posture",
      icon: "shield",
      sub: "Effective server settings reported by this Verity instance.",
      body: h(
        "div",
        { class: "posture-grid" },
        tiles.map((t) =>
          h(
            "div",
            { class: "posture-tile", dataset: t.key ? { postureKey: t.key } : undefined },
            h("div", { class: "overline", text: t.label }),
            h("div", { class: "posture-tile__value" }, typeof t.value === "string" ? t.value : t.value),
            t.sub ? h("div", { class: "posture-tile__sub", text: t.sub }) : null,
          ),
        ),
      ),
    });

    const limits = info.posture.rate_limits;
    const limitsCard = card({
      title: "Rate limits",
      icon: "sliders",
      sub: "Fixed one-minute windows enforced in memory. Exceeding a limit returns 429 with Retry-After semantics.",
      flush: true,
      body: h(
        "div",
        { class: "table-wrap", style: { marginTop: "10px" } },
        h(
          "table",
          { class: "table table--compact", attrs: { "aria-label": "Rate limits" } },
          h("thead", {}, h("tr", {}, h("th", { attrs: { scope: "col" }, text: "Scope" }), h("th", { attrs: { scope: "col" }, text: "Applies to" }), h("th", { class: "t-right", attrs: { scope: "col" }, text: "Per minute" }))),
          h(
            "tbody",
            {},
            limits.length === 0
              ? h("tr", {}, h("td", { attrs: { colspan: "3" } }, h("span", { class: "muted small", text: "No rate limit information reported." })))
              : limits.map((rl) => {
                  const meta = RATE_LIMIT_LABELS[rl.key];
                  return h(
                    "tr",
                    {},
                    h("td", {}, h("span", { class: "cell-title", text: meta?.label ?? humanize(rl.key) }), h("span", { class: "cell-sub", text: rl.key })),
                    h("td", { class: "nowrap muted" }, meta?.unit ?? "—"),
                    h("td", { class: "num mono", text: fmtNumber(rl.value) }),
                  );
                }),
          ),
        ),
      ),
    });

    const hardeningCard = card({
      title: "Hardening checklist",
      icon: "check",
      sub: "A short list worth revisiting after every deployment.",
      body: h(
        "ul",
        { class: "check-list" },
        CHECKLIST.map((item) => h("li", {}, h("span", { class: "check-list__mark" }, icon("check", 12)), h("span", { text: item }))),
      ),
    });

    const auditHost = h("div");
    const renderAudit = (): void => {
      if (!lastInfo) return;
      replace(
        auditHost,
        buildAuditCard(
          lastInfo,
          auditFilter,
          auditQuery,
          (f) => {
            auditFilter = f;
            renderAudit();
            auditHost.querySelector<HTMLButtonElement>(`[data-audit-filter="${f}"]`)?.focus();
          },
          (q) => {
            auditQuery = q;
          },
          () => void load(),
        ),
      );
    };

    const protectionCard = buildProtectionCard(info.posture, (enabled) => {
      if (lastInfo) lastInfo.posture.login_challenge_enabled = enabled;
      syncChallengeTile(enabled);
    });
    replace(
      bodyHost,
      h(
        "div",
        { class: "security-grid" },
        h("div", { class: "security-col" }, buildPasswordCard(info.posture.admin_username || store.me?.username || "admin"), protectionCard, postureCard),
        h("div", { class: "security-col" }, limitsCard, buildRetentionCard(info.posture, () => void load()), hardeningCard),
      ),
      auditHost,
    );
    renderAudit();
  };

  const load = async (): Promise<void> => {
    if (!lastInfo) replace(bodyHost, loadingBlock("Loading security posture…"));
    else {
      // Refresh audit + posture in place while keeping the password form intact.
      try {
        const info = await api.security();
        if (!ctx.isCurrent()) return;
        render(info);
        toast("Security data refreshed.", "info", { duration: 1800 });
      } catch (err) {
        if (!ctx.isCurrent()) return;
        toast(errorMessage(err), "error");
      }
      return;
    }
    try {
      const info = await api.security();
      if (!ctx.isCurrent()) return;
      render(info);
    } catch (err) {
      if (!ctx.isCurrent()) return;
      replace(bodyHost, errorState(errorMessage(err), () => void load()));
    }
  };

  void load();
}
