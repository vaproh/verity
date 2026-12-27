// Accounts: site account risk list and a report simulator that previews the
// verification/risk verdict for an account event.

import { api, errorMessage } from "../api";
import { ACCOUNT_STATUSES, type AccountItem, type AccountVerdict } from "../data";
import { fmtNumber, fmtRelative, isValidIp } from "../format";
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
  selectBox,
  setFieldError,
  toast,
} from "../ui";
import { noSiteState } from "./shared";

const EVENTS = [
  { value: "signup", label: "Sign-up" },
  { value: "login", label: "Sign-in" },
  { value: "login_failed", label: "Failed sign-in" },
  { value: "mfa_failed", label: "Failed MFA" },
  { value: "password_reset", label: "Password reset" },
  { value: "checkout", label: "Checkout" },
  { value: "profile_update", label: "Profile update" },
];
const STATUS_TONES: Record<string, "ok" | "accent" | "warn" | "danger" | "neutral"> = {
  active: "ok",
  watch: "warn",
  restricted: "accent",
  blocked: "danger",
};
const VERDICT_TONES: Record<string, "ok" | "warn" | "danger"> = { allow: "ok", challenge: "warn", block: "danger" };
const VERDICT_LABELS: Record<string, string> = { allow: "Allow", challenge: "Challenge", block: "Block" };
const SAMPLE_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

export function mount(ctx: PageCtx): void {
  const page = h("div", { class: "page" });
  ctx.root.append(page);
  const selected = store.selectedSite();
  const head = pageHead({
    overline: "Monitor · Accounts",
    title: "Accounts",
    lede: selected ? `Account-level risk signals and report simulation for ${selected.name}.` : "Account-level risk signals and report simulation for a site.",
  });
  page.append(head);
  if (!selected) {
    page.append(noSiteState(ctx.navigate, "accounts"));
    return;
  }
  const site = selected;

  let accounts: AccountItem[] = [];
  let loading = true;
  let loadError: string | null = null;
  let total = 0;
  const listHost = h("div");

  // Report simulator state
  let reportAccountSel = "";
  let reportEvent = "login_failed";
  let reportUa = SAMPLE_UA;
  let reportIp = "203.0.113.10";
  let reportNote = "";
  let reportBusy = false;
  let reportError: string | null = null;
  let reportFieldErrors: { ua?: string; ip?: string } = {};
  let verdict: AccountVerdict | null = null;
  const reportHost = h("div");

  const renderList = (): void => {
    let body: HTMLElement;
    if (loading) body = loadingBlock("Loading accounts…");
    else if (loadError) body = errorState(loadError, () => void loadAccounts());
    else if (accounts.length === 0) {
      body = emptyState({
        icon: "accounts",
        title: "No accounts reported yet",
        body: "Accounts appear here when your backend reports them through the account API or the report simulator.",
      });
    } else {
      body = h(
        "div",
        { class: "table-wrap", dataset: { accounts: "true" } },
        h(
          "table",
          { class: "table table--compact", attrs: { "aria-label": "Accounts" } },
          h("thead", {}, h("tr", {}, ["Account", "Status", "Risk score", "Events", "Country", "Last seen"].map((label) => h("th", { attrs: { scope: "col" }, text: label })))),
          h(
            "tbody",
            {},
            accounts.map((a) => {
              const riskTone = a.risk_score >= 75 ? "var(--chart-blocked)" : a.risk_score >= 40 ? "var(--chart-failed)" : "var(--ok)";
              return h(
                "tr",
                { dataset: { accountRow: a.id } },
                h("td", {}, h("span", { class: "cell-title", text: a.external_id || a.email || a.id }), h("span", { class: "cell-sub", text: a.email || a.id })),
                h("td", {}, pill(ACCOUNT_STATUSES.find((s) => s.value === a.status)?.label ?? a.status, STATUS_TONES[a.status] ?? "neutral", a.status === "active")),
                h(
                  "td",
                  {},
                  h("div", { class: "risk-cell" }, h("span", { class: "risk-cell__val", text: String(a.risk_score) }), h("span", { class: "risk-cell__track", attrs: { "aria-hidden": "true" } }, h("span", { class: "risk-cell__fill", style: { width: `${a.risk_score}%`, background: riskTone } }))),
                ),
                h("td", { class: "num mono", text: fmtNumber(a.events_count) }),
                h("td", { class: "nowrap muted" }, a.country || "—"),
                h("td", { class: "nowrap muted" }, a.last_seen_at ? fmtRelative(a.last_seen_at) : "—"),
              );
            }),
          ),
        ),
      );
    }
    replace(
      listHost,
      card({
        overline: `Accounts · ${site.name}`,
        title: "Account risk",
        icon: "accounts",
        sub: `Signals aggregated per account. ${loading || loadError ? "" : `${fmtNumber(total)} account${total === 1 ? "" : "s"} on record.`} Scores combine reported events, agent checks and policy outcomes.`,
        actions: btn("Refresh", { variant: "secondary", size: "sm", icon: "refresh", onClick: () => void loadAccounts() }),
        body,
      }),
    );
    renderReport();
  };

  const renderVerdict = (v: AccountVerdict): HTMLElement => {
    const tone = VERDICT_TONES[v.verdict] ?? "warn";
    const scoreColor = v.verdict === "block" ? "var(--chart-blocked)" : v.verdict === "challenge" ? "var(--chart-failed)" : "var(--ok)";
    return h(
      "div",
      { class: `account-verdict account-verdict--${v.verdict}`, dataset: { accountVerdict: v.verdict } },
      h(
        "div",
        { class: "account-verdict__head" },
        h("div", { class: "account-verdict__title" }, h("span", { class: "overline", text: "Simulated verdict" }), h("div", { class: "account-verdict__action" }, pill(VERDICT_LABELS[v.verdict] ?? v.verdict, tone, true), h("span", { class: "account-verdict__score" }, countScore(v.score)))),
        h("div", { class: "account-verdict__meter", attrs: { role: "img", "aria-label": `Risk score ${v.score} of 100` } }, h("span", { style: { width: `${v.score}%`, background: scoreColor } })),
      ),
      v.reasons.length > 0 ? h("ul", { class: "account-verdict__reasons" }, v.reasons.map((r) => h("li", { text: r }))) : h("p", { class: "muted small", text: "No risk signals contributed to this verdict." }),
      v.account
        ? h(
            "div",
            { class: "account-verdict__account" },
            h("span", { class: "overline", text: "Account after report" }),
            h("div", { class: "row" }, h("span", { class: "cell-title", text: v.account.external_id || v.account.email || v.account.id }), pill(ACCOUNT_STATUSES.find((s) => s.value === v.account!.status)?.label ?? v.account.status, STATUS_TONES[v.account.status] ?? "neutral"), h("span", { class: "mono small muted", text: `score ${v.account.risk_score} · ${fmtNumber(v.account.events_count)} events` })),
          )
        : null,
    );
  };

  // Small local count-up that respects reduced motion.
  const countScore = (score: number): string => String(score);

  const runReport = async (): Promise<void> => {
    if (reportBusy) return;
    const ua = reportUa.trim();
    const ip = reportIp.trim();
    const nextErrors: { ua?: string; ip?: string } = {};
    if (!ua) nextErrors.ua = "Enter a User-Agent.";
    else if (ua.length > 512) nextErrors.ua = "Use at most 512 characters.";
    if (!ip) nextErrors.ip = "Enter an IP address.";
    else if (!isValidIp(ip)) nextErrors.ip = "Enter a valid IPv4 or IPv6 address.";
    reportFieldErrors = nextErrors;
    if (nextErrors.ua || nextErrors.ip) {
      renderReport();
      return;
    }
    if (!reportAccountSel) {
      toast("Select an account to report against.", "error");
      return;
    }
    reportBusy = true;
    reportError = null;
    renderReport();
    try {
      const res = await api.reportAccount({
        site_id: site.id,
        account_id: reportAccountSel,
        event: reportEvent,
        user_agent: ua,
        ip,
        note: reportNote.trim(),
      });
      if (!ctx.isCurrent()) return;
      reportBusy = false;
      verdict = res;
      if (res.account) {
        accounts = accounts.some((a) => a.id === res.account!.id) ? accounts.map((a) => (a.id === res.account!.id ? res.account! : a)) : [res.account, ...accounts];
        total = Math.max(total, accounts.length);
      }
      renderList();
      toast(`Simulated report: ${VERDICT_LABELS[res.verdict] ?? res.verdict} (score ${res.score}).`, "success");
    } catch (err) {
      if (!ctx.isCurrent()) return;
      reportBusy = false;
      reportError = errorMessage(err);
      renderReport();
    }
  };

  const renderReport = (): void => {
    let uaFieldEl!: HTMLElement;
    let ipFieldEl!: HTMLElement;
    const accountOptions = accounts.map((a) => ({ value: a.id, label: `${a.external_id || a.email || a.id} · score ${a.risk_score}` }));
    if (accounts.length === 0) accountOptions.push({ value: "", label: "No accounts yet" });
    const accountSelect = selectBox({
      value: accounts.some((a) => a.id === reportAccountSel) ? reportAccountSel : accounts[0]?.id ?? "",
      options: accountOptions,
      disabled: reportBusy || accounts.length === 0,
      onChange: (ev) => {
        reportAccountSel = (ev.target as HTMLSelectElement).value;
      },
    });
    const eventSelect = selectBox({
      value: reportEvent,
      options: EVENTS,
      disabled: reportBusy,
      onChange: (ev) => {
        reportEvent = (ev.target as HTMLSelectElement).value;
      },
    });
    const accountField = field({
      label: "Account",
      control: accountSelect,
      hint: accounts.length === 0 ? "Create an account first by reporting a new event." : "Account the event applies to.",
    });
    const eventField = field({ label: "Event", control: eventSelect, hint: "What happened on your site." });

    const uaInput = input({
      value: reportUa,
      mono: true,
      disabled: reportBusy,
      attrs: { maxlength: 512, autocomplete: "off" },
      onInput: (ev) => {
        reportUa = (ev.target as HTMLInputElement).value;
        if (reportFieldErrors.ua) {
          delete reportFieldErrors.ua;
          setFieldError(uaFieldEl, null);
        }
      },
    });
    uaFieldEl = field({ label: "User-Agent", control: uaInput, hint: "Classified for automation markers and HTTP libraries." });
    if (reportFieldErrors.ua) setFieldError(uaFieldEl, reportFieldErrors.ua);

    const ipInput = input({
      value: reportIp,
      mono: true,
      disabled: reportBusy,
      attrs: { autocomplete: "off" },
      onInput: (ev) => {
        reportIp = (ev.target as HTMLInputElement).value;
        if (reportFieldErrors.ip) {
          delete reportFieldErrors.ip;
          setFieldError(ipFieldEl, null);
        }
      },
    });
    ipFieldEl = field({ label: "IP address", control: ipInput, hint: "IPv4 or IPv6 address, bucketed to /64 when stored." });
    if (reportFieldErrors.ip) setFieldError(ipFieldEl, reportFieldErrors.ip);

    const noteInput = input({
      value: reportNote,
      disabled: reportBusy,
      onInput: (ev) => {
        reportNote = (ev.target as HTMLInputElement).value;
      },
      attrs: { maxlength: 200 },
    });
    const noteField = field({ label: "Note", control: noteInput, optional: true, hint: "Optional context stored with the event." });

    const submit = btn(reportBusy ? "Simulating…" : "Simulate report", { variant: "primary", icon: "zap", type: "submit", disabled: reportBusy });
    const form = h(
      "form",
      {
        class: "stack",
        attrs: { novalidate: "true", "aria-label": "Account report simulator" },
        on: {
          submit: (ev) => {
            ev.preventDefault();
            void runReport();
          },
        },
      },
      h("div", { class: "form-grid" }, accountField, eventField),
      h("div", { class: "form-grid" }, uaFieldEl, ipFieldEl),
      noteField,
      reportError ? callout("danger", "Couldn’t simulate the report", reportError) : null,
      h("div", { class: "row" }, submit),
    );

    let verdictBody: HTMLElement;
    if (reportBusy) verdictBody = loadingBlock("Scoring the report…");
    else if (verdict) verdictBody = renderVerdict(verdict);
    else verdictBody = h("p", { class: "muted small", text: "Submit a report to preview the verdict, score and reasons. Nothing is sent to visitors; the selected account is updated for this mock session." });

    replace(
      reportHost,
      h(
        "div",
        { class: "stack" },
        card({
          overline: "Simulator",
          title: "Report simulation",
          icon: "search",
          sub: "Preview how Verity scores an account event from the User-Agent, IP address and account history.",
          body: form,
        }),
        card({
          overline: "Verdict",
          title: "Simulated decision",
          icon: "shield",
          body: h("div", { attrs: { "aria-live": "polite" }, dataset: { verdictHost: "true" } }, verdictBody),
        }),
      ),
    );
  };

  const loadAccounts = async (): Promise<void> => {
    loading = true;
    loadError = null;
    renderList();
    try {
      const res = await api.listAccounts(site.id);
      if (!ctx.isCurrent()) return;
      accounts = res.accounts;
      total = res.total;
      const existing = accounts.some((a) => a.id === reportAccountSel);
      reportAccountSel = existing ? reportAccountSel : accounts[0]?.id ?? "";
      loading = false;
    } catch (err) {
      if (!ctx.isCurrent()) return;
      loading = false;
      loadError = errorMessage(err);
    }
    renderList();
  };

  page.append(h("div", { class: "stack accounts-page" }, listHost, reportHost));
  void loadAccounts();
}
