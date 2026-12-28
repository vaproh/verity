// Devices: manually enroll native, mobile, TV and app clients that cannot run
// the browser widget. Browser pages remain protected automatically by the wall.

import { api, errorMessage } from "../api";
import {
  DEVICE_DEFAULT_EXPIRES_DAYS,
  DEVICE_EXPIRES_DAYS_MAX,
  DEVICE_EXPIRES_DAYS_MIN,
  DEVICE_LABEL_MAX,
  DEVICE_MODES,
  checkDeviceInput,
  deviceModeLabel,
  deviceStatus,
  deviceStatusLabel,
  type DeviceItem,
  type DeviceMode,
  type DeviceStatus,
} from "../data";
import { fmtDate, fmtRelative, parseIntStrict } from "../format";
import type { PageCtx } from "../types";
import {
  btn,
  callout,
  card,
  confirmDialog,
  copyButton,
  emptyState,
  errorState,
  field,
  h,
  iconBtn,
  input,
  loadingBlock,
  openModal,
  pageHead,
  pill,
  replace,
  selectBox,
  setBusy,
  setFieldError,
  toast,
} from "../ui";

function credentialInstructions(mode: DeviceMode): { title: string; text: string } {
  if (mode === "url") {
    return {
      title: "Device URL — use it as the app’s server URL",
      text: "Paste this Device URL as the app’s server URL and log in normally. The app receives its own device passport without running the browser widget.",
    };
  }
  return {
    title: "Device header — send X-Verity-Device",
    text: "Send this token in the X-Verity-Device header on requests from the app. The app receives its own device passport without running the browser widget.",
  };
}

function statusPill(status: DeviceStatus): HTMLElement {
  const tone = status === "active" ? "ok" : status === "expired" ? "warn" : "neutral";
  return pill(deviceStatusLabel(status), tone, status === "active");
}

export function mount(ctx: PageCtx): void {
  const page = h("div", { class: "page" });
  ctx.root.append(page);
  const head = pageHead({
    overline: "System · Devices",
    title: "Devices",
    lede: "Issue a device passport to native, mobile, TV and app clients that cannot run the browser widget. Web pages are protected automatically by the browser wall, and this dashboard is already Verity-protected.",
  });
  page.append(head);

  let devices: DeviceItem[] = [];
  let loading = true;
  let loadError: string | null = null;
  const host = h("div");

  const topEnroll = btn("Enroll device", { variant: "primary", icon: "plus", onClick: () => openCreateDialog() });
  ctx.setTopAction(topEnroll);

  function showCredentialDialog(device: DeviceItem): void {
    const isUrl = device.mode === "url";
    const credential = device.credential;
    const label = isUrl ? "Device URL" : "Device token";
    const copyLabel = isUrl ? "Copy URL" : "Copy token";
    const instructions = credentialInstructions(device.mode);
    const body = h(
      "div",
      { class: "stack" },
      h("p", { class: "small muted", text: `${device.label || "Device"} · ${device.host || "app host"}` }),
      credential
        ? h(
            "div",
            { class: "secret-block" },
            h("div", { class: "overline", text: label }),
            h("code", { class: "secret-key", dataset: { deviceCredential: isUrl ? "url" : "token" }, text: credential }),
            h("div", { class: "row" }, copyButton(() => credential, { label: copyLabel })),
          )
        : callout("warn", "Credential unavailable", "The server did not return a credential for this device. Revoke it and enroll a new device passport if needed."),
      callout("info", instructions.title, instructions.text),
      h("p", {
        class: "small muted",
        text: "Enrollment is manual; no Quick Connect is required. The browser wall stays automatic for web pages, and this dashboard is already Verity-protected.",
      }),
    );
    const done = btn("Done", { variant: "primary" });
    const modal = openModal({ title: "Device enrolled", size: "md", body, footer: done });
    done.addEventListener("click", () => modal.close());
  }

  function openCreateDialog(): void {
    let mode: DeviceMode = "url";
    const labelInput = input({ placeholder: "Living room TV", attrs: { "data-autofocus": "true", maxlength: String(DEVICE_LABEL_MAX) } });
    const labelField = field({ label: "Device label", control: labelInput, hint: `Shown only in this list, up to ${DEVICE_LABEL_MAX} characters.` });
    const hostInput = input({
      placeholder: "media.example.com",
      mono: true,
      attrs: { maxlength: "253", autocomplete: "off", autocapitalize: "none" },
    });
    const hostField = field({
      label: "App host",
      control: hostInput,
      hint: "Hostname of the app or service the device uses, without https:// — for example media.example.com.",
    });
    const modeSelect = selectBox({
      value: mode,
      options: DEVICE_MODES,
      onChange: () => {
        mode = modeSelect.value === "header" ? "header" : "url";
      },
    });
    const modeField = field({
      label: "Method",
      control: modeSelect,
      hint: "Device URL: paste the URL as the app’s server URL. Device header: send the token in the X-Verity-Device header.",
    });
    const daysInput = input({
      type: "number",
      value: String(DEVICE_DEFAULT_EXPIRES_DAYS),
      min: DEVICE_EXPIRES_DAYS_MIN,
      max: DEVICE_EXPIRES_DAYS_MAX,
      step: 1,
      inputmode: "numeric",
      class: "input--number",
    });
    const daysField = field({
      label: "Lifetime (days)",
      control: daysInput,
      hint: `Between ${DEVICE_EXPIRES_DAYS_MIN} and ${DEVICE_EXPIRES_DAYS_MAX} days. Default ${DEVICE_DEFAULT_EXPIRES_DAYS}.`,
    });
    labelInput.addEventListener("input", () => setFieldError(labelField, null));
    hostInput.addEventListener("input", () => setFieldError(hostField, null));
    daysInput.addEventListener("input", () => setFieldError(daysField, null));

    const err = h("div");
    const submit = btn("Enroll device", { variant: "primary", icon: "plus", onClick: () => void doSubmit() });
    const doSubmit = async (): Promise<void> => {
      if (submit.classList.contains("is-busy")) return;
      err.replaceChildren();
      const check = checkDeviceInput({
        label: labelInput.value,
        host: hostInput.value,
        mode,
        expires_days: parseIntStrict(daysInput.value),
      });
      setFieldError(labelField, check.errors.label ?? null);
      setFieldError(hostField, check.errors.host ?? null);
      setFieldError(modeField, check.errors.mode ?? null);
      setFieldError(daysField, check.errors.expires_days ?? null);
      if (!check.ok) {
        if (check.errors.label) labelInput.focus();
        else if (check.errors.host) hostInput.focus();
        else if (check.errors.mode) modeSelect.focus();
        else if (check.errors.expires_days) daysInput.focus();
        return;
      }
      setBusy(submit, true);
      try {
        const created = await api.createDevice({ ...check.value });
        if (!ctx.isCurrent()) {
          modal.close();
          return;
        }
        modal.close();
        devices = [created, ...devices];
        render();
        toast("Device enrolled. Copy its credential now.", "success");
        showCredentialDialog(created);
      } catch (e) {
        setBusy(submit, false);
        replace(err, callout("danger", "Couldn’t enroll device", errorMessage(e)));
      }
    };
    const form = h(
      "form",
      {
        class: "stack",
        attrs: { novalidate: "true" },
        on: {
          submit: (ev) => {
            ev.preventDefault();
            void doSubmit();
          },
        },
      },
      err,
      labelField,
      hostField,
      h("div", { class: "field-row" }, modeField, daysField),
    );
    const modal = openModal({
      title: "Enroll device",
      size: "sm",
      body: form,
      footer: [btn("Cancel", { variant: "secondary", onClick: () => modal.close() }), submit],
    });
  }

  async function revoke(device: DeviceItem): Promise<void> {
    const ok = await confirmDialog({
      title: "Revoke device",
      danger: true,
      confirmLabel: "Revoke device",
      message: `Revoke “${device.label || "this device"}”? The app will no longer be able to verify with its device passport.`,
    });
    if (!ok) return;
    try {
      const revoked = await api.revokeDevice(device.id);
      if (!ctx.isCurrent()) return;
      devices = devices.map((d) => (d.id === device.id ? (revoked.id ? revoked : { ...d, revoked_at: new Date().toISOString(), credential: "" }) : d));
      render();
      toast("Device revoked.", "success");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  }

  function render(): void {
    let body: HTMLElement;
    if (loading) body = loadingBlock("Loading devices…");
    else if (loadError) body = errorState(loadError, () => void load());
    else if (devices.length === 0) {
      body = emptyState({
        icon: "devices",
        title: "No devices enrolled yet",
        body: h(
          "div",
          { class: "stack-sm" },
          h("p", {
            text: "The browser wall is automatic: web pages protected by the Verity widget need no device setup. Native, mobile, TV and app clients need a device passport — enroll them manually here, with no Quick Connect required.",
          }),
          h("p", { class: "small muted", text: "The dashboard you are using is already Verity-protected." }),
        ),
        action: btn("Enroll a device", { variant: "primary", icon: "plus", onClick: () => openCreateDialog() }),
      });
    } else {
      body = h(
        "div",
        { class: "table-wrap" },
        h(
          "table",
          { class: "table table--compact devices-table", attrs: { "aria-label": "Enrolled devices" }, dataset: { devices: "true" } },
          h(
            "thead",
            {},
            h(
              "tr",
              {},
              ["Device", "App host", "Method", "Status", "Created", "Expires", "Last seen"].map((label) => h("th", { attrs: { scope: "col" }, text: label })),
              h("th", { attrs: { scope: "col" } }, h("span", { class: "sr-only", text: "Actions" })),
            ),
          ),
          h(
            "tbody",
            {},
            devices.map((d) => {
              const status = deviceStatus(d);
              return h(
                "tr",
                { dataset: { deviceRow: d.id } },
                h("td", {}, h("span", { class: "cell-title", text: d.label || "Untitled device" }), h("span", { class: "cell-sub", text: d.id })),
                h("td", { class: "nowrap" }, h("code", { text: d.host || "—" })),
                h("td", { class: "nowrap" }, pill(deviceModeLabel(d.mode), d.mode === "url" ? "accent" : "teal")),
                h("td", { class: "nowrap" }, statusPill(status)),
                h("td", { class: "nowrap muted" }, fmtDate(d.created_at)),
                h("td", { class: "nowrap muted" }, d.expires_at ? fmtDate(d.expires_at) : "Never"),
                h("td", { class: "nowrap muted" }, d.last_seen_at ? fmtRelative(d.last_seen_at) : "Never"),
                h(
                  "td",
                  { class: "nowrap t-right" },
                  status === "active"
                    ? iconBtn("trash", `Revoke device ${d.label || d.id}`, () => void revoke(d), { title: "Revoke device", class: "icon-btn--sm" })
                    : h("span", { class: "muted small", text: "—" }),
                ),
              );
            }),
          ),
        ),
      );
    }

    replace(
      host,
      card({
        overline: "Device passports · Global",
        title: "Enrolled devices",
        icon: "devices",
        sub: "Manually enroll native, mobile, TV and app clients. Browser pages stay protected automatically by the wall, and this console is already Verity-protected.",
        body: h(
          "div",
          { class: "stack" },
          callout(
            "info",
            "Manual enrollment — no Quick Connect",
            "The browser wall is automatic for web pages that embed Verity. Native, mobile, TV and app clients cannot run the widget, so they need a device passport: enroll the device, then configure the app with its Device URL or the X-Verity-Device header. The dashboard is already Verity-protected.",
          ),
          body,
        ),
      }),
    );
  }

  async function load(): Promise<void> {
    loading = true;
    loadError = null;
    render();
    try {
      const list = await api.listDevices();
      if (!ctx.isCurrent()) return;
      devices = list;
      loading = false;
    } catch (err) {
      if (!ctx.isCurrent()) return;
      loading = false;
      loadError = errorMessage(err);
    }
    render();
  }

  page.append(h("div", { class: "stack devices-page" }, host));
  void load();
}
