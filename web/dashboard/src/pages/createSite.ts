// "Create site" dialog shared by Overview, Sites and onboarding.
// Shows the secret key exactly once, then hands over to the Done button.

import { ApiError, api, errorMessage, type CreateSiteResult } from "../api";
import { embedLine } from "../snippets";
import { store } from "../store";
import { btn, callout, codeBlock, copyButton, field, h, input, openModal, overline, setBusy, setFieldError, toast, uid } from "../ui";

export interface CreateSiteOptions {
  onCreated?: (result: CreateSiteResult) => void;
}

export function openCreateSiteDialog(opts: CreateSiteOptions = {}): void {
  const nameInput = input({
    id: uid("site-name"),
    placeholder: "Acme Store",
    autocomplete: "off",
    attrs: { "data-autofocus": "true", maxlength: "80" },
  });
  const fieldEl = field({ label: "Site name", control: nameInput, hint: "A human label for this app or property. You can rename it later." });
  const errorSlot = h("div");
  const cancelBtn = btn("Cancel", { variant: "secondary" });
  const createBtn = btn("Create site", { variant: "primary", icon: "plus" });
  const modal = openModal({
    title: "Create site",
    size: "md",
    body: [h("p", { class: "confirm-text", text: "A site carries its own keys, challenges, appearance and risk policy. You’ll get the secret key once, right after it is created." }), fieldEl, errorSlot],
    footer: [cancelBtn, createBtn],
  });
  cancelBtn.addEventListener("click", () => modal.close());

  let busy = false;
  const submit = async (): Promise<void> => {
    if (busy) return;
    const name = nameInput.value.trim();
    if (!name) {
      setFieldError(fieldEl, "Enter a name for this site.");
      nameInput.focus();
      return;
    }
    if (name.length > 80) {
      setFieldError(fieldEl, "Use 80 characters or fewer.");
      nameInput.focus();
      return;
    }
    setFieldError(fieldEl, null);
    errorSlot.replaceChildren();
    busy = true;
    setBusy(createBtn, true);
    try {
      const res = await api.createSite(name);
      busy = false;
      setBusy(createBtn, false);
      if (!res.site.id) {
        errorSlot.replaceChildren(callout("danger", "Unexpected response", "The site was created but the server did not return its ID. Reload the page to see it."));
        return;
      }
      store.upsertSite({
        id: res.site.id,
        name: res.site.name || name,
        created_at: res.site.created_at,
        updated_at: res.site.updated_at,
        public_key: res.public_key || res.site.public_key,
        stats_known: false,
      });
      // Refresh list metadata (stats, active key) in the background.
      void store.loadSites().catch(() => undefined);
      showCreated(res, name);
      opts.onCreated?.(res);
    } catch (err) {
      busy = false;
      setBusy(createBtn, false);
      const msg = errorMessage(err);
      if (err instanceof ApiError && (err.status === 400 || err.status === 422)) {
        setFieldError(fieldEl, msg);
        errorSlot.replaceChildren();
      } else {
        errorSlot.replaceChildren(callout("danger", "Couldn’t create the site", msg));
      }
      if (err instanceof ApiError && err.status === 429) toast(msg, "error");
    }
  };
  createBtn.addEventListener("click", () => void submit());
  nameInput.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      void submit();
    }
  });
  nameInput.addEventListener("input", () => setFieldError(fieldEl, null));

  const showCreated = (res: CreateSiteResult, name: string): void => {
    modal.setTitle("Site created");
    const doneBtn = btn("Done", { variant: "primary" });
    doneBtn.addEventListener("click", () => modal.close());
    const body: (HTMLElement | null)[] = [
      callout("ok", "Site is ready", `“${name}” now has an active key pair. Copy the secret key and embed snippet before you close this dialog.`),
    ];
    if (res.secret_key) {
      body.push(
        h(
          "div",
          { class: "secret-block" },
          overline("Secret key · shown once"),
          h("code", { class: "secret-key", dataset: { secret: "true" }, text: res.secret_key }),
          h("div", { class: "row" }, copyButton(() => res.secret_key, { label: "Copy secret" })),
        ),
      );
      body.push(callout("warn", "Store this now — it won’t be shown again", "Verity keeps only a hash of the secret key. If you lose it, rotate the keys on the API keys page."));
    } else {
      body.push(callout("warn", "No secret key was returned", "The server did not include a secret key in its response. Rotate keys from the API keys page to get a new pair."));
    }
    if (res.public_key) {
      body.push(h("div", {}, overline("Embed snippet"), codeBlock(embedLine(location.origin, res.public_key), { label: "HTML · public key", copy: true, class: "code-card--wrap" })));
    }
    modal.setBody(...body);
    modal.setFooter(doneBtn);
    requestAnimationFrame(() => doneBtn.focus());
  };
}
