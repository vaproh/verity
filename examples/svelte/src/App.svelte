<script lang="ts">
  import VerityCaptcha from "../../../integrations/svelte/VerityCaptcha.svelte";

  const SITEKEY = import.meta.env.VITE_VERITY_SITEKEY || "pub_your_sitekey";
  const API_BASE = import.meta.env.VITE_VERITY_BASE_URL || "http://localhost:8080";

  let captcha: VerityCaptcha;
  let email = "";
  let token = "";
  let status: { kind: "idle" | "ok" | "error" | "pending"; text: string } = { kind: "idle", text: "" };

  function onVerify(t: string) {
    token = t;
    status = { kind: "idle", text: "" };
  }

  function onExpired() {
    token = "";
    status = { kind: "error", text: "Token expired. Please verify again." };
  }

  function onError(err: { code: string; message: string }) {
    status = { kind: "error", text: `Widget error: ${err.code} - ${err.message}` };
  }

  async function handleSubmit() {
    if (!token) return;
    status = { kind: "pending", text: "Submitting..." };
    // Simulated backend call. A real backend would redeem the token with
    // POST {API_BASE}/api/v1/siteverify using your secret key.
    await new Promise((resolve) => setTimeout(resolve, 600));
    status = {
      kind: "ok",
      text: `Account created for ${email || "demo@example.com"} (simulated). Token accepted.`,
    };
    token = "";
    captcha?.reset();
  }

  function handleReset() {
    token = "";
    status = { kind: "idle", text: "" };
    captcha?.reset();
  }
</script>

<main class="card">
  <h1>Create account</h1>
  <form on:submit|preventDefault={handleSubmit}>
    <label for="email">Email</label>
    <input id="email" type="email" required placeholder="you@example.com" bind:value={email} />

    <VerityCaptcha
      bind:this={captcha}
      sitekey={SITEKEY}
      action="signup"
      theme="auto"
      apiBase={API_BASE}
      onVerify={onVerify}
      onExpired={onExpired}
      onError={onError}
    />

    <p class="token" data-verified={token ? "true" : "false"}>
      {token ? `Token ready (${token.slice(0, 10)}..., ${token.length} chars)` : "Waiting for verification"}
    </p>

    <div class="actions">
      <button type="submit" disabled={!token}>Create account</button>
      <button type="button" class="secondary" on:click={handleReset}>Reset</button>
    </div>
  </form>

  {#if status.text}
    <p class="status {status.kind}">{status.text}</p>
  {/if}

  <p class="note">
    Set <code>VITE_VERITY_SITEKEY</code> and <code>VITE_VERITY_BASE_URL</code> (currently
    <code>{API_BASE}</code>) to point at your Verity server.
  </p>
</main>

<style>
  :global(body) {
    margin: 0;
    min-height: 100vh;
    display: grid;
    place-items: center;
    padding: 24px;
    box-sizing: border-box;
  }
</style>
