<script setup lang="ts">
import { ref } from "vue";
import VerityCaptcha from "../../../integrations/vue/VerityCaptcha.vue";

const SITEKEY = import.meta.env.VITE_VERITY_SITEKEY || "pub_your_sitekey";
const API_BASE = import.meta.env.VITE_VERITY_BASE_URL || "http://localhost:8080";

const captcha = ref<InstanceType<typeof VerityCaptcha> | null>(null);
const email = ref("");
const token = ref("");
const status = ref<{ kind: "idle" | "ok" | "error" | "pending"; text: string }>({ kind: "idle", text: "" });

function onVerify(t: string) {
  token.value = t;
  status.value = { kind: "idle", text: "" };
}

function onExpired() {
  token.value = "";
  status.value = { kind: "error", text: "Token expired. Please verify again." };
}

function onError(err: { code: string; message: string }) {
  status.value = { kind: "error", text: `Widget error: ${err.code} - ${err.message}` };
}

async function handleSubmit() {
  if (!token.value) return;
  status.value = { kind: "pending", text: "Submitting..." };
  // Simulated backend call. A real backend would redeem the token with
  // POST {API_BASE}/api/v1/siteverify using your secret key.
  await new Promise((resolve) => setTimeout(resolve, 600));
  status.value = {
    kind: "ok",
    text: `Account created for ${email.value || "demo@example.com"} (simulated). Token accepted.`,
  };
  token.value = "";
  captcha.value?.reset();
}

function handleReset() {
  token.value = "";
  status.value = { kind: "idle", text: "" };
  captcha.value?.reset();
}
</script>

<template>
  <main class="card">
    <h1>Create account</h1>
    <form @submit.prevent="handleSubmit">
      <label for="email">Email</label>
      <input id="email" v-model="email" type="email" required placeholder="you@example.com" />

      <VerityCaptcha
        ref="captcha"
        :sitekey="SITEKEY"
        action="signup"
        theme="auto"
        :api-base="API_BASE"
        @verify="onVerify"
        @expired="onExpired"
        @error="onError"
      />

      <p class="token" :data-verified="token ? 'true' : 'false'">
        {{ token ? `Token ready (${token.slice(0, 10)}..., ${token.length} chars)` : "Waiting for verification" }}
      </p>

      <div class="actions">
        <button type="submit" :disabled="!token">Create account</button>
        <button type="button" class="secondary" @click="handleReset">Reset</button>
      </div>
    </form>

    <p v-if="status.text" class="status" :class="status.kind">{{ status.text }}</p>

    <p class="note">
      Set <code>VITE_VERITY_SITEKEY</code> and <code>VITE_VERITY_BASE_URL</code> (currently
      <code>{{ API_BASE }}</code>) to point at your Verity server.
    </p>
  </main>
</template>
