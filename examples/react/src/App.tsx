import * as React from "react";
import { VerityCaptcha, type VerityCaptchaHandle } from "../../../integrations/react/VerityCaptcha";

const SITEKEY = import.meta.env.VITE_VERITY_SITEKEY || "pub_your_sitekey";
const API_BASE = import.meta.env.VITE_VERITY_BASE_URL || "http://localhost:8080";

export default function App() {
  const captchaRef = React.useRef<VerityCaptchaHandle>(null);
  const [email, setEmail] = React.useState("");
  const [token, setToken] = React.useState("");
  const [status, setStatus] = React.useState<{ kind: "idle" | "ok" | "error" | "pending"; text: string }>({
    kind: "idle",
    text: "",
  });

  async function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    if (!token) return;
    setStatus({ kind: "pending", text: "Submitting..." });
    // Simulated backend call. A real backend would redeem the token with
    // POST {API_BASE}/api/v1/siteverify using your secret key.
    await new Promise((resolve) => setTimeout(resolve, 600));
    setStatus({
      kind: "ok",
      text: `Account created for ${email || "demo@example.com"} (simulated). Token accepted.`,
    });
    setToken("");
    captchaRef.current?.reset();
  }

  function handleReset() {
    setToken("");
    setStatus({ kind: "idle", text: "" });
    captchaRef.current?.reset();
  }

  return (
    <main className="card">
      <h1>Create account</h1>
      <form onSubmit={handleSubmit}>
        <label htmlFor="email">Email</label>
        <input
          id="email"
          type="email"
          required
          placeholder="you@example.com"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
        />

        <VerityCaptcha
          ref={captchaRef}
          sitekey={SITEKEY}
          action="signup"
          theme="auto"
          apiBase={API_BASE}
          onVerify={(t) => {
            setToken(t);
            setStatus({ kind: "idle", text: "" });
          }}
          onExpired={() => {
            setToken("");
            setStatus({ kind: "error", text: "Token expired. Please verify again." });
          }}
          onError={(err) => setStatus({ kind: "error", text: `Widget error: ${err.code} - ${err.message}` })}
        />

        <p className="token" data-verified={token ? "true" : "false"}>
          {token ? `Token ready (${token.slice(0, 10)}..., ${token.length} chars)` : "Waiting for verification"}
        </p>

        <div className="actions">
          <button type="submit" disabled={!token}>
            Create account
          </button>
          <button type="button" className="secondary" onClick={handleReset}>
            Reset
          </button>
        </div>
      </form>

      {status.text && <p className={`status ${status.kind}`}>{status.text}</p>}

      <p className="note">
        Set <code>VITE_VERITY_SITEKEY</code> and <code>VITE_VERITY_BASE_URL</code> (currently{" "}
        <code>{API_BASE}</code>) to point at your Verity server.
      </p>
    </main>
  );
}
