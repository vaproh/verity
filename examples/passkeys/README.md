# Passkey step-up with Verity

Verity answers one question: *did a request carry a valid, single-use token for this action?* That is enough for sign-up, login and ordinary forms. For a short list of sensitive actions — changing a password, deleting an account, disabling MFA, exporting data, moving money — many teams want a second, phishing-resistant proof that the person at the keyboard holds a credential bound to the account. That is what a **passkey (WebAuthn) step-up** adds.

The two mechanisms complement each other:

| Layer | Question it answers | What it resists |
|---|---|---|
| Verity token (`verity.Middleware`) | Is this request backed by a fresh, action-scoped, single-use verification? | Scripts, bulk automation, cheap replay of forms |
| Passkey assertion (WebAuthn, verified server-side) | Is the holder of a registered credential for *this account* present right now? | Phishing proxies, stolen session cookies, relayed challenges, token replay |

> **Illustrative, not production code.** The Go server in this folder compiles and its assurance gate is tested, but the WebAuthn ceremony endpoints return `501 Not Implemented`. Verification needs a real WebAuthn library; the snippets below show where it plugs in. Never trust a client that says "passkey passed".

## Files

| File | What it is |
|---|---|
| `server/main.go` | Stdlib-only example server: Verity middleware, in-memory sessions, `requireAssurance(2, …)` gate on `POST /account/sensitive`, and placeholder ceremony endpoints. |
| `server/main_test.go` | Tests for the assurance gate (no Verity server needed). |
| `client.html` | Self-contained browser demo of `navigator.credentials.create()` / `.get()` with clear notes on what the server must verify. |

## Assurance levels

- **Assurance 1** — `POST /session` carried a valid Verity token for action `login`. The app creates a session cookie (`HttpOnly`, `SameSite=Strict`, `Secure` on TLS) with `VerifiedAt = now`.
- **Assurance 2** — the same session also completed a passkey assertion for a server-issued challenge within the last five minutes (`stepUpWindow`). The timestamp lives server-side; a stale value falls back to assurance 1 and the sensitive route answers `403 passkey_required` again.

There is no built-in `RequireAssurance` helper in the Verity Go SDK. The SDK exposes `verity.Middleware(cfg, next)` and `verity.Client`; assurance is an application concept, implemented here as the small `requireAssurance(level, next)` middleware in `server/main.go`. In the flow below it always runs **after** `verity.Middleware`, so a sensitive request needs both a fresh Verity token for action `sensitive` and a fresh passkey step-up.

## Flow

```
Browser                                App (Go)                              Verity
   │ 1. widget completes (action login)   │                                     │
   │──────────────────────────────────────┼────────────────────────────────────>│
   │<──── vfy_... token ──────────────────┼─────────────────────────────────────│
   │ POST /session  X-Verity-Token        │                                     │
   │─────────────────────────────────────>│ verity.Middleware → siteverify ────>│
   │<──── Set-Cookie session, assurance 1 ┤                                     │
   │                                      │                                     │
   │ 2. widget completes (action sensitive)                                     │
   │ POST /account/sensitive              │                                     │
   │   X-Verity-Token + session cookie    │                                     │
   │─────────────────────────────────────>│ verity.Middleware (token OK) ──────>│
   │                                      │ requireAssurance(2): no fresh       │
   │<──── 403 {"error":"passkey_required"}┤ passkey step-up                     │
   │                                      │                                     │
   │ 3. POST /passkeys/step-up/begin      │ webauthn.BeginLogin(user)           │
   │─────────────────────────────────────>│ store *SessionData server-side      │
   │<──── PublicKeyCredentialRequestOptions                                     │
   │ 4. navigator.credentials.get(options)│                                     │
   │<──── assertion {id, clientDataJSON, authenticatorData, signature}          │
   │ 5. POST /passkeys/step-up/finish     │ webauthn.FinishLogin(user, session, r) → 200
   │                                      │ persist sign count; AssuredAt = now │
   │ 6. POST /account/sensitive with a NEW Verity token for "sensitive"          │
   │─────────────────────────────────────>│ token OK + assurance 2 → 200        │
```

Step 6 needs a new Verity token because tokens are single-use: the one sent in step 2 was consumed when the gate answered `403`. Depending on your UX, either request the sensitive token after step-up, or do the step-up first and then submit the sensitive request once.

## Running the example server

From `examples/passkeys` (inside this repository, so the SDK import resolves without extra setup):

```sh
VERITY_SECRET_KEY=vsk_... VERITY_SERVER_URL=http://localhost:8080 \
  go run ./server -addr 127.0.0.1:3000
```

Then:

1. Open <http://localhost:3000/client.html> and try creating a passkey and producing an assertion (the page's own challenge is for learning only).
2. With a real Verity token for action `login`:

   ```sh
   curl -sS -c jar.txt -X POST http://localhost:3000/session \
     -H 'X-Verity-Token: vfy_...'          # -> 201 {"assurance":1,...}
   ```

3. With a real Verity token for action `sensitive` and the session cookie:

   ```sh
   curl -sS -b jar.txt -X POST http://localhost:3000/account/sensitive \
     -H 'X-Verity-Token: vfy_...'          # -> 403 {"error":"passkey_required",...}
   ```

4. `POST /passkeys/step-up/begin` or `/finish` answers `501` with a hint naming the go-webauthn call that belongs there.

Run the gate tests with:

```sh
go test ./examples/passkeys/...
```

The example server keeps sessions in memory and uses plain tokens like `sess-1` only in tests; replace both with your real session store before adapting it.

## Wiring a real WebAuthn library (Go)

Add `github.com/go-webauthn/webauthn` to **your application's** module (it is intentionally not a dependency of this repository). Check the library's current docs for exact signatures; these snippets follow its `WebAuthn` API.

```go
import (
    "encoding/json"
    "net/http"
    "time"

    "github.com/go-webauthn/webauthn/webauthn"
)

type user struct {
    id          []byte
    name        string
    credentials []webauthn.Credential
}

func (u *user) WebAuthnID() []byte                         { return u.id }
func (u *user) WebAuthnName() string                       { return u.name }
func (u *user) WebAuthnDisplayName() string                { return u.name }
func (u *user) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

func newWebAuthn() (*webauthn.WebAuthn, error) {
    return webauthn.New(&webauthn.Config{
        RPDisplayName: "Example App",
        RPID:          "app.example.com",                          // effective domain, no scheme or port
        RPOrigins:     []string{"https://app.example.com"},        // exact origins allowed
        Timeouts: webauthn.TimeoutsConfig{
            Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: 2 * time.Minute},
            Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: 2 * time.Minute},
        },
    })
}

// Registration (a logged-in user adding a passkey). Store the ceremony
// SessionData server-side keyed to the user's session — never in a cookie the
// client can edit.
func (s *server) beginRegistration(w http.ResponseWriter, r *http.Request) {
    u := currentUser(r)
    options, sessionData, err := s.wa.BeginRegistration(u)
    if err != nil {
        http.Error(w, "could not start registration", http.StatusInternalServerError)
        return
    }
    s.storeCeremonySession(r, sessionData)
    writeJSON(w, options)
}

func (s *server) finishRegistration(w http.ResponseWriter, r *http.Request) {
    u := currentUser(r)
    sessionData := s.loadCeremonySession(r) // nil -> 400
    credential, err := s.wa.FinishRegistration(u, *sessionData, r)
    if err != nil {
        http.Error(w, "registration failed", http.StatusBadRequest)
        return
    }
    s.deleteCeremonySession(r)
    s.saveCredential(u, *credential) // store credential.ID, public key, sign count, flags
    w.WriteHeader(http.StatusNoContent)
}

// Step-up: replaces the 501 placeholders in server/main.go.
func (s *server) beginStepUp(w http.ResponseWriter, r *http.Request) {
    sess := sessionFrom(r) // your app session; 401 if missing
    if sess == nil {
        http.Error(w, "session required", http.StatusUnauthorized)
        return
    }
    u := loadUser(r.Context(), sess.UserID)
    assertion, sessionData, err := s.wa.BeginLogin(u)
    if err != nil {
        http.Error(w, "no passkey registered for this account", http.StatusBadRequest)
        return
    }
    s.storeCeremonySession(r, sessionData)
    writeJSON(w, assertion)
}

func (s *server) finishStepUp(w http.ResponseWriter, r *http.Request) {
    sess := sessionFrom(r)
    if sess == nil {
        http.Error(w, "session required", http.StatusUnauthorized)
        return
    }
    u := loadUser(r.Context(), sess.UserID)
    sessionData := s.loadCeremonySession(r)
    if sessionData == nil {
        http.Error(w, "no step-up in progress", http.StatusBadRequest)
        return
    }
    credential, err := s.wa.FinishLogin(u, *sessionData, r)
    if err != nil {
        http.Error(w, "step-up failed", http.StatusUnauthorized)
        return
    }
    s.deleteCeremonySession(r)
    // FinishLogin already rejects a sign-count regression for the credential;
    // persist the returned credential and sign count.
    s.saveCredential(u, *credential)
    sess.AssuredAt = time.Now() // assurance 2 for stepUpWindow
}
```

Notes:

- `FinishRegistration` / `FinishLogin` parse the request body themselves, so register those routes **without** Verity's middleware wrapping them (they rely on the app session cookie and the server-side ceremony state, not on a Verity token). The Verity-protected routes are `/session` and the sensitive action itself.
- Store `SessionData` with a short TTL, one per session, and delete it on first use. A missing or replayed ceremony session must fail.
- Prefer `userVerification: "preferred"` or `"required"` in the options; registration examples often use `webauthn.WithResidentKeyRequirement` / `WithExclusions` options if you need discoverable credentials or to prevent double-registering the same authenticator. Check the library docs for the option names in your version.
- If you want passkeys to be the *primary* factor later, `BeginPasskeyLogin` / `FinishPasskeyLogin` (discoverable credentials, no username) are the entry points; the assurance-gate pattern on top of Verity stays the same.

## Client side (TypeScript)

After the widget produces a token for the action `sensitive`:

```ts
type SensitiveResult =
  | { ok: true }
  | { error: "passkey_required"; step_up: string };

function b64urlToBuf(value: string): ArrayBuffer {
  const b64 = value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

function bufToB64url(buf: ArrayBuffer): string {
  return btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function sensitiveRequest(verityToken: string): Promise<Response> {
  return fetch("/account/sensitive", {
    method: "POST",
    credentials: "same-origin",
    headers: { "X-Verity-Token": verityToken },
  });
}

async function stepUp(): Promise<void> {
  const begin = await fetch("/passkeys/step-up/begin", { method: "POST", credentials: "same-origin" });
  if (!begin.ok) throw new Error("step-up unavailable");
  const options = await begin.json(); // PublicKeyCredentialRequestOptions from the server

  // The server sends base64url strings; WebAuthn wants ArrayBuffers.
  options.challenge = b64urlToBuf(options.challenge);
  for (const cred of options.allowCredentials ?? []) cred.id = b64urlToBuf(cred.id);

  const assertion = (await navigator.credentials.get({ publicKey: options })) as PublicKeyCredential | null;
  if (!assertion) throw new Error("no passkey assertion");
  const response = assertion.response as AuthenticatorAssertionResponse;

  const finish = await fetch("/passkeys/step-up/finish", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      id: assertion.id,
      rawId: bufToB64url(assertion.rawId),
      type: assertion.type,
      response: {
        clientDataJSON: bufToB64url(response.clientDataJSON),
        authenticatorData: bufToB64url(response.authenticatorData),
        signature: bufToB64url(response.signature),
        userHandle: response.userHandle ? bufToB64url(response.userHandle) : undefined,
      },
      clientExtensionResults: assertion.getClientExtensionResults(),
    }),
  });
  if (!finish.ok) throw new Error("step-up failed");
}

// Usage: run the request; on 403 passkey_required, complete stepUp(), then
// obtain a NEW Verity token for "sensitive" (tokens are single-use) and retry.
```

`client.html` in this folder is a runnable version of the same calls with a locally generated challenge, so you can see the API shape before a server exists.

## Checklist before shipping

- [ ] Challenge is generated by the server, at least 32 random bytes, single-use, short TTL, bound to the session and user.
- [ ] `RPID` is your registrable domain; `RPOrigins` lists exact origins; both are checked on every ceremony.
- [ ] Assertion is verified server-side with the stored public key; a client-supplied "verified" flag is never read.
- [ ] Sign counter regressions are rejected (or the authenticator is flagged); clones are treated as compromised.
- [ ] User verification requirement matches your risk (prefer `preferred`/`required` for sensitive actions).
- [ ] Step-up is bound to the session that requested it and expires after a short window; it is cleared on logout, password change and privilege changes.
- [ ] Sensitive requests still carry a fresh single-use Verity token for the sensitive action.
- [ ] WebAuthn runs on HTTPS or `localhost` only; the page and the relying-party origin match.
- [ ] Recovery path exists (a second passkey, or an admin-supported recovery flow) so a lost authenticator cannot lock people out permanently.
- [ ] Tokens, assertions and ceremony payloads are never logged.

## See also

- [`docs/SECURITY.md`](../../docs/SECURITY.md) — Verity threat model and the note recommending passkeys/WebAuthn as a second factor for admin surfaces.
- [`sdk/go/verity`](../../sdk/go/verity) — `Middleware`, `Client`, `Config`.
- [`examples/go`](../go) — minimal Verity middleware example.
