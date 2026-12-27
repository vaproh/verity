# Step-up example (post-quantum, no passkeys)

This example shows how to require a second factor for sensitive actions
(password change, export, account deletion) without WebAuthn/passkeys. Verity
v3 excludes ECC-based WebAuthn; the example instead uses:

1. A fresh **one-time code** delivered out of band (shown in the JSON response
   only for this local demo), hashed with HMAC-SHA3-512 and stored for five
   minutes.
2. A short-lived **ML-DSA-65** signed step-up token bound to account, action,
   session and audience.
3. Server-side verification of both the Verity assurance floor (`assurance >= 2`)
   and the ML-DSA signature in `POST /step-up/finish` / `POST /action/sensitive`.

Run it with `go run ./examples/step-up` and call the endpoints with curl or the
dashboard. In production replace the demo code response with email/SMS/push
delivery and store challenges in your own database. For a stronger threat model
use hardware-bound one-time codes or a PQ signature token; never add ECC
WebAuthn to a strict v3 deployment.
