# Step-up example (post-quantum, no passkeys)

This example shows how to require a second factor for sensitive actions
(password change, export, account deletion) without ECC-based passkey flows.
Verity v3 excludes classical elliptic-curve hardware/passkey standards; the
example instead uses:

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
use hardware-bound one-time codes or a post-quantum signature token; never add
ECC-based passkey flows to a strict v3 deployment.

In v3 the widget's certificate and edge tokens also use ML-DSA-65, and
`verity pki init|sign|verify` manages ML-DSA roots/leaves and detached release
signatures (see `docs/PQC.md`, `docs/PLATFORM.md`).
