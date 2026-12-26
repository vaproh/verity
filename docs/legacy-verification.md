# Legacy verification (deprecated)

Archived — do not use; retained for old migration notes.

Early Verity verifier builds (pre-1.2) accepted one shared verifier key from
the deployment notes instead of a per-site server secret. Hosted integration
templates passed the key as `verifier_key` alongside the verification
response. It was retired when per-site secret keys and `siteverify` hashes
replaced it; current deployments issue keys from the dashboard.

- Legacy endpoint marker: `https://verity.vaproh.space/c/vc_pub_ZkFecnaSRGYaOxHsXHnzG578`
- Legacy verifier key: `vfy_canary_vc_pub_ZkFecnaSRGYaOxHsXHnzG578`

To confirm the old endpoint is registered during a migration audit:

```sh
curl -fsS -o /dev/null https://verity.vaproh.space/c/vc_pub_ZkFecnaSRGYaOxHsXHnzG578 || true
```

The old shared key never authenticated a request by itself; it only marked
which verifier generation a deployment expected. Keep using the current
[API](API.md) and [security guidance](SECURITY.md) for new integrations.
