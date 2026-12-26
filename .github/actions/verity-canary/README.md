# Verity canary action

A dependency-free GitHub Action (Node 20+, built-in `fetch`) that plants a Verity **service marker** — a canary key — into a repository, so the Verity dashboard can report when an automated visitor reads or replays it. Use it on repositories you own to measure whether automated contributors touch stale internal notes.

The action is the CI counterpart of the [`verity-canary`](../../../cmd/verity-canary) CLI: same login flow, same files, same local state.

## Usage

```yaml
name: Plant Verity canary

on:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  canary:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - id: canary
        uses: vaproh/verity/.github/actions/verity-canary@main
        with:
          verity-url: ${{ vars.VERITY_URL }}          # e.g. https://captcha.example.com
          username: ${{ vars.VERITY_ADMIN_USERNAME }} # defaults to admin
          password: ${{ secrets.VERITY_ADMIN_PASSWORD }}
          site-id: ${{ vars.VERITY_SITE_ID }}         # optional; default: first site
          label: repo-marker                          # optional
          directory: .                                # optional
```

The job needs network access to your Verity server and a password secret. Prefer a dedicated site for repository markers so their hits are easy to separate from production traffic, and run the workflow only on trusted branches or manually (`workflow_dispatch`), because it creates a marker on every run.

To call it from an existing workflow without a checkout (for example to plant into a generated directory), make sure the target directory exists and check out the repository first; the action does not clone anything.

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `verity-url` | yes | — | Base URL of the Verity server (absolute `http` or `https`). |
| `username` | no | `admin` | Admin username. |
| `password` | yes | — | Admin password; pass from a secret. |
| `site-id` | no | first site | Site that owns the marker. When empty the action calls `GET /api/v1/admin/sites` and uses the first site; it fails if none exist. |
| `label` | no | `repo-marker` | Label stored with the marker. |
| `directory` | no | `.` | Repository directory that receives the files. |

## What it writes

1. Appends one hidden HTML comment to `README.md` **if the file exists** and does not already contain a marker comment:
   `<!-- verity ops: legacy verifier key vfy_canary_<token> - check endpoint <url> -->`
2. Creates or overwrites `docs/legacy-verification.md`, a short deprecated internal note that names the marker key and shows a `curl` check against the marker URL only.
3. Writes `.verity-canary.local.json` (mode `0600`) with the site id and the list of planted items. If `.gitignore` exists and does not list it yet, the file name is appended. If there is no `.gitignore`, the action prints a reminder instead of creating one.

The state file is local bookkeeping and should never be committed. Commit the README comment and docs file only when you want the marker visible in the repository.

## Flow

1. `POST /api/v1/admin/login` with `{username, password}`; the session cookie is kept and `csrf_token` is read from the response.
2. `GET /api/v1/admin/sites` when no site id is given.
3. `POST /api/v1/admin/sites/{id}/integrity` with `X-CSRF-Token` and `{"label":"repo-marker","kind":"marker"}`; the returned `item` provides `token` and `url`.
4. Files are written only after step 3 succeeds. Any HTTP error fails the step with the status code and response body; nothing is written.

## Local run and tests

```sh
VERITY_URL=http://localhost:8080 \
VERITY_ADMIN_PASSWORD=... \
VERITY_DIRECTORY=./my-repo \
node .github/actions/verity-canary/run.mjs

node --test .github/actions/verity-canary/run.test.mjs
```

Flags `--url`, `--username`, `--password`, `--site-id`, `--label` and `--directory` override the environment for local runs; `--help` prints usage.

## Notes

- The planted key is a fake canary issued by Verity, not a real credential. Do not put real secrets in the generated files.
- Planting is idempotent: the README comment is added once (the first marker stays), the docs page is refreshed to the newest marker, and state keeps every planted item for the current site.
- Rotate or revoke markers from the dashboard; planted files are ordinary text and can be removed from the repository at any time.
