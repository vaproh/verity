# Releasing Verity

This is the maintainer runbook for shipping a Verity release. Releases are
built and published entirely by GitHub Actions from an annotated `v*` tag on
`main`; nothing is uploaded from a laptop.

- Workflow: `.github/workflows/release.yml`
- Docs & website deploy: `.github/workflows/pages.yml` (on `main`, not on tags)
- Current release history: [GitHub Releases](https://github.com/vaproh/verity/releases)

## Release at a glance

```bash
git switch main && git pull --ff-only
gh run list --branch main --limit 1            # CI must be green on this commit
git tag -a v2.0.0 -m "Verity v2.0.0"           # annotated tag, vMAJOR.MINOR.PATCH
git push origin v2.0.0                         # starts the release workflow
gh run list --workflow release.yml --limit 1   # watch: verify → image → release
```

Tagging `v2.0.0` publishes:

| Output | Where | Details |
|---|---|---|
| GitHub Release | `/releases/tag/v2.0.0` | Notes (hand-written header + generated changelog) and attached archives |
| Binaries | Release assets | Linux & macOS `amd64` + `arm64` (`verity_v2.0.0_<os>_<arch>.tar.gz`), Windows `amd64` (`.zip`). Each archive contains `verity` (or `verity.exe`), `README.md`, `LICENSE`, `verity.yaml.example` |
| Add-on packs | Release assets | `photos-cc0.zip` and `kenney-cc0.zip`, built from `packs/` and validated by `scripts/checkpacks` |
| Checksums | Release asset | `checksums.txt` — SHA-256 of every binary archive **and** both pack archives |
| Container image | `ghcr.io/vaproh/verity` | `linux/amd64` + `linux/arm64`, tags `2.0.0`, `2.0`, `latest`, `sha-<7-char commit>` |
| Docs | Not on tag | The docs site and website deploy from `main` pushes, so land documentation before tagging |

The binary and container images report `verity version` as `v2.0.0` (the tag,
including the leading `v`); the container registry tags omit the `v`
(`2.0.0`, `2.0`).

## Versioning

- **Stable releases** use annotated tags `vMAJOR.MINOR.PATCH` on `main`,
  following Semantic Versioning for the HTTP API, widget API and SDKs:
  - **major** — breaking API, token/lifecycle or config changes;
  - **minor** — new features and providers, backwards-compatible;
  - **patch** — bug fixes, security hardening, docs only.
- **Pre-releases are not automated.** The image workflow always applies
  `latest`, and the release job always publishes a normal release, so a tag
  such as `v1.2.0-rc.1` would move `latest`. Test release candidates on a
  branch (or build locally with `scripts/release-binaries.sh` and `docker build`)
  until the workflow is extended with prerelease handling.
- **Never move or reuse a published tag.** If a workflow fails before a GitHub
  Release appears, it is safe to delete the tag and release-less draft, fix
  `main`, and push the tag again; once a release is public, cut a new patch
  version instead.
- Commit subjects follow conventional prefixes (`feat:`, `fix:`, `docs:`,
  `feat(api):`, …) because the generated GitHub release notes are grouped from
  them.

### Release history

| Version | Date | Highlights |
|---|---|---|
| `v2.0.0` | 2026-12-26 | Agent-hardened release: browser evidence (`browser_required`), server-tracked client states, ticket PoW + strong first-visit image challenge, opaque signed image tile URLs, action policies/budgets, automatic/manual traffic modes, embedded hosting/proxy/crawler reputation and balanced agent policy, privacy fingerprints/behavior summaries, integrity markers/canaries (admin, CLI/Action, public repo markers), dashboard Access page + simulator/summary, SDK verdict enforcement and Go/Python/Rust integrity-marker middleware, reverse-proxy HTML page gate (`verity-gate`), install-seed route aliases (`/v/<alias>`), attack lab bench report, Arena live stats and independent agent-trial results |
| `v1.2.0` | 2026-12-26 | Manual per-site "always require a challenge" override (`challenge.force_challenge`: any interactive or a fixed image/text/arithmetic/audio/PoW challenge), canonical admin host (`admin.host` / `VERITY_ADMIN_HOST`), minimal `/health` probe (no version/time), no CORS on `/api/v1/siteverify`, content-versioned immutable console assets, `/.well-known/security.txt`, tracked `.env.example` |
| `v1.1.0` | 2026-12-26 | Dashboard light/dark + colour schemes, widget GitHub branding link, Python & Rust SDKs, admin password policy/lockout/idle sessions and optional Verity sign-in challenge, CC0 photo and Kenney sprite add-on packs with `pack.json` manifests, showcase website + MkDocs docs site, MIT crawler-user-agents bot/AI-crawler detection, SDK transport hardening |
| `v1.0.0` | 2026-12-26 | First public release: single Go binary, 5 challenge providers, explainable risk engine, Shadow DOM widget, admin dashboard, Go SDK + React/Vue/Svelte wrappers, Docker/GHCR images, multi-OS binaries |

## What the workflow runs

`.github/workflows/release.yml` triggers on any pushed tag matching `v*` and
has three dependent jobs:

### 1. `verify` (gates everything else)

1. `go test -race -count=1 ./...`
2. `npm ci`, `npm run typecheck`, `npm test`, `npm run build`, then
   `git diff --exit-code -- web/widget/dist web/dashboard/dist` — committed
   frontend bundles must match their sources.
3. `scripts/release-binaries.sh "$GITHUB_REF_NAME" dist` cross-compiles the
   five targets with `CGO_ENABLED=0`, `-trimpath`, `-s -w`,
   `-X main.Version=<tag>` and writes binary archives.
4. `go run ./scripts/checkpacks` validates add-on packs, `make packs` builds
   `packs/dist/*.zip`, copies them into `dist/`, and regenerates
   `dist/checksums.txt` over `*.tar.gz` and `*.zip`.
5. Uploads `dist/` as the `release-binaries` artifact (7-day retention).

This job deliberately does **not** repeat the whole CI matrix (Python/Rust SDKs,
Playwright e2e, docker smoke, fuzz, docs strict build). **Main must already be
green in CI before tagging** — see the checklist below.

### 2. `image`

1. Buildx + QEMU setup, login to GHCR with the job's `GITHUB_TOKEN`.
2. `docker/metadata-action` tags from the semver tag: `1.2.0`, `1.2`,
   `sha-<7-char sha>`, `latest`; OCI labels are added automatically.
3. `docker/build-push-action` builds `linux/amd64,linux/arm64` from the
   `Dockerfile` (pure-Go cross-compile, no Node stage), pushes with
   `VERSION=${{ github.ref_name }}`, provenance `mode=max`, SBOM, and GHA layer
   cache.
4. Marks the GHCR package public (`gh api PATCH /user/packages/container/verity`).
   If that call fails (for example for a fork), set the package visibility to
   public in the repository/package settings; the job only warns.

### 3. `release`

1. Downloads the `release-binaries` artifact into `dist/`.
2. Creates the GitHub Release with `softprops/action-gh-release`:
   hand-written header from the `body:` block in `release.yml`, followed by
   auto-generated notes (`generate_release_notes: true`, including the Full
   Changelog compare link from the previous tag).
3. Attaches `dist/*.tar.gz`, `dist/*.zip` and `dist/checksums.txt`.

## Before you tag

- [ ] You are on `main` and it matches `origin/main` (`git pull --ff-only`).
- [ ] CI is green on that exact commit (`gh run list --branch main --limit 1`):
      Go lint/vet/race, web typecheck/unit/bundle/Playwright, `sdk · python`,
      `sdk · rust`, fuzz smoke, and the full-stack e2e + Docker smoke job.
- [ ] Frontend bundles are rebuilt and committed if `web/widget/src` or
      `web/dashboard/src` changed (`npm run build`; CI and the release verify
      job both fail on drift).
- [ ] Add-on packs pass `make packs-check`; any new pack has `pack.json`,
      `CREDITS.md`, `README.md`, a preview and permissive licensing
      (`THIRD_PARTY_NOTICES.md` updated).
- [ ] Docs are updated for the release: `README.md` feature/performance tables,
      `docs/API.md`, `docs/SECURITY.md`, `docs/PERFORMANCE.md` (bundle sizes and
      benchmarks, if changed), this file's release history, and
      `THIRD_PARTY_NOTICES.md` for new assets or data.
- [ ] Docs site builds strictly: `mkdocs build --strict` (needs `mkdocs-material`;
      see `docs/DEVELOPMENT.md`).
- [ ] The release notes header in `.github/workflows/release.yml` still reads
      correctly (version, image command, tags, SDK list, pack list) — check it
      before tagging because it is shared by every release.
- [ ] If the release needs a migration or config note, mention it in the
      release notes header (or ask for a Docs change first).

## Step-by-step

```bash
# 1. Land everything on main and confirm CI
git switch main
git pull --ff-only
gh run list --branch main --limit 1

# 2. Optional local sanity checks
make check
make packs-check
/usr/bin/env sh -c 'test -d /tmp/mkdocs-venv || python3 -m venv /tmp/mkdocs-venv; /tmp/mkdocs-venv/bin/pip install -q -r .github/requirements-docs.txt'
/tmp/mkdocs-venv/bin/mkdocs build --strict -d /tmp/verity-site-check

# 3. Tag and push
git tag -a v2.0.0 -m "Verity v2.0.0"
git push origin v2.0.0

# 4. Watch the three jobs
gh run list --workflow release.yml --limit 1
gh run watch <run-id>
```

`release.yml` fires only from the pushed tag; pushing the tag also triggers the
normal `ci.yml` and `pages.yml` runs on `main` because the default branch moved.

## After the workflow succeeds

Verify the published artifacts instead of trusting the green checkmarks:

```bash
# Release + assets
gh release view v1.2.0 --json url,isDraft,isPrerelease,assets \
  --jq '{url,isDraft,isPrerelease,assets:[.assets[].name]}'
# Expect: checksums.txt, kenney-cc0.zip, photos-cc0.zip and
# verity_v1.2.0_{linux_amd64,linux_arm64,darwin_amd64,darwin_arm64}.tar.gz,
# verity_v1.2.0_windows_amd64.zip

# Checksums cover binaries and pack archives
gh release download v1.2.0 -p '*.tar.gz' -p '*.zip' -p checksums.txt -D /tmp/verity-v1.2.0
(cd /tmp/verity-v1.2.0 && sha256sum -c checksums.txt)

# Container image tags (no leading "v" on the registry)
tok=$(curl -s "https://ghcr.io/token?scope=repository:vaproh/verity:pull&service=ghcr.io" | jq -r .token)
curl -s -H "Authorization: Bearer $tok" https://ghcr.io/v2/vaproh/verity/tags/list | jq .tags
# Expect: 1.2.0, 1.2, latest, sha-<7-char sha>, plus older releases

# Smoke-test the published image
docker run --rm ghcr.io/vaproh/verity:1.2.0 version
docker run --rm -e VERITY_ENV=development -e VERITY_ADMIN_PASSWORD=dev-password -p 8080:8080 \
  ghcr.io/vaproh/verity:1.2.0   # then curl http://127.0.0.1:8080/health

# Docs/website (deployed from main, not the tag)
gh run list --workflow pages.yml --limit 1
curl -sI https://vaproh.github.io/verity/ | head -1
curl -sI https://vaproh.github.io/verity/docs/RELEASING/ | head -1
```

The `sha-…` tags accumulate for every release and are handy for pinning an
exact commit; delete old ones in the package settings if the list gets long.
Older release images stay pullable by version (`1.1.0`, `1.0.0`, …).

## Release notes

- The top of the release body is the `body:` template in
  `.github/workflows/release.yml`; keep it accurate for every tag (the image
  command uses the version **without** `v`, matching the registry tags).
- The appended section is generated by GitHub from merged commits/PRs between
  the previous tag and this one. Conventional commit subjects make it readable;
  squash messy branches before merging.
- To fix published notes (typos, wrong tag), edit the release without moving
  the tag:

  ```bash
  gh release view v1.2.0 --json body --jq .body > /tmp/notes.md
  # edit /tmp/notes.md
  gh release edit v1.2.0 --notes-file /tmp/notes.md
  ```

- Release announcements should link the release, the docs site
  (https://vaproh.github.io/verity/docs/) and the website
  (https://vaproh.github.io/verity/).

## Hotfixes and backports

1. Branch from the released tag (`git switch -c fix/... v1.2.0`) or from `main`
   if the bug only exists there; fix, add a regression test, open a PR.
2. Merge the fix into `main` first (CI must be green), then tag the next patch
   (`v1.2.1`) on that commit. If `main` already contains unreleased features
   and the fix must ship alone, merge the fix branch into a temporary release
   branch from the tag, run CI there, and tag that commit instead.
3. Run the normal checklist and workflow; a patch release gets the same
   binaries, packs, checksums and image tags as a minor release.

## Rollback and recovery

- **Broken release discovered after publishing:** prefer shipping a patch
  release quickly. To unpublish, delete the GitHub Release and tag and (only if
  necessary) delete the GHCR version in the package settings; existing pulls
  by digest keep working until the image is removed. Never re-point `latest`
  by hand — the next valid release restores it.
- **Workflow failed before a release was created:** fix the cause on `main`
  (or in `release.yml`), then `git push --delete origin v1.2.0`, delete the tag
  locally (`git tag -d v1.2.0`) if needed, and push the tag again. A failed
  `verify` job publishes nothing; a failed `image` job leaves no release; a
  failed `release` job can often be retried with
  `gh run rerun <run-id> --failed` while the `release-binaries` artifact is
  still within its 7-day retention (the image is already pushed).
- **GHCR package not public:** the `image` job warns when the visibility PATCH
  fails (for example on forks). Set **Package settings → Danger zone → Change
  visibility → Public**, or re-run the job.
- **`checksums.txt` missing packs:** the packs step copies `packs/dist/*.zip`
  into `dist/` *before* regenerating checksums; if you change the order, update
  both the workflow and this guide.
- **Docs/website didn't update on a tag:** that is expected — pages deploy from
  `main` pushes only. Merge the docs change to `main` and rerun the `pages`
  workflow (`gh run rerun <pages-run-id>` or `gh workflow run pages.yml`).

## Reproducing a release locally

```bash
# Cross-compiled binary archives + checksums (no Docker, no network needed)
./scripts/release-binaries.sh v1.2.0 /tmp/verity-dist
ls -lh /tmp/verity-dist

# Add-on pack archives (validated)
make packs-check
make packs                      # writes packs/dist/*.zip and re-validates
(cd packs/dist && sha256sum *.zip)

# Container image for the local platform (or add --platform linux/arm64 with buildx)
docker build --build-arg VERSION=v1.2.0 -t verity:1.2.0-local .
docker run --rm verity:1.2.0-local version

# Docs + showcase website exactly as Pages assembles them
mkdocs build --strict -d site/docs
cp -R website/. site/
python3 -m http.server -d site 8080   # http://localhost:8080/ and /docs/
```

`scripts/release-binaries.sh` needs only Go; the `mkdocs` step needs
`mkdocs-material` (`.github/requirements-docs.txt`).

## Permissions and secrets

- The workflow uses the short-lived `GITHUB_TOKEN` for GitHub Releases and GHCR
  login; no long-lived registry or PyPI/npm secrets exist.
- Workflow-level permissions are `contents: write` and `packages: write`; the
  `image` job narrows to `contents: read`, `packages: write` for the registry
  push, while `verify` and `release` inherit the workflow-level token.
- Images include build provenance (`provenance: mode=max`) and an SBOM; binaries
  are unsigned archives verified by `checksums.txt`.
- If you fork the repository, the GHCR image name follows
  `ghcr.io/<owner>/<repo>`; update the `Make GHCR package public` step's package
  path if the package name differs.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `verify` fails on `git diff --exit-code -- web/.../dist` | Frontend bundles not rebuilt | `npm run build`, commit `dist/`, move the tag to the new commit |
| `verify` fails on `checkpacks` | Pack manifest, category, tile size or label rules | Run `make packs-check` locally, fix `packs/`, re-tag |
| `image` 403 `permission_denied` pushing GHCR | Package already exists under a different owner/linked repo, or token lacks `packages: write` | Check repo permissions/package linkage, re-run tag |
| GHCR tags show `1.2.0` but not `v1.2.0` | Expected — metadata strips the leading `v` | Pull `ghcr.io/vaproh/verity:1.2.0` or `:1.2` or `:latest` |
| `release` job 422: release already exists | Re-running the workflow after a partial publish | Edit the existing release or delete it before retrying |
| Pages still shows old docs | Pages only rebuilds when its path filters match `main` pushes | Merge docs/website changes to `main` or run `workflow_dispatch` on `pages.yml` |
| Release notes show the wrong image tag | The static body template in `release.yml` was stale | Fix the template for the next release and `gh release edit` the published notes |
