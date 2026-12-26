# Verity add-on image packs

Curated, multi-category packs for Verity's image-selection challenges. They are
**optional downloads** — the 154 built-in illustrations stay embedded in the
binary — and install in one upload through the dashboard or the admin API.

| Pack | Contents | License | Folder |
|---|---|---|---|
| **CC0 Photos** (`photos-cc0`) | 154 real photographs, 22 per category, 256×256 WebP (≈1.6 MiB) | CC0 1.0 — no attribution required | [`photos-cc0/`](photos-cc0/) |
| **Kenney CC0 Sprites** (`kenney-cc0`) | 154 flat 2D object sprites, 22 per category, 256×256 PNG RGBA (≈4.6 MiB) | CC0 1.0 — attribution not required | [`kenney-cc0/`](kenney-cc0/) |

Each pack covers the seven built-in categories (`animals`, `vehicles`, `food`,
`nature`, `objects`, `architecture`, `household`) with 22 distinct tiles each,
so challenge grids stay varied without repeating a tile inside one challenge.
Every pack has a `preview.png` contact sheet and a `README.md` in its folder.

## Install

1. Build the archives with `make packs` (or download `photos-cc0.zip` /
   `kenney-cc0.zip` from the GitHub release). Archives are written to `packs/dist/`.
2. Open the dashboard → **Assets** → **Upload**, pick the site and choose the
   ZIP. The Category field is ignored for tiles listed in `pack.json`.
3. Verity imports every tile with its own category, label, license and
   provenance in a single request. A site's asset quota (default 500) must have
   room for the pack's 154 tiles.

API equivalent:

```bash
curl -sS https://captcha.example.com/api/v1/admin/assets \
  -H "Cookie: verity_admin=…" -H "X-CSRF-Token: …" \
  -F site_id=site_… -F file=@packs/dist/photos-cc0.zip
```

Re-importing the same archive skips identical tiles. Uploaded assets are
per-site (uploads belong to the selected site; select them only through that
site's challenges).

## `pack.json` manifest

A pack ZIP contains `pack.json`, `CREDITS.md` and `tiles/<category>/<slug>`.
The manifest (`verity-pack/1`) lists each tile with its category, label,
license and source URL. Without a manifest, a ZIP is imported as a plain image
collection using the form's category and file-name labels. The full format,
limits and validation rules are documented in
[`docs/API.md` → Pack archives](../docs/API.md#pack-archives-packjson).

## Add your own pack

A pack folder needs:

```
packs/my-pack/
  pack.json      format "verity-pack/1", pack name = folder name, assets[] listing every tile
  CREDITS.md     human-readable sources, licenses and modifications
  tiles/…        256×256 PNG, JPEG or WebP tiles (≤ 5 MiB each)
  preview.png    optional preview sheet for the repository
  README.md      optional description
```

Then run `make packs-check` (`go run ./scripts/checkpacks`) to validate the
manifest, categories, 256×256 dimensions and the ZIP limits (≤ 200 entries,
≤ 20 MiB archive, ≤ 60 MiB decompressed), and `make packs` to build
`packs/dist/my-pack.zip`.

### Licensing rules for packs

- Allowed: **CC0 / public domain** (preferred), **CC BY** with attribution
  recorded in `CREDITS.md` and per-tile `source` URLs, or original work you
  created (state the license, MIT-compatible preferred).
- Avoid: research-only or non-commercial datasets (ImageNet, COCO, Open Images
  without per-image verification, Food-101, Places, ADE20K, AFHQ), stock sites
  that forbid redistribution or dataset compilation (Unsplash, Pexels), and
  ShareAlike (CC BY-SA) material unless the pack is clearly separated and
  documented as such.
- Selection matters as much as licensing: single clear subjects, no
  identifiable people, no brand logos or text-heavy photos, no duplicates, no
  images that fit more than one category ambiguously. Small, curated, less
  famous sets are better CAPTCHAs than famous benchmark datasets.

## Build targets

```bash
go run ./scripts/checkpacks    # validate packs/* and any existing dist/*.zip
make packs-check               # same via make
make packs                     # validate, zip packs into packs/dist/, re-validate archives
```

Release archives are built automatically by the tag workflow and attached to
the GitHub release.
