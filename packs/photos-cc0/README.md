# CC0 Photos — add-on image pack

154 real photographs (7 categories × 22) for Verity's image-selection challenges:
`animals`, `vehicles`, `food`, `nature`, `objects`, `architecture`, `household`.

![Preview](preview.png)

- **License:** [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/) — no attribution required.
- **Source:** [PxHere](https://pxhere.com) ([terms](https://pxhere.com/en/terms)); every photo was dedicated to the public domain by its uploader. Per-tile provenance (photo page URL) is in `pack.json` → `assets[].source` and summarised in [`CREDITS.md`](CREDITS.md).
- **Processing:** EXIF orientation applied, centre-cropped to a square, resized to 256×256 WebP (quality 82). Total payload ≈ 1.6 MiB (≈ 3.2 MiB with the ZIP container).
- **Selection:** single clear subject per tile, no identifiable people, no brand logos, no text-heavy images, no duplicates, 22 distinct tiles per category.

## Content

- `pack.json` — Verity pack manifest (`verity-pack/1`): per-tile `file`, `label`, `category`, `license`, `source`.
- `tiles/<category>/<slug>.webp` — the 154 tiles.
- `CREDITS.md` — license, terms and provenance list.
- `preview.png` — 21-tile preview sheet.

## Install into Verity

1. Build (or download from the GitHub release) `photos-cc0.zip`, which contains `pack.json`, `CREDITS.md` and `tiles/`.
2. Open the dashboard → **Assets** → **Upload**.
3. Select the target site and drop in `photos-cc0.zip` (the Category field is ignored for tiles listed in `pack.json`).
4. Verity imports all 154 tiles with their categories, labels and provenance in one go.

Command line equivalent:

```bash
curl -sS https://captcha.example.com/api/v1/admin/assets \
  -H "Cookie: verity_admin=…" -H "X-CSRF-Token: …" \
  -F site_id=site_… -F file=@packs/dist/photos-cc0.zip
```

The site's asset quota (default 500) must have room for the pack. Remove the pack from a site with the normal per-asset delete in **Assets**.

## Rebuild the archive

```bash
make packs          # validates all packs and writes packs/dist/<name>.zip
make packs-check    # go run ./scripts/checkpacks
```

The tiles are committed; rebuilding only re-zips them.
