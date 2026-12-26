# Kenney CC0 Sprites — add-on image pack

154 flat 2D object sprites (7 categories × 22) for Verity's image-selection
challenges: `animals`, `vehicles`, `food`, `nature`, `objects`, `architecture`,
`household`.

![Preview](preview.png)

- **License:** [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/) — attribution is not required (credit to Kenney is appreciated).
- **Author:** [Kenney](https://kenney.nl) — packs obtained from Kenney's own OpenGameArt submissions (see [`CREDITS.md`](CREDITS.md) for the 15 source packs and their URLs).
- **Processing:** 2D animal sprites from Animal Pack Redux; the other subjects were rendered offline in Blender from Kenney's kit models (Car/Train/Watercraft/Food/Furniture/Survival/Holiday/Fantasy Town/Mini Shop/Mini Arcade/City/Nature kits) on transparent backgrounds, then cropped, scaled to fit a 256×256 canvas with ~12% padding and centred. Saved as 256×256 PNG (RGBA). Total payload ≈ 4.6 MiB (ZIP ≈ 3.5 MiB).
- **Selection:** one clearly identifiable object per tile, no text/UI, no people, no duplicates, 22 distinct tiles per category.

## Content

- `pack.json` — Verity pack manifest (`verity-pack/1`): per-tile `file`, `label`, `category`, `license`, `source`.
- `tiles/<category>/<slug>.png` — the 154 tiles (transparent background).
- `CREDITS.md` — source packs, author, license and modifications.
- `preview.png` — 21-tile preview sheet.

## Install into Verity

1. Build (`make packs`) or download `kenney-cc0.zip` from the GitHub release.
2. Dashboard → **Assets** → **Upload** → pick the site → choose `kenney-cc0.zip`.
3. All 154 tiles import in one request with their categories, labels and provenance (the Category form field is ignored for tiles listed in `pack.json`).

The site needs room in its asset quota (default 500). Remove tiles individually from **Assets** like any upload.
