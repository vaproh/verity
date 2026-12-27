# Third-party notices

Verity is MIT-licensed (see [`LICENSE`](LICENSE)). The following third-party
data and assets are included in this repository under their own licenses.

## Data

- **crawler-user-agents** — https://github.com/monperrus/crawler-user-agents — MIT License (Copyright © 2017 Martin Monperrus). A curated subset of its bot/crawler patterns is compiled into `internal/risk/collectors/useragent/crawlers_gen.go` by `scripts/gen-crawlers.mjs`; the full license text is in `internal/risk/collectors/useragent/crawler-user-agents.LICENSE`.
- **PxHere** — https://pxhere.com — CC0 1.0 Universal (public domain dedication). The 154 photographs in `packs/photos-cc0/` are derived from PxHere previews; per-image source URLs are listed in `packs/photos-cc0/pack.json` and `packs/photos-cc0/CREDITS.md`.
- **Kenney** — https://kenney.nl — CC0 1.0 Universal. The 154 sprites in `packs/kenney-cc0/` are derived from 15 Kenney asset packs (obtained from Kenney's OpenGameArt submissions); sources and modifications are listed in `packs/kenney-cc0/pack.json` and `packs/kenney-cc0/CREDITS.md`. Attribution is not required but appreciated.

## Fonts

- **Inter** (InterVariable) — SIL Open Font License 1.1 — `web/dashboard/src/fonts/OFL-Inter.txt`.
- **JetBrains Mono** — SIL Open Font License 1.1 — `web/dashboard/src/fonts/OFL-JetBrainsMono.txt`.
- **Libertinus Serif** — SIL Open Font License 1.1 — used by the showcase website (`website/assets/fonts/OFL-LibertinusSerif.txt`, `AUTHORS-LibertinusSerif.txt`).

## Go modules and other libraries

Third-party Go modules are listed in `go.mod` / `go.sum`, npm dev
dependencies in `package-lock.json` and Rust crates in `sdk/rust/Cargo.lock`;
each dependency's own license terms apply. The browser widget and dashboard
ship no third-party runtime JavaScript; the Python and Go SDK cores use only
their standard libraries.

## Argon2 reference C (WASM PoW module)

`third_party/argon2/` contains the reference Argon2 implementation by Daniel
Dinu, Dmitry Khovratovich, Jean-Philippe Aumasson and Samuel Neves, used under
CC0 1.0 / Apache-2.0 at your option (see `third_party/argon2/LICENSE`). It is
compiled to `web/widget/dist/widget-pq.wasm` by `scripts/build-pq-wasm.sh` for
the client-side memory-bound proof of work.
