# Third-Party Notices

Bahurupa is licensed under the Apache License 2.0 (see [`LICENSE`](LICENSE)).

This file lists third-party software, services, and data sources that Bahurupa
uses, bundles, downloads, or integrates with. Third-party components remain
subject to their own licenses, terms, and policies.

## Bundled in this repository / release binaries

### Inter fonts (desktop UI)
- Files: `crates/rethink-app/assets/fonts/Inter-*.otf`
- License: SIL Open Font License 1.1 (see `crates/rethink-app/assets/fonts/Inter-LICENSE.txt`)
- Copyright: The Inter Project Authors
- Source: https://github.com/rsms/inter

### JetBrains Mono font (desktop UI)
- File: `crates/rethink-app/assets/fonts/JetBrainsMono-Regular.ttf`
- License: Apache License 2.0 (see `crates/rethink-app/assets/fonts/JetBrainsMono-LICENSE.txt`)
- Copyright: JetBrains s.r.o.
- Source: https://github.com/JetBrains/JetBrainsMono

### egui/epaint default font dependencies (Rust crates)
The desktop app uses `eframe`/`egui` with default fonts enabled. The
`epaint_default_fonts` crate is licensed as `(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0`.
See the crate metadata/source in the Cargo dependency graph for the exact
upstream font files and notices.

## Downloaded by optional helpers (not bundled in source)

### usque (Cloudflare WARP MASQUE client, optional)
- Used by: `packaging/rethink-warp-helper` (user-invoked, explicit opt-in)
- Upstream: https://github.com/Diniboy1123/usque
- License: MIT (per upstream repository metadata)
- Version pinned by helper: `v0.0.0` is not used; see `VERSION`/`URL`/`ZIP_SHA256` in `packaging/rethink-warp-helper` for the exact pinned release and checksum.
- Behavior: downloaded only when the user runs the helper; SHA-256 verified before install; not redistributed by this source repository.

### wireproxy (WireGuard userspace proxy, optional/helper-installed)
- Used by: `packaging/rethink-wg-helper` and WireGuard import feature
- Upstream: https://github.com/pufferffish/wireproxy (fork lineage) / https://github.com/whyvl/wireproxy and https://github.com/octeep/wireproxy lineage exists; the pinned release used by this project is:
  https://github.com/WhyNotHugo/wireproxy is not used. Pinned release: https://github.com/octeep/wireproxy is not the pinned source.
