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
- Pinned release: v5.0.0 (see `VERSION`/`URL`/`ZIP_SHA256` in `packaging/rethink-warp-helper`)
- Behavior: downloaded only when the user runs the helper; SHA-256 verified before install; not bundled in this source repository.

### wireproxy (WireGuard userspace proxy, optional/helper-installed)
- Used by: `packaging/rethink-wg-helper` and WireGuard `.conf` import feature
- Upstream: https://github.com/windtf/wireproxy
- License: ISC (per upstream repository metadata)
- Pinned release: v1.1.3 (see `VERSION`/`URL`/`TARBALL_SHA256` in `packaging/rethink-wg-helper` and `packaging/build-deb.sh`)
- Behavior: downloaded only when the user runs the helper, or bundled into the Linux amd64 `.deb` by `packaging/build-deb.sh` (SHA-256 verified). Not bundled in source tarball source form beyond packaging scripts.

## External services / data sources (not bundled)

These are accessed only when configured/enabled by the user or by normal feature
use. They have their own terms, privacy policies, and licenses.

- **Cloudflare WARP / Cloudflare services** (optional): used only when the user
  installs/configures WARP exits via `rethink-warp-helper`/usque or selects
  Cloudflare DNS endpoints. Bahurupa does **not** bundle the official Cloudflare
  WARP app and does not modify Cloudflare binaries. Cloudflare's applicable
  terms/policies apply to use of Cloudflare services, including:
  - WARP client legal: https://developers.cloudflare.com/warp-client/legal/
  - Cloudflare Application Terms of Service: https://www.cloudflare.com/application/terms/
  - Cloudflare Privacy Policy / Application Privacy Policy links from the WARP legal page
  The helper requires `--accept-tos` before WARP registration/install; its
  default `auto`/Tor modes never provision WARP without that explicit opt-in.
  WARP is not an anonymity service: traffic is TLS-encrypted in transit to
  Cloudflare and decrypted there, so Cloudflare can observe and may log/retain
  source IP, destinations/DNS and traffic metadata under its own policies.
  Users are responsible for reviewing and complying with Cloudflare's current
  terms and privacy policy.
- **Tor** (optional): Bahurupa can route traffic through a local Tor SOCKS
  listener if the user configures it; the exit-pool helper defaults to 40
  credential-isolated Tor profiles. Tor pluggable transports/bridges (for
  example obfs4) are external Tor configuration and are not bundled by this
  project. Tor is not bundled or distributed by this project. Users must comply
  with applicable laws and Tor/network/operator policies. Tor is a trademark of The Tor Project; Bahurupa is not affiliated
  with or endorsed by The Tor Project.
- **DNS resolvers / DoH / DoT providers** selected by the user (Cloudflare,
  Google, Quad9, AdGuard, custom, etc.): subject to provider terms/policies.
- **Blocklist sources** (optional presets/custom URLs): fetched by user action
  or enabled preset configuration. Examples include StevenBlack, HaGeZi,
  AdGuard, OISD, Phishing Army, URLhaus/Malware domains, Spam404, and other
  user-supplied lists. Each list remains under its upstream license/terms.
- **GeoIP/ASN data**: iptoasn.com TSV data is downloaded/cached locally for
  country/ASN display when used; subject to upstream terms.

## Rust dependency licenses (Cargo workspace)

Generated from `cargo metadata --format-version=1 --locked --offline` (330
non-workspace packages). This is a license summary, not a substitute for the
upstream crate license texts.

## MIT OR Apache-2.0 (147)
- ahash 0.8.17
- android-activity 0.6.2
- android_system_properties 0.1.7
- arboard 3.7.0
- arrayvec 0.7.9
- as-raw-xcb-connection 1.0.1
- ash 0.38.0+1.3.281
- bitflags 2.13.2
- bumpalo 3.20.4
- cc 1.15.0
- cfg-if 1.0.5
- core-foundation 0.9.4
- core-foundation-sys 0.8.7
- core-graphics 0.23.2
- core-graphics-types 0.1.3
- crc32fast 1.5.6
- crossbeam-utils 0.8.23
- displaydoc 0.2.7
- document-features 0.2.12
- ecolor 0.31.1
- eframe 0.31.1
- egui 0.31.1
- egui-wgpu 0.31.1
- egui-winit 0.31.1
- egui_glow 0.31.1
- emath 0.31.1
- epaint 0.31.1
- errno 0.3.15
- fdeflate 0.3.7
- find-msvc-tools 0.1.18
- flate2 1.1.11
- form_urlencoded 1.2.3
- futures-core 0.3.34
- futures-task 0.3.34
- futures-util 0.3.34
- getrandom 0.2.17
- getrandom 0.4.4
- gpu-alloc 0.6.2
- gpu-alloc-types 0.3.1
- gpu-descriptor 0.3.2
- gpu-descriptor-types 0.2.0
- half 2.7.1
- hashbrown 0.15.5
- hashbrown 0.17.2
- heck 0.5.0
- hermit-abi 0.5.3
- idna 1.1.0
- image 0.25.10
- itoa 1.0.19
- jni 0.22.5
- jni-macros 0.22.5
- jni-sys 0.3.1
- jni-sys 0.4.1
- jni-sys-macros 0.4.1
- jobserver 0.1.36
- js-sys 0.3.107
- libc 0.2.192
- litrs 1.1.0
- lock_api 0.4.14
- log 0.4.35
- memmap2 0.9.12
- metal 0.31.0
- naga 24.0.0
- ndk 0.9.0
- ndk-context 0.1.1
- ndk-sys 0.5.0+25.2.9519653
- ndk-sys 0.6.0+11769913
- num-traits 0.2.19
- once_cell 1.21.4
- parking_lot 0.12.5
- parking_lot_core 0.9.12
- paste 1.0.15
- percent-encoding 2.3.2
- pkg-config 0.3.34
- png 0.18.1
- proc-macro-crate 3.5.0
- proc-macro2 1.0.107
- profiling 1.0.18
- quote 1.0.47
- regex-lite 0.1.9
- renderdoc-sys 1.1.0
- rustc_version 0.4.1
- rustls-pki-types 1.16.0
- rustversion 1.0.23
- scopeguard 1.2.0
- semver 1.0.28
- serde 1.0.230
- serde_core 1.0.230
- serde_derive 1.0.230
- serde_json 1.0.157
- shlex 2.0.1
- simdutf8 0.1.5
- smallvec 1.16.7
- smol_str 0.2.2
- stable_deref_trait 1.2.1
- static_assertions 1.1.0
- syn 2.0.119
- syn 3.0.10
- thiserror 1.0.69
- thiserror 2.0.21
- thiserror-impl 1.0.69
- thiserror-impl 2.0.21
- toml_datetime 1.1.3+spec-1.1.0
- toml_edit 0.25.22+spec-1.1.0
- toml_parser 1.1.7+spec-1.1.0
- ttf-parser 0.25.1
- unicode-segmentation 1.14.0
- unicode-width 0.1.14
- unicode-xid 0.2.6
- url 2.5.9
- wasm-bindgen 0.2.130
- wasm-bindgen-futures 0.4.80
- wasm-bindgen-macro 0.2.130
- wasm-bindgen-macro-support 0.2.130
- wasm-bindgen-shared 0.2.130
- web-sys 0.3.107
- web-time 1.1.0
- webbrowser 1.2.8
- weezl 0.1.12
- wgpu 24.0.5
- wgpu-core 24.0.5
- wgpu-hal 24.0.4
- wgpu-types 24.0.0
- windows 0.58.0
- windows-core 0.58.0
- windows-implement 0.58.0
- windows-interface 0.58.0
- windows-link 0.100.0
- windows-link 0.101.0
- windows-link 0.2.1
- windows-result 0.2.0
- windows-strings 0.1.0
- windows-sys 0.101.0
- windows-sys 0.52.0
- windows-sys 0.59.0
- windows-sys 0.61.2
- windows-targets 0.52.6
- windows_aarch64_gnullvm 0.52.6
- windows_aarch64_msvc 0.52.6
- windows_i686_gnu 0.52.6
- windows_i686_gnullvm 0.52.6
- windows_i686_msvc 0.52.6
- windows_x86_64_gnu 0.52.6
- windows_x86_64_gnullvm 0.52.6
- windows_x86_64_msvc 0.52.6
- x11rb 0.13.2
- x11rb-protocol 0.13.2

## MIT (70)
- block 0.1.6
- block2 0.5.1
- calloop 0.13.0
- calloop 0.14.5
- calloop-wayland-source 0.3.0
- calloop-wayland-source 0.4.2
- cfg_aliases 0.2.2
- crunchy 0.2.4
- dispatch 0.2.0
- dlib 0.5.3
- fax 0.2.7
- glutin-winit 0.5.0
- libredox 0.1.25
- malloc_buf 0.0.6
- memoffset 0.9.1
- objc 0.2.7
- objc-sys 0.3.5
- objc2 0.5.3
- objc2 0.6.5
- objc2-app-kit 0.2.2
- objc2-cloud-kit 0.2.2
- objc2-contacts 0.2.2
- objc2-core-data 0.2.2
- objc2-core-image 0.2.2
- objc2-core-location 0.2.2
- objc2-encode 4.1.0
- objc2-foundation 0.2.2
- objc2-foundation 0.3.2
- objc2-link-presentation 0.2.2
- objc2-metal 0.2.2
- objc2-quartz-core 0.2.2
- objc2-symbols 0.2.2
- objc2-ui-kit 0.2.2
- objc2-uniform-type-identifiers 0.2.2
- objc2-user-notifications 0.2.2
- orbclient 0.3.55
- ordered-float 4.6.0
- quick-xml 0.41.0
- redox_syscall 0.4.1
- redox_syscall 0.5.18
- redox_syscall 0.9.5
- simd-adler32 0.3.10
- slab 0.4.12
- smithay-client-toolkit 0.19.2
- smithay-client-toolkit 0.20.0
- smithay-clipboard 0.7.3
- strum 0.26.3
- strum_macros 0.26.4
- synstructure 0.14.0
- tiff 0.11.3
- tokio 1.54.2
- tracing 0.1.45
- tracing-core 0.1.37
- wayland-backend 0.3.17
- wayland-client 0.31.15
- wayland-csd-frame 0.3.0
- wayland-cursor 0.31.14
- wayland-protocols 0.32.13
- wayland-protocols-experimental 20250721.0.1
- wayland-protocols-misc 0.3.12
- wayland-protocols-plasma 0.3.12
- wayland-protocols-wlr 0.3.12
- wayland-scanner 0.31.11
- wayland-sys 0.31.11
- winnow 1.0.5
- x11-dl 2.21.0
- xcursor 0.3.12
- xkbcommon-dl 0.4.2
- xml-rs 0.8.29
- zmij 1.0.23

## Apache-2.0 OR MIT (18)
- atomic-waker 1.1.2
- autocfg 1.5.2
- bit-set 0.8.0
- bit-vec 0.8.0
- concurrent-queue 2.5.0
- equivalent 1.0.3
- idna_adapter 1.2.2
- indexmap 2.15.0
- nohash-hasher 0.2.0
- pin-project 1.2.0
- pin-project-internal 1.2.0
- pin-project-lite 0.2.19
- polling 3.12.0
- rustc-hash 2.1.5
- simd_cesu8 1.2.1
- utf8_iter 1.1.0
- utf_types 1.0.0
- zeroize 1.9.2

## Unicode-3.0 (18)
- icu_collections 2.4.0
- icu_locale_core 2.4.0
- icu_normalizer 2.4.0
- icu_normalizer_data 2.4.0
- icu_properties 2.4.0
- icu_properties_data 2.4.0
- icu_provider 2.4.0
- litemap 0.8.3
- potential_utf 0.1.6
- tinystr 0.8.5
- writeable 0.6.4
- yoke 0.8.4
- yoke-derive 0.8.4
- zerofrom 0.1.8
- zerofrom-derive 0.1.8
- zerotrie 0.2.5
- zerovec 0.11.9
- zerovec-derive 0.11.7

## MIT/Apache-2.0 (14)
- bitflags 1.3.2
- downcast-rs 1.2.1
- foreign-types 0.5.0
- foreign-types-macros 0.2.4
- foreign-types-shared 0.3.1
- khronos-egl 6.0.0
- plain 0.2.3
- quick-error 2.0.1
- scoped-tls 1.0.1
- type-map 0.5.1
- version_check 0.9.5
- winapi 0.3.9
- winapi-i686-pc-windows-gnu 0.4.0
- winapi-x86_64-pc-windows-gnu 0.4.0

## Apache-2.0 (13)
- ab_glyph 0.2.33
- ab_glyph_rasterizer 0.1.10
- codespan-reporting 0.11.1
- gethostname 1.1.0
- gl_generator 0.14.0
- glutin 0.32.3
- glutin_egl_sys 0.7.1
- glutin_glx_sys 0.6.1
- glutin_wgl_sys 0.6.1
- khronos_api 3.1.0
- owned_ttf_parser 0.25.3
- spirv 0.3.0+sdk-1.3.268.0
- winit 0.30.13

## Zlib OR Apache-2.0 OR MIT (7)
- bytemuck 1.25.2
- bytemuck_derive 1.12.1
- dispatch2 0.3.1
- objc2-app-kit 0.3.2
- objc2-core-foundation 0.3.2
- objc2-core-graphics 0.3.2
- objc2-io-surface 0.3.2

## MIT OR Apache-2.0 OR Zlib (6)
- cursor-icon 1.2.0
- glow 0.16.0
- raw-window-handle 0.6.2
- xkeysym 0.2.1
- zune-core 0.5.5
- zune-jpeg 0.5.17

## Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT (5)
- linux-raw-sys 0.12.1
- linux-raw-sys 0.4.15
- rustix 0.38.44
- rustix 1.1.6
- wasi 0.11.1+wasi-snapshot-preview1

## Unlicense OR MIT (4)
- byteorder-lite 0.1.0
- memchr 2.8.4
- termcolor 1.4.1
- winapi-util 0.1.11

## ISC (3)
- libloading 0.8.9
- rustls-webpki 0.103.17
- untrusted 0.9.0

## Zlib (3)
- foldhash 0.1.5
- slotmap 1.1.1
- zlib-rs 0.6.10

## BSD-2-Clause OR Apache-2.0 OR MIT (2)
- zerocopy 0.8.66
- zerocopy-derive 0.8.66

## BSD-3-Clause OR Apache-2.0 (2)
- moxcms 0.8.2
- pxfm 0.2.2

## BSD-3-Clause OR MIT OR Apache-2.0 (2)
- num_enum 0.7.6
- num_enum_derive 0.7.6

## BSL-1.0 (2)
- clipboard-win 5.5.0
- error-code 3.4.0

## MIT OR Zlib OR Apache-2.0 (2)
- miniz_oxide 0.8.9
- miniz_oxide 0.9.1

## (MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0 (1)
- epaint_default_fonts 0.31.1

## (MIT OR Apache-2.0) AND Unicode-3.0 (1)
- unicode-ident 1.0.27

## 0BSD OR MIT OR Apache-2.0 (1)
- adler2 2.0.1

## Apache-2.0 AND ISC (1)
- ring 0.17.14

## Apache-2.0 AND MIT (1)
- dpi 0.1.2

## Apache-2.0 OR ISC OR MIT (1)
- rustls 0.23.49

## Apache-2.0/MIT (1)
- rustc-hash 1.1.0

## BSD-3-Clause (1)
- subtle 2.6.1

## CC0-1.0 (1)
- hexf-parse 0.2.1

## CDLA-Permissive-2.0 (1)
- webpki-roots 1.0.12

## MIT / Apache-2.0 (1)
- cgl 0.3.2

## MIT OR Apache-2.0 OR LGPL-2.1-or-later (1)
- r-efi 7.2.0

## Verification note

Dependency license information was collected from crate metadata on 2026-12-29.
For authoritative terms, consult each upstream project/repository and the Cloudflare/Tor legal pages linked above.
