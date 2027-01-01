# Parru Third-Party Notices


The SDK wheel includes the core Wasm64 interpreters and standard library.
The CDN inventory below documents earlier optional builds separately.

The documentation embeds Atkinson Hyperlegible (regular and bold),
copyright 2020 Braille Institute of America, Inc., under the
[SIL Open Font License 1.1](docs/guide/Atkinson-Hyperlegible-OFL.txt).
The Latin WOFF2 files come from [Fontsource](https://fontsource.org/fonts/atkinson-hyperlegible).

Parru is licensed primarily under the **Apache License, Version 2.0** (`Apache-2.0`;
see root [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)), with an `MIT` fallback applied
strictly where required by third-party dependencies. This document enumerates every
third-party Rust crate, Python dependency, precompiled Wasm64 CDN release artifact, and
embedded native guest port redistributed or referenced by Parru.

The [GCC configuration header](guest/sysroot-w64/include_cxx/bits/c++config.h)
retains its upstream notice. See [GPL version 3](guest/sysroot-w64/include_cxx/bits/COPYING3)
and the [GCC Runtime Library Exception](guest/sysroot-w64/include_cxx/bits/COPYING.RUNTIME).

## 1. Inventory Summary

| Category | Count | Details |
| --- | ---: | --- |
| Parru First-Party Rust Crates | 7 | `5` host workspace members + `2` standalone Wasm64 guest crates (all `Apache-2.0`) |
| Host Third-Party Rust Crates (`cargo metadata`) | 779 | `715` distinct crate names across `45` SPDX expressions |
| Locked Python Third-Party Dependencies (`uv.lock`) | 126 | Runtime, optional and development dependencies |
| Precompiled Wasm64 CDN Artifacts (`v0.0.3-py3.15.3`) | 91 | `4` base CPython/stdlib + `43` scalar dylink `.wasm` + `3` simd128 dylink `.wasm` + `41` `site-zip` archives |
| Tracked Guest Native C/C++ Ports (`provenance/*.json`) | 14 | Upstream C/C++ ports compiled into freestanding Wasm64 runtime & bundles |
| Mandatory Weak-Copyleft (`MPL-2.0`) Notices | 8 | Explicit MPL-2.0 Section 3.2 source-availability notices below |
| Mandatory Strong-Copyleft (`GPL`/`AGPL`-only) Components | 0 | Zero strong-copyleft-only dependencies in host runtime or CDN release |

## 2. Weak-Copyleft (`MPL-2.0`) Source-Availability Notices

Parru host binaries, Python environments, and precompiled Wasm64 CDN release artifacts
incorporate or reference the following components governed in whole or in part by the
**Mozilla Public License, Version 2.0 (`MPL-2.0`)**. Pursuant to **Section 3.2 of the
MPL-2.0**, the Source Code Form of each Covered Software component is available free of
charge from its upstream source repository listed below, together with any Parru build
recipes and patches published in this repository. The full text of the Mozilla Public
License, Version 2.0 is available at <https://mozilla.org/MPL/2.0/>.

Under the MPL-2.0, file-level source-availability obligations apply strictly to the
MPL-2.0 Covered Software files and do not affect the `Apache-2.0` licensing of
Parru-authored code.

| Component | Version | Ecosystem | SPDX License | Upstream Source Code URL | Distribution Scope |
| --- | --- | --- | --- | --- | --- |
| `pathspec` | `1.1.1` | Host Python dependency (dev) | `MPL-2.0` | https://github.com/cpburnz/python-pathspec | Locked in `uv.lock` (`dev` dependency graph) |
| `certifi` | `2026.11.20` | Host Python dependency (optional) | `MPL-2.0` | https://github.com/certifi/python-certifi | Locked in `uv.lock` (`optional` dependency graph) |
| `tqdm` | `4.70.2` | Host Python dependency (verification) | `MPL-2.0 AND MIT` | https://github.com/tqdm/tqdm | Locked in `uv.lock` (`verification` dependency graph) |
| `astral-version-ranges` | `0.2.3` | Host Rust crate (Cargo) | `MPL-2.0` | https://github.com/astral-sh/pubgrub | Linked into Parru Rust host workspace binaries / `_native` |
| `colored` | `3.1.1` | Host Rust crate (Cargo) | `MPL-2.0` | https://github.com/colored-rs/colored | Linked into Parru Rust host workspace binaries / `_native` |
| `option-ext` | `0.2.0` | Host Rust crate (Cargo) | `MPL-2.0` | https://github.com/soc/option-ext | Linked into Parru Rust host workspace binaries / `_native` |
| `hypothesis` | `6.178.0` | Precompiled Wasm64 CDN guest bundle | `MPL-2.0` | https://github.com/HypothesisWorks/hypothesis | CDN artifacts: `dylink-hypothesis-scalar` (`libparru_pkg_hypothesis_scalar.wasm`), `site-zip-hypothesis` (`parru-hypothesis-site.zip`) |
| `orjson` | `3.13.0` | Precompiled Wasm64 CDN guest bundle | `MPL-2.0 AND (Apache-2.0 OR MIT)` | https://github.com/ijl/orjson | CDN artifacts: `dylink-orjson-scalar` (`libparru_pkg_orjson_scalar.wasm`), `site-zip-orjson` (`parru-orjson-site.zip`) |

### Permissive License Elections on Multi-Licensed Dependencies

The following components are offered upstream under multi-license `OR` expressions
that include a copyleft option alongside a permissive license. Parru explicitly
elects the permissive license listed below and does **not** redistribute these
components under the declined copyleft alternative:

| Component | Version | Ecosystem | Upstream SPDX Expression | Parru Election | Declined Alternative(s) | Upstream Source URL |
| --- | --- | --- | --- | --- | --- | --- |
| `zstd` | `1.5.7` | Guest native C/C++ port | `BSD-3-Clause OR GPL-2.0-only` | `BSD-3-Clause` | `GPL-2.0-only` | https://github.com/meta/zstd |
| `dulwich` | `1.2.22` | Host Python dependency (dev) | `Apache-2.0 OR GPL-2.0-or-later` | `Apache-2.0` | `GPL-2.0-or-later` | https://github.com/jelmer/dulwich |
| `detect-coding-agent` | `0.1.1` | Host Rust crate (Cargo) | `EUPL-1.2 OR MIT OR Apache-2.0` | `Apache-2.0` | `EUPL-1.2` | https://github.com/sunsided/detect-coding-agent |
| `r-efi` | `6.0.0` | Host Rust crate (Cargo) | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | `Apache-2.0` | `LGPL-2.1-or-later` | https://github.com/r-efi/r-efi |
| `self_cell` | `1.3.0` | Host Rust crate (Cargo) | `Apache-2.0 OR GPL-2.0-only` | `Apache-2.0` | `GPL-2.0-only` | https://github.com/Voultapher/self_cell |
| `matplotlib` | `3.11.2` | Precompiled Wasm64 CDN guest bundle | `PSF-2.0 AND BSD-3-Clause AND (FTL OR GPL-2.0-or-later) AND Qhull` | `BSD-3-Clause AND FTL AND PSF-2.0 AND Qhull` | `GPL-2.0-or-later` | https://github.com/matplotlib/matplotlib |
| `pillow` | `13.0.0` | Precompiled Wasm64 CDN guest bundle | `MIT-CMU AND IJG AND libpng-2.0 AND (FTL OR GPL-2.0-or-later) AND MIT-Modern-Variant AND MIT AND Apache-2.0` | `Apache-2.0 AND MIT AND FTL AND IJG AND MIT-CMU AND MIT-Modern-Variant AND libpng-2.0` | `GPL-2.0-or-later` | https://github.com/python-pillow/Pillow |
| `pyarrow` | `27.0.0` | Precompiled Wasm64 CDN guest bundle | `Apache-2.0 AND BSD-3-Clause AND MIT AND (Apache-2.0 OR BSD-3-Clause OR LGPL-2.1-only)` | `Apache-2.0 AND MIT AND BSD-3-Clause` | `LGPL-2.1-only` | https://github.com/apache/arrow |

## 3. Rust Workspace Dependency Graph (`cargo metadata --format-version 1`)

### 3.1 Parru First-Party Rust Crates

| Crate | Version | SPDX License | Workspace Membership |
| --- | --- | --- | --- |
| `parru-l4os` | `0.1.0-alpha.1` | `Apache-2.0` | workspace member (`license.workspace = true`) |
| `parru-l4os-component` | `0.1.0-alpha.1` | `Apache-2.0` | standalone Wasm64 guest crate |
| `parru-os` | `0.1.0-alpha.1` | `Apache-2.0` | workspace member (`license.workspace = true`) |
| `parru-py` | `0.1.0-alpha.1` | `Apache-2.0` | workspace member (`license.workspace = true`) |
| `parru-runtime` | `0.1.0-alpha.1` | `Apache-2.0` | workspace member (`license.workspace = true`) |
| `parru-user-guest` | `0.1.0-alpha.1` | `Apache-2.0` | standalone Wasm64 guest crate |
| `parru-vm-alloc` | `0.1.0-alpha.1` | `Apache-2.0` | workspace member (`license.workspace = true`) |

### 3.2 Rust Third-Party License Expression Summary

| SPDX License Expression | Crate Count |
| --- | ---: |
| `MIT OR Apache-2.0` | 373 |
| `MIT` | 116 |
| `Apache-2.0 OR MIT` | 78 |
| `Apache-2.0` | 34 |
| `MIT/Apache-2.0` | 33 |
| `Apache-2.0 WITH LLVM-exception` | 32 |
| `Unicode-3.0` | 22 |
| `Unlicense OR MIT` | 18 |
| `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 12 |
| `BSD-3-Clause` | 7 |
| `CC0-1.0` | 4 |
| `ISC` | 4 |
| `Unlicense/MIT` | 4 |
| `Apache-2.0 OR ISC OR MIT` | 3 |
| `MPL-2.0` | 3 |
| `Zlib` | 3 |
| `Apache-2.0 OR BSD-2-Clause` | 2 |
| `BSD-2-Clause OR Apache-2.0 OR MIT` | 2 |
| `BSD-3-Clause OR MIT OR Apache-2.0` | 2 |
| `CC0-1.0 OR MIT-0 OR Apache-2.0` | 2 |
| `(Apache-2.0 OR MIT) AND BSD-3-Clause` | 1 |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 1 |
| `0BSD` | 1 |
| `0BSD OR MIT OR Apache-2.0` | 1 |
| `Apache-2.0 / MIT` | 1 |
| `Apache-2.0 AND ISC` | 1 |
| `Apache-2.0 AND MIT` | 1 |
| `Apache-2.0 OR BSL-1.0` | 1 |
| `Apache-2.0 OR GPL-2.0-only` | 1 |
| `Apache-2.0 OR MIT OR Zlib` | 1 |
| `Apache-2.0/MIT` | 1 |
| `BSD-2-Clause` | 1 |
| `BSD-2-Clause OR MIT OR Apache-2.0` | 1 |
| `BSD-3-Clause AND BSD-2-Clause` | 1 |
| `BSL-1.0` | 1 |
| `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` | 1 |
| `CDLA-Permissive-2.0` | 1 |
| `EUPL-1.2 OR MIT OR Apache-2.0` | 1 |
| `ISC AND (Apache-2.0 OR ISC)` | 1 |
| `ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)` | 1 |
| `MIT OR Apache-2.0 OR BSD-1-Clause` | 1 |
| `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | 1 |
| `MIT OR Apache-2.0 OR Zlib` | 1 |
| `MIT OR Zlib OR Apache-2.0` | 1 |
| `Zlib OR Apache-2.0 OR MIT` | 1 |

### 3.3 Complete Rust Third-Party Crate Inventory (779 Crates)

| Crate | Version | SPDX License | Elected License | Source / Repository URL |
| --- | --- | --- | --- | --- |
| `addr2line` | `0.27.1` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/gimli-rs/addr2line |
| `adler2` | `2.0.1` | `0BSD OR MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/oyvindln/adler2 |
| `aead` | `0.5.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/traits |
| `aead` | `0.6.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/traits |
| `aes` | `0.8.4` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/block-ciphers |
| `aes` | `0.9.4` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/block-ciphers |
| `aes-gcm` | `0.10.3` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/AEADs |
| `aes-gcm` | `0.11.1` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/AEADs |
| `aes-kw` | `0.2.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/key-wraps/tree/master/aes-kw |
| `ahash` | `0.8.17` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/tkaitchuck/ahash |
| `aho-corasick` | `1.1.5` | `Unlicense OR MIT` | `MIT` | https://github.com/BurntSushi/aho-corasick |
| `allocator-api2` | `0.2.21` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/zakarumych/allocator-api2 |
| `android_system_properties` | `0.1.7` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/nical/android_system_properties |
| `anstream` | `1.0.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-cli/anstyle |
| `anstyle` | `1.0.15` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-cli/anstyle |
| `anstyle-parse` | `1.0.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-cli/anstyle |
| `anstyle-query` | `1.1.6` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-cli/anstyle |
| `anstyle-wincon` | `3.0.12` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-cli/anstyle |
| `anyhow` | `1.0.104` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dtolnay/anyhow |
| `arbitrary` | `1.5.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-fuzz/arbitrary |
| `arcstr` | `1.2.0` | `Apache-2.0 OR MIT OR Zlib` | `Apache-2.0` | https://github.com/thomcc/arcstr |
| `argon2` | `0.5.3` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/password-hashes/tree/master/argon2 |
| `arrayvec` | `0.7.8` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/bluss/arrayvec |
| `arrow` | `60.2.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/arrow-rs |
| `arrow-arith` | `60.2.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/arrow-rs |
| `arrow-array` | `60.2.0` | `Apache-2.0 AND MIT` | `Apache-2.0 AND MIT` | https://github.com/apache/arrow-rs |
| `arrow-buffer` | `60.2.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/arrow-rs |
| `arrow-cast` | `60.2.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/arrow-rs |
| `arrow-cmp` | `60.2.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/arrow-rs |
| `arrow-data` | `60.2.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/arrow-rs |
| `arrow-ord` | `60.2.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/arrow-rs |
| `arrow-row` | `60.2.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/arrow-rs |
| `arrow-schema` | `60.2.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/arrow-rs |
| `arrow-select` | `60.2.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/arrow-rs |
| `arrow-string` | `60.2.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/arrow-rs |
| `asn1-rs` | `0.7.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rusticata/asn1-rs |
| `asn1-rs-derive` | `0.6.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rusticata/asn1-rs |
| `asn1-rs-impl` | `0.2.0` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/rusticata/asn1-rs |
| `astral-ini` | `0.0.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/astral-ini |
| `astral-mail-headers` | `0.0.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/astral-mail-headers |
| `astral-reqwest-middleware` | `0.5.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/reqwest-middleware |
| `astral-version-ranges` | `0.2.3` | `MPL-2.0` | `MPL-2.0` | https://github.com/astral-sh/pubgrub |
| `astral_async_zip` | `0.0.24` | `MIT` | `MIT` | https://github.com/astral-sh/rs-async-zip |
| `async-broadcast` | `0.7.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/smol-rs/async-broadcast |
| `async-compression` | `0.4.54` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/Nullus157/async-compression |
| `async-recursion` | `1.2.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dcchut/async-recursion |
| `async-trait` | `0.1.92` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dtolnay/async-trait |
| `asyncband` | `0.8.1` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/asyncband |
| `atoi` | `3.1.1` | `MIT` | `MIT` | https://github.com/pacman82/atoi-rs |
| `atomic-waker` | `1.1.2` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/smol-rs/atomic-waker |
| `autocfg` | `1.5.2` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/cuviper/autocfg |
| `aws-lc-rs` | `1.20.0` | `ISC AND (Apache-2.0 OR ISC)` | `Apache-2.0 AND ISC` | https://github.com/aws/aws-lc-rs |
| `aws-lc-sys` | `0.48.0` | `ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)` | `Apache-2.0 AND MIT AND BSD-3-Clause AND ISC` | https://github.com/aws/aws-lc-rs |
| `backon` | `1.7.1` | `Apache-2.0` | `Apache-2.0` | https://github.com/Xuanwo/backon |
| `backtrace` | `0.3.77` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/backtrace-rs |
| `backtrace-ext` | `0.2.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/gankra/backtrace-ext |
| `base16ct` | `0.2.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats/tree/master/base16ct |
| `base64` | `0.22.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/marshallpierce/rust-base64 |
| `base64` | `0.23.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/marshallpierce/rust-base64 |
| `base64ct` | `1.8.3` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats |
| `bech32` | `0.11.1` | `MIT` | `MIT` | https://github.com/rust-bitcoin/rust-bech32 |
| `bip39` | `2.2.2` | `CC0-1.0` | `CC0-1.0` | https://github.com/rust-bitcoin/rust-bip39 |
| `bit-vec` | `0.9.1` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/contain-rs/bit-vec |
| `bitcoin_hashes` | `0.14.101` | `CC0-1.0` | `CC0-1.0` | https://github.com/rust-bitcoin/rust-bitcoin |
| `bitfields` | `1.0.3` | `MIT` | `MIT` | https://github.com/gregorygaines/bitfields-rs |
| `bitfields-impl` | `1.0.3` | `MIT` | `MIT` | https://github.com/gregorygaines/bitfields-rs |
| `bitflags` | `2.13.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/bitflags/bitflags |
| `bitvec` | `1.1.1` | `MIT` | `MIT` | https://github.com/ferrilab/bitvec |
| `blake2` | `0.10.6` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/hashes |
| `blake3` | `1.8.7` | `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` | `Apache-2.0` | https://github.com/BLAKE3-team/BLAKE3 |
| `block-buffer` | `0.10.4` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/utils |
| `block-buffer` | `0.12.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/utils |
| `block-padding` | `0.3.3` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/utils |
| `block-padding` | `0.4.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/utils |
| `blowfish` | `0.9.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/block-ciphers |
| `boxcar` | `0.2.14` | `MIT` | `MIT` | https://github.com/ibraheemdev/boxcar |
| `bstr` | `1.14.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/BurntSushi/bstr |
| `buffer-redux` | `1.1.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dignifiedquire/buffer-redux |
| `bumpalo` | `3.20.4` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/fitzgen/bumpalo |
| `bytecheck` | `0.8.3` | `MIT` | `MIT` | https://github.com/rkyv/bytecheck |
| `bytecheck_derive` | `0.8.3` | `MIT` | `MIT` | https://github.com/rkyv/bytecheck |
| `byteorder` | `1.5.1` | `Unlicense OR MIT` | `MIT` | https://github.com/BurntSushi/byteorder |
| `byteorder-lite` | `0.1.0` | `Unlicense OR MIT` | `MIT` | https://github.com/image-rs/byteorder-lite |
| `bytes` | `1.12.2` | `MIT` | `MIT` | https://github.com/tokio-rs/bytes |
| `byteview` | `0.10.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/fjall-rs/byteview |
| `camellia` | `0.1.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/block-ciphers |
| `cast` | `0.3.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/japaric/cast.rs |
| `cast5` | `0.11.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/block-ciphers |
| `cbc` | `0.1.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/block-modes |
| `cbc` | `0.2.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/block-modes |
| `cc` | `1.11.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/cc-rs |
| `cfb-mode` | `0.8.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/block-modes |
| `cfg-if` | `1.0.5` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/cfg-if |
| `cfg_aliases` | `0.2.2` | `MIT` | `MIT` | https://github.com/katharostech/cfg_aliases |
| `chacha20` | `0.10.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/stream-ciphers |
| `chrono` | `0.4.46` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/chronotope/chrono |
| `cipher` | `0.4.4` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/traits |
| `cipher` | `0.5.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/traits |
| `clap` | `4.6.10` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/clap-rs/clap |
| `clap_builder` | `4.6.10` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/clap-rs/clap |
| `clap_derive` | `4.6.9` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/clap-rs/clap |
| `clap_lex` | `1.1.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/clap-rs/clap |
| `cmac` | `0.7.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/MACs |
| `cmake` | `0.1.58` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/cmake-rs |
| `cmov` | `0.5.4` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/utils |
| `cms` | `0.3.0-rc.2` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats |
| `cobs` | `0.3.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/jamesmunns/cobs.rs |
| `colorchoice` | `1.0.6` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-cli/anstyle |
| `colored` | `3.1.1` | `MPL-2.0` | `MPL-2.0` | https://github.com/colored-rs/colored |
| `comfy-table` | `8.0.1` | `MIT` | `MIT` | https://github.com/nukesor/comfy-table |
| `compare` | `0.0.6` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/contain-rs/compare |
| `compression-codecs` | `0.4.49` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/Nullus157/async-compression |
| `compression-core` | `0.4.34` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/Nullus157/async-compression |
| `console` | `0.16.8` | `MIT` | `MIT` | https://github.com/console-rs/console |
| `const-oid` | `0.10.3` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats |
| `const-oid` | `0.9.6` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats/tree/master/const-oid |
| `const-random` | `0.1.20` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/tkaitchuck/constrandom |
| `const-random-macro` | `0.1.18` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/tkaitchuck/constrandom |
| `constant_time_eq` | `0.4.2` | `CC0-1.0 OR MIT-0 OR Apache-2.0` | `Apache-2.0` | https://github.com/cesarb/constant_time_eq |
| `convert_case` | `0.10.0` | `MIT` | `MIT` | https://github.com/rutrum/convert-case |
| `core-foundation` | `0.10.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/servo/core-foundation-rs |
| `core-foundation-sys` | `0.8.7` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/servo/core-foundation-rs |
| `core_detect` | `1.0.0` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/thomcc/core_detect |
| `cpp_demangle` | `0.6.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/gimli-rs/cpp_demangle |
| `cpubits` | `0.1.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/utils |
| `cpufeatures` | `0.2.17` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/utils |
| `cpufeatures` | `0.3.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/utils |
| `cranelift-assembler-x64` | `0.140.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-assembler-x64-meta` | `0.140.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-bforest` | `0.140.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-bitset` | `0.140.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-codegen` | `0.140.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-codegen-meta` | `0.140.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-codegen-shared` | `0.140.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-control` | `0.140.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-entity` | `0.140.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-frontend` | `0.140.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-isle` | `0.140.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime/tree/main/cranelift/isle |
| `cranelift-native` | `0.140.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `cranelift-srcgen` | `0.140.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `crc24` | `0.1.6` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/sellibitze/crc24-rs |
| `crc32fast` | `1.5.5` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/srijs/rust-crc32fast |
| `crossbeam-deque` | `0.8.8` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-epoch` | `0.9.21` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-skiplist` | `0.1.3` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-utils` | `0.8.23` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/crossbeam-rs/crossbeam |
| `crunchy` | `0.2.4` | `MIT` | `MIT` | https://github.com/eira-fransham/crunchy |
| `crypto-bigint` | `0.5.5` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/crypto-bigint |
| `crypto-common` | `0.1.7` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/traits |
| `crypto-common` | `0.2.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/traits |
| `csv` | `1.4.0` | `Unlicense/MIT` | `MIT` | https://github.com/BurntSushi/rust-csv |
| `csv-core` | `0.1.13` | `Unlicense/MIT` | `MIT` | https://github.com/BurntSushi/rust-csv |
| `ctr` | `0.10.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/block-modes |
| `ctr` | `0.9.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/block-modes |
| `ctutils` | `0.4.9` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/utils |
| `curve25519-dalek` | `4.1.3` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/curve25519-dalek |
| `curve25519-dalek-derive` | `0.1.1` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/dalek-cryptography/curve25519-dalek |
| `cx448` | `0.1.1` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/dignifiedquire/cx448 |
| `darling` | `0.20.11` | `MIT` | `MIT` | https://github.com/TedDriggs/darling |
| `darling_core` | `0.20.11` | `MIT` | `MIT` | https://github.com/TedDriggs/darling |
| `darling_macro` | `0.20.11` | `MIT` | `MIT` | https://github.com/TedDriggs/darling |
| `dashmap` | `6.2.1` | `MIT` | `MIT` | https://github.com/xacrimon/dashmap |
| `data-encoding` | `2.11.1` | `MIT` | `MIT` | https://github.com/ia0/data-encoding |
| `dbl` | `0.3.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/utils |
| `debug-ignore` | `1.0.5` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/sunshowers-code/debug-ignore |
| `der` | `0.7.10` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats/tree/master/der |
| `der` | `0.8.3` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats |
| `der-parser` | `10.0.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rusticata/der-parser |
| `der_derive` | `0.8.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats |
| `deranged` | `0.5.9` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/jhpratt/deranged |
| `derive_builder` | `0.20.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/colin-kiegel/rust-derive-builder |
| `derive_builder_core` | `0.20.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/colin-kiegel/rust-derive-builder |
| `derive_builder_macro` | `0.20.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/colin-kiegel/rust-derive-builder |
| `derive_more` | `2.1.1` | `MIT` | `MIT` | https://github.com/JelteF/derive_more |
| `derive_more-impl` | `2.1.1` | `MIT` | `MIT` | https://github.com/JelteF/derive_more |
| `des` | `0.8.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/block-ciphers |
| `des` | `0.9.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/block-ciphers |
| `detect-coding-agent` | `0.1.1` | `EUPL-1.2 OR MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/sunsided/detect-coding-agent |
| `diff` | `0.1.13` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/utkarshkukreti/diff.rs |
| `diffutils` | `0.6.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/uutils/diffutils |
| `digest` | `0.10.7` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/traits |
| `digest` | `0.11.3` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/traits |
| `directories` | `6.0.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dirs-dev/directories-rs |
| `dirs` | `6.0.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dirs-dev/dirs-rs |
| `dirs-sys` | `0.5.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dirs-dev/dirs-sys-rs |
| `displaydoc` | `0.2.7` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/yaahc/displaydoc |
| `dlv-list` | `0.5.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/sgodwincs/dlv-list-rs |
| `dotenv-ng` | `1.0.0` | `MIT` | `MIT` | https://github.com/cachix/dotenv-ng |
| `dotenv-ng-core` | `1.0.0` | `MIT` | `MIT` | https://github.com/cachix/dotenv-ng |
| `dsa` | `0.6.3` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/signatures/tree/master/dsa |
| `duckdb` | `1.20001.0` | `MIT` | `MIT` | https://github.com/duckdb/duckdb-rs |
| `dunce` | `1.0.5` | `CC0-1.0 OR MIT-0 OR Apache-2.0` | `Apache-2.0` | https://gitlab.com/kornelski/dunce |
| `dyn-clone` | `1.0.20` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dtolnay/dyn-clone |
| `eax` | `0.5.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/AEADs |
| `ecdsa` | `0.16.9` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/signatures/tree/master/ecdsa |
| `ed25519` | `2.2.3` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/signatures/tree/master/ed25519 |
| `ed25519-dalek` | `2.2.0` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/ed25519-dalek |
| `editpe` | `0.2.4` | `BSD-2-Clause` | `BSD-2-Clause` | https://github.com/Systemcluster/editpe |
| `either` | `1.19.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rayon-rs/either |
| `elliptic-curve` | `0.13.8` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/traits/tree/master/elliptic-curve |
| `embedded-io` | `0.4.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/embassy-rs/embedded-io |
| `embedded-io` | `0.6.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-embedded/embedded-hal |
| `encode_unicode` | `1.0.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/tormol/encode_unicode |
| `encoding_rs` | `0.8.44` | `(Apache-2.0 OR MIT) AND BSD-3-Clause` | `Apache-2.0 AND BSD-3-Clause` | https://github.com/hsivonen/encoding_rs |
| `encoding_rs_io` | `0.1.8` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/BurntSushi/encoding_rs_io |
| `endi` | `1.1.1` | `MIT` | `MIT` | https://github.com/zeenix/endi |
| `enumflags2` | `0.7.12` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/meithecatte/enumflags2 |
| `enumflags2_derive` | `0.7.12` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/meithecatte/enumflags2 |
| `equivalent` | `1.0.3` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/indexmap-rs/equivalent |
| `errno` | `0.3.15` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/lambda-fairy/rust-errno |
| `etcetera` | `0.11.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/lunacookies/etcetera |
| `event-listener` | `5.4.2` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/smol-rs/event-listener |
| `event-listener-strategy` | `0.5.4` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/smol-rs/event-listener-strategy |
| `fallible-iterator` | `0.3.0` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/sfackler/rust-fallible-iterator |
| `fallible-streaming-iterator` | `0.1.9` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/sfackler/fallible-streaming-iterator |
| `fastrand` | `2.5.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/smol-rs/fastrand |
| `ff` | `0.13.1` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/zkcrypto/ff |
| `fiat-crypto` | `0.2.9` | `MIT OR Apache-2.0 OR BSD-1-Clause` | `Apache-2.0` | https://github.com/mit-plv/fiat-crypto |
| `file-lease` | `0.2.1` | `Apache-2.0` | `Apache-2.0` | https://github.com/cachix/file-lease |
| `filetime` | `0.2.30` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/alexcrichton/filetime |
| `find-msvc-tools` | `0.1.15` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/cc-rs |
| `fixedbitset` | `0.5.9` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/petgraph/fixedbitset |
| `fjall` | `4.0.0-rc.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/fjall-rs/fjall |
| `flagset` | `0.4.7` | `Apache-2.0` | `Apache-2.0` | https://github.com/enarx/flagset |
| `flate2` | `1.1.11` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/flate2-rs |
| `flume` | `0.12.0` | `Apache-2.0/MIT` | `Apache-2.0` | https://github.com/zesterer/flume |
| `fnv` | `1.0.7` | `Apache-2.0 / MIT` | `Apache-2.0` | https://github.com/servo/rust-fnv |
| `foldhash` | `0.1.5` | `Zlib` | `Zlib` | https://github.com/orlp/foldhash |
| `foldhash` | `0.2.0` | `Zlib` | `Zlib` | https://github.com/orlp/foldhash |
| `form_urlencoded` | `1.2.3` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/servo/rust-url |
| `fs-err` | `3.3.3` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/andrewhickman/fs-err |
| `funty` | `2.0.0` | `MIT` | `MIT` | https://github.com/ferrilab/funty |
| `futures` | `0.3.34` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-channel` | `0.3.34` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-core` | `0.3.34` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-executor` | `0.3.34` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-io` | `0.3.34` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-lite` | `2.7.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/smol-rs/futures-lite |
| `futures-macro` | `0.3.34` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-sink` | `0.3.34` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-task` | `0.3.34` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-timer` | `3.0.4` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/async-rs/futures-timer |
| `futures-util` | `0.3.34` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `generic-array` | `0.14.7` | `MIT` | `MIT` | https://github.com/fizyk20/generic-array |
| `getrandom` | `0.2.17` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-random/getrandom |
| `getrandom` | `0.4.3` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-random/getrandom |
| `ghash` | `0.5.1` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/universal-hashes |
| `ghash` | `0.6.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/universal-hashes |
| `gimli` | `0.34.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/gimli-rs/gimli |
| `globset` | `0.4.22` | `Unlicense OR MIT` | `MIT` | https://github.com/BurntSushi/ripgrep/tree/master/crates/globset |
| `globwalk` | `0.9.1` | `MIT` | `MIT` | https://github.com/gilnaa/globwalk |
| `gloo-timers` | `0.4.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/ranile/gloo/tree/master/crates/timers |
| `goblin` | `0.10.7` | `MIT` | `MIT` | https://github.com/m4b/goblin |
| `group` | `0.13.0` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/zkcrypto/group |
| `h2` | `0.4.21` | `MIT` | `MIT` | https://github.com/hyperium/h2 |
| `h3` | `0.0.9` | `MIT` | `MIT` | https://github.com/hyperium/h3 |
| `h3-quinn` | `0.0.12` | `MIT` | `MIT` | https://github.com/hyperium/h3 |
| `half` | `2.7.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/VoidStarKat/half-rs |
| `hashbrown` | `0.14.5` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/hashbrown |
| `hashbrown` | `0.15.5` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/hashbrown |
| `hashbrown` | `0.16.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/hashbrown |
| `hashbrown` | `0.17.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/hashbrown |
| `hashlink` | `0.10.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/djc/hashlink |
| `heck` | `0.5.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/withoutboats/heck |
| `hex` | `0.4.3` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/KokaKiwi/rust-hex |
| `hex-conservative` | `0.2.3` | `CC0-1.0` | `CC0-1.0` | https://github.com/rust-bitcoin/hex-conservative |
| `hkdf` | `0.12.4` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/KDFs |
| `hkdf` | `0.13.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/KDFs |
| `hmac` | `0.12.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/MACs |
| `hmac` | `0.13.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/MACs |
| `http` | `1.6.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/hyperium/http |
| `http-body` | `1.1.0` | `MIT` | `MIT` | https://github.com/hyperium/http-body |
| `http-body-util` | `0.1.5` | `MIT` | `MIT` | https://github.com/hyperium/http-body |
| `httparse` | `1.10.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/seanmonstar/httparse |
| `hwal` | `1.0.0-rc.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/marvin-j97/hadrians_wal |
| `hybrid-array` | `0.4.15` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/hybrid-array |
| `hyper` | `1.13.1` | `MIT` | `MIT` | https://github.com/hyperium/hyper |
| `hyper-rustls` | `0.27.11` | `Apache-2.0 OR ISC OR MIT` | `Apache-2.0` | https://github.com/rustls/hyper-rustls |
| `hyper-util` | `0.1.22` | `MIT` | `MIT` | https://github.com/hyperium/hyper-util |
| `iana-time-zone` | `0.1.65` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/strawlab/iana-time-zone |
| `iana-time-zone-haiku` | `0.1.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/strawlab/iana-time-zone |
| `icu_collections` | `2.4.0` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_locale_core` | `2.4.0` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_locale_fallback` | `2.4.0` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_locale_fallback_data` | `2.4.0` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_normalizer` | `2.4.0` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_normalizer_data` | `2.4.0` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_properties` | `2.4.0` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_properties_data` | `2.4.0` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_provider` | `2.4.0` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_segmenter` | `2.4.0` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_segmenter_data` | `2.4.0` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `id-arena` | `2.3.0` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/fitzgen/id-arena |
| `idea` | `0.5.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/block-ciphers |
| `ident_case` | `1.0.1` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/TedDriggs/ident_case |
| `idna` | `1.1.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/servo/rust-url |
| `idna_adapter` | `1.2.2` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/hsivonen/idna_adapter |
| `ignore` | `0.4.35` | `Unlicense OR MIT` | `MIT` | https://github.com/BurntSushi/ripgrep/tree/master/crates/ignore |
| `indexmap` | `2.14.2` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/indexmap-rs/indexmap |
| `inout` | `0.1.4` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/utils |
| `inout` | `0.2.6` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/utils |
| `inquire` | `0.9.5` | `MIT` | `MIT` | https://github.com/mikaelmello/inquire |
| `interval-heap` | `0.0.5` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/contain-rs/interval-heap |
| `ipnet` | `2.12.3` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/krisprice/ipnet |
| `is_ci` | `1.2.0` | `ISC` | `ISC` | https://github.com/zkat/is_ci |
| `is_terminal_polyfill` | `1.70.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/polyfill-rs/is_terminal_polyfill |
| `itertools` | `0.14.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-itertools/itertools |
| `itertools` | `0.15.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-itertools/itertools |
| `itoa` | `1.0.19` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dtolnay/itoa |
| `jiff` | `0.2.46` | `Unlicense OR MIT` | `MIT` | https://github.com/BurntSushi/jiff |
| `jiff` | `1.1.1` | `Unlicense OR MIT` | `MIT` | https://github.com/BurntSushi/jiff |
| `jiff-core` | `0.1.8` | `Unlicense OR MIT` | `MIT` | https://github.com/BurntSushi/jiff |
| `jiff-core` | `1.1.1` | `Unlicense OR MIT` | `MIT` | https://github.com/BurntSushi/jiff |
| `jiff-static` | `0.2.46` | `Unlicense OR MIT` | `MIT` | https://github.com/BurntSushi/jiff |
| `jiff-static` | `1.1.1` | `Unlicense OR MIT` | `MIT` | https://github.com/BurntSushi/jiff |
| `jiff-tzdb` | `0.1.10` | `Unlicense OR MIT` | `MIT` | https://github.com/BurntSushi/jiff |
| `jiff-tzdb` | `1.0.0` | `Unlicense OR MIT` | `MIT` | https://github.com/BurntSushi/jiff |
| `jiff-tzdb-platform` | `0.1.3` | `Unlicense OR MIT` | `MIT` | https://github.com/BurntSushi/jiff |
| `jiff-tzdb-platform` | `1.0.0` | `Unlicense OR MIT` | `MIT` | https://github.com/BurntSushi/jiff |
| `jni` | `0.22.5` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/jni-rs/jni-rs |
| `jni-macros` | `0.22.5` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/jni-rs/jni-rs |
| `jni-sys` | `0.4.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/jni-rs/jni-sys |
| `jni-sys-macros` | `0.4.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/jni-rs/jni-sys |
| `jobserver` | `0.1.36` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/jobserver-rs |
| `js-sys` | `0.3.107` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/main/crates/js-sys |
| `junction` | `2.1.0` | `MIT` | `MIT` | https://github.com/tesuji/junction |
| `k256` | `0.13.4` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/elliptic-curves/tree/master/k256 |
| `keccak` | `0.1.6` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/sponges/tree/master/keccak |
| `lazy_static` | `1.5.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang-nursery/lazy-static.rs |
| `leb128fmt` | `0.1.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/bluk/leb128fmt |
| `lexical-core` | `1.0.6` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/Alexhuszagh/rust-lexical |
| `lexical-parse-float` | `1.0.6` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/Alexhuszagh/rust-lexical |
| `lexical-parse-integer` | `1.0.6` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/Alexhuszagh/rust-lexical |
| `lexical-util` | `1.0.7` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/Alexhuszagh/rust-lexical |
| `lexical-write-float` | `1.0.6` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/Alexhuszagh/rust-lexical |
| `lexical-write-integer` | `1.0.6` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/Alexhuszagh/rust-lexical |
| `libc` | `0.2.192` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/libc |
| `libduckdb-sys` | `1.20001.0` | `MIT` | `MIT` | https://github.com/duckdb/duckdb-rs |
| `libm` | `0.2.16` | `MIT` | `MIT` | https://github.com/rust-lang/compiler-builtins |
| `libredox` | `0.1.25` | `MIT` | `MIT` | https://gitlab.redox-os.org/redox-os/libredox |
| `linkme` | `0.3.40` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dtolnay/linkme |
| `linkme-impl` | `0.3.40` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dtolnay/linkme |
| `linux-raw-sys` | `0.12.1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/sunfishcode/linux-raw-sys |
| `litemap` | `0.8.3` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `lock_api` | `0.4.14` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/Amanieu/parking_lot |
| `log` | `0.4.35` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/log |
| `lru-slab` | `0.1.3` | `MIT OR Apache-2.0 OR Zlib` | `Apache-2.0` | https://github.com/Ralith/lru-slab |
| `lsm-tree` | `4.0.0-rc.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/fjall-rs/lsm-tree |
| `lz4_flex` | `0.13.2` | `MIT` | `MIT` | https://github.com/pseitz/lz4_flex |
| `mach2` | `0.8.1` | `BSD-2-Clause OR MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/JohnTitor/mach2 |
| `md-5` | `0.10.6` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/hashes |
| `memchr` | `2.8.3` | `Unlicense OR MIT` | `MIT` | https://github.com/BurntSushi/memchr |
| `memfd` | `0.6.6` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/lucab/memfd-rs |
| `memmap2` | `0.9.12` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RazrFalcon/memmap2-rs |
| `memoffset` | `0.9.1` | `MIT` | `MIT` | https://github.com/Gilnaa/memoffset |
| `miette` | `7.6.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/zkat/miette |
| `miette-derive` | `7.6.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/zkat/miette |
| `mime` | `0.3.18` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/hyperium/mime |
| `mime_guess` | `2.0.5` | `MIT` | `MIT` | https://github.com/abonander/mime_guess |
| `minimal-lexical` | `0.2.1` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/Alexhuszagh/minimal-lexical |
| `miniz_oxide` | `0.9.1` | `MIT OR Zlib OR Apache-2.0` | `Apache-2.0` | https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide |
| `mio` | `1.2.5` | `MIT` | `MIT` | https://github.com/tokio-rs/mio |
| `multiversion_no_op` | `1.0.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/hsivonen/multiversion_no_op |
| `munge` | `0.4.7` | `MIT` | `MIT` | https://github.com/djkoloski/munge |
| `munge_macro` | `0.4.7` | `MIT` | `MIT` | https://github.com/djkoloski/munge |
| `nix` | `0.31.4` | `MIT` | `MIT` | https://github.com/nix-rust/nix |
| `nom` | `7.1.3` | `MIT` | `MIT` | https://github.com/rust-bakery/nom |
| `nom` | `8.0.0` | `MIT` | `MIT` | https://github.com/rust-bakery/nom |
| `num` | `0.4.3` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-num/num |
| `num-bigint` | `0.4.8` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-num/num-bigint |
| `num-bigint` | `0.5.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-num/num-bigint |
| `num-bigint-dig` | `0.8.6` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/dignifiedquire/num-bigint |
| `num-complex` | `0.4.6` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-num/num-complex |
| `num-conv` | `0.2.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/jhpratt/num-conv |
| `num-integer` | `0.1.47` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-num/num-integer |
| `num-iter` | `0.1.46` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-num/num-iter |
| `num-rational` | `0.4.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-num/num-rational |
| `num-traits` | `0.2.19` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-num/num-traits |
| `num_enum` | `0.7.6` | `BSD-3-Clause OR MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/illicitonion/num_enum |
| `num_enum_derive` | `0.7.6` | `BSD-3-Clause OR MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/illicitonion/num_enum |
| `object` | `0.40.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/gimli-rs/object |
| `object` | `0.41.1` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/gimli-rs/object |
| `ocb3` | `0.1.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/AEADs |
| `oid-registry` | `0.8.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rusticata/oid-registry |
| `once_cell` | `1.21.4` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/matklad/once_cell |
| `once_cell_polyfill` | `1.70.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/polyfill-rs/once_cell_polyfill |
| `opaque-debug` | `0.3.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/utils |
| `openssl-probe` | `0.2.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rustls/openssl-probe |
| `option-ext` | `0.2.0` | `MPL-2.0` | `MPL-2.0` | https://github.com/soc/option-ext |
| `ordered-multimap` | `0.7.3` | `MIT` | `MIT` | https://github.com/sgodwincs/ordered-multimap-rs |
| `ordered-stream` | `0.2.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/z-galaxy/ordered-stream |
| `os_str_bytes` | `6.6.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dylni/os_str_bytes |
| `owo-colors` | `4.4.2` | `MIT` | `MIT` | https://github.com/owo-colors/owo-colors |
| `p12-keystore` | `0.4.3` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/ancwrd1/p12-keystore |
| `p256` | `0.13.2` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/elliptic-curves/tree/master/p256 |
| `p384` | `0.13.1` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/elliptic-curves/tree/master/p384 |
| `p521` | `0.13.3` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/elliptic-curves/tree/master/p521 |
| `papaya` | `0.2.5` | `MIT` | `MIT` | https://github.com/ibraheemdev/papaya |
| `parking` | `2.2.1` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/smol-rs/parking |
| `parking_lot_core` | `0.9.12` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/Amanieu/parking_lot |
| `password-hash` | `0.5.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/traits/tree/master/password-hash |
| `path-slash` | `0.2.1` | `MIT` | `MIT` | https://github.com/rhysd/path-slash |
| `pathdiff` | `0.2.3` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/Manishearth/pathdiff |
| `pbkdf2` | `0.12.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/password-hashes/tree/master/pbkdf2 |
| `pbkdf2` | `0.13.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/password-hashes |
| `pem` | `3.0.6` | `MIT` | `MIT` | https://github.com/jcreekmore/pem-rs |
| `pem` | `4.0.1` | `MIT` | `MIT` | https://github.com/jcreekmore/pem-rs |
| `pem-rfc7468` | `0.7.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats/tree/master/pem-rfc7468 |
| `pem-rfc7468` | `1.0.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats |
| `percent-encoding` | `2.3.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/servo/rust-url |
| `petgraph` | `0.8.3` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/petgraph/petgraph |
| `pgp` | `0.20.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rpgp/rpgp |
| `pin-project` | `1.2.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/taiki-e/pin-project |
| `pin-project-internal` | `1.2.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/taiki-e/pin-project |
| `pin-project-lite` | `0.2.17` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/taiki-e/pin-project-lite |
| `pkcs1` | `0.7.5` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats/tree/master/pkcs1 |
| `pkcs12` | `0.2.0-rc.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats |
| `pkcs5` | `0.7.1` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats/tree/master/pkcs5 |
| `pkcs5` | `0.8.1` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats |
| `pkcs8` | `0.10.2` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats/tree/master/pkcs8 |
| `pkcs8` | `0.11.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats |
| `pkg-config` | `0.3.34` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/pkg-config-rs |
| `plain` | `0.2.3` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/randomites/plain |
| `polyval` | `0.6.2` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/universal-hashes |
| `polyval` | `0.7.3` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/universal-hashes |
| `portable-atomic` | `1.15.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/taiki-e/portable-atomic |
| `portable-atomic-util` | `0.2.8` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/taiki-e/portable-atomic-util |
| `postcard` | `1.1.3` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/jamesmunns/postcard |
| `potential_utf` | `0.1.6` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `powerfmt` | `0.2.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/jhpratt/powerfmt |
| `ppv-lite86` | `0.2.21` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/cryptocorrosion/cryptocorrosion |
| `primeorder` | `0.13.6` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/elliptic-curves/tree/master/primeorder |
| `proc-macro-crate` | `3.5.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/bkchr/proc-macro-crate |
| `proc-macro2` | `1.0.107` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dtolnay/proc-macro2 |
| `procfs` | `0.18.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/eminence/procfs |
| `procfs-core` | `0.18.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/eminence/procfs |
| `ptr_meta` | `0.3.2` | `MIT` | `MIT` | https://github.com/rkyv/ptr_meta |
| `ptr_meta_derive` | `0.3.2` | `MIT` | `MIT` | https://github.com/rkyv/ptr_meta |
| `pulley-interpreter` | `53.0.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime/tree/main/pulley |
| `pulley-macros` | `53.0.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime/tree/main/pulley/macros |
| `pyo3` | `0.30.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/pyo3/pyo3 |
| `pyo3-build-config` | `0.30.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/pyo3/pyo3 |
| `pyo3-ffi` | `0.30.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/pyo3/pyo3 |
| `pyo3-macros` | `0.30.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/pyo3/pyo3 |
| `pyo3-macros-backend` | `0.30.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/pyo3/pyo3 |
| `quick-xml` | `0.42.0` | `MIT` | `MIT` | https://github.com/tafia/quick-xml |
| `quick_cache` | `0.6.24` | `MIT` | `MIT` | https://github.com/arthurprs/quick-cache |
| `quinn` | `0.11.12` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/quinn-rs/quinn |
| `quinn-proto` | `0.11.19` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/quinn-rs/quinn |
| `quinn-udp` | `0.5.16` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/quinn-rs/quinn |
| `quote` | `1.0.47` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dtolnay/quote |
| `r-efi` | `6.0.0` | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | `Apache-2.0` | https://github.com/r-efi/r-efi |
| `radium` | `0.7.0` | `MIT` | `MIT` | https://github.com/ferrilab/radium |
| `rancor` | `0.1.3` | `MIT` | `MIT` | https://github.com/rkyv/rancor |
| `rand` | `0.10.4` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-random/rand |
| `rand` | `0.8.8` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-random/rand |
| `rand_chacha` | `0.3.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-random/rand |
| `rand_core` | `0.10.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-random/rand_core |
| `rand_core` | `0.6.4` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-random/rand |
| `rand_pcg` | `0.10.3` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-random/rngs |
| `rayon` | `1.12.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rayon-rs/rayon |
| `rayon-core` | `1.13.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rayon-rs/rayon |
| `rc2` | `0.9.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/block-ciphers |
| `rcgen` | `0.14.12` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rustls/rcgen |
| `redox_syscall` | `0.5.18` | `MIT` | `MIT` | https://gitlab.redox-os.org/redox-os/syscall |
| `redox_users` | `0.5.3` | `MIT` | `MIT` | https://gitlab.redox-os.org/redox-os/users |
| `ref-cast` | `1.0.27` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dtolnay/ref-cast |
| `ref-cast-impl` | `1.0.27` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dtolnay/ref-cast |
| `reflink-copy` | `0.1.34` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/cargo-bins/reflink-copy |
| `regalloc2` | `0.15.4` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/regalloc2 |
| `regex` | `1.13.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/regex |
| `regex-automata` | `0.4.19` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/regex |
| `regex-syntax` | `0.8.12` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/regex |
| `rend` | `0.5.4` | `MIT` | `MIT` | https://github.com/rkyv/rend |
| `replace_with` | `0.1.8` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/alecmocatta/replace_with |
| `reqsign` | `0.20.9` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/reqsign |
| `reqsign-aws-core` | `3.4.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/reqsign |
| `reqsign-aws-v4` | `3.5.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/reqsign |
| `reqsign-azure-storage` | `3.3.2` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/reqsign |
| `reqsign-command-execute-tokio` | `3.0.9` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/reqsign |
| `reqsign-core` | `3.3.4` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/reqsign |
| `reqsign-file-read-tokio` | `3.0.9` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/reqsign |
| `reqsign-google` | `3.4.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/reqsign |
| `reqsign-http-send-reqwest` | `4.0.9` | `Apache-2.0` | `Apache-2.0` | https://github.com/apache/reqsign |
| `reqwest` | `0.13.5` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/seanmonstar/reqwest |
| `rfc6979` | `0.4.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/signatures/tree/master/rfc6979 |
| `ring` | `0.17.14` | `Apache-2.0 AND ISC` | `Apache-2.0 AND ISC` | https://github.com/briansmith/ring |
| `ripemd` | `0.1.3` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/hashes |
| `rkyv` | `0.8.18` | `MIT` | `MIT` | https://github.com/rkyv/rkyv |
| `rkyv_derive` | `0.8.18` | `MIT` | `MIT` | https://github.com/rkyv/rkyv |
| `rmp` | `0.8.15` | `MIT` | `MIT` | https://github.com/3Hren/msgpack-rust |
| `rmp-serde` | `1.3.1` | `MIT` | `MIT` | https://github.com/3Hren/msgpack-rust |
| `rsa` | `0.9.10` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/RSA |
| `rust-ini` | `0.21.3` | `MIT` | `MIT` | https://github.com/zonyitoo/rust-ini |
| `rustc-demangle` | `0.1.28` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/rustc-demangle |
| `rustc-hash` | `2.1.3` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/rust-lang/rustc-hash |
| `rustc_version` | `0.4.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/djc/rustc-version-rs |
| `rusticata-macros` | `4.1.0` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/rusticata/rusticata-macros |
| `rustix` | `1.1.7` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/bytecodealliance/rustix |
| `rustix-linux-procfs` | `0.1.1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/sunfishcode/rustix-linux-procfs |
| `rustls` | `0.23.49` | `Apache-2.0 OR ISC OR MIT` | `Apache-2.0` | https://github.com/rustls/rustls |
| `rustls-native-certs` | `0.8.5` | `Apache-2.0 OR ISC OR MIT` | `Apache-2.0` | https://github.com/rustls/rustls-native-certs |
| `rustls-pki-types` | `1.16.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rustls/pki-types |
| `rustls-platform-verifier` | `0.7.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rustls/rustls-platform-verifier |
| `rustls-platform-verifier-android` | `0.2.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rustls/rustls-platform-verifier |
| `rustls-webpki` | `0.103.17` | `ISC` | `ISC` | https://github.com/rustls/webpki |
| `rustversion` | `1.0.23` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dtolnay/rustversion |
| `ryu` | `1.0.23` | `Apache-2.0 OR BSL-1.0` | `Apache-2.0` | https://github.com/dtolnay/ryu |
| `salsa20` | `0.10.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/stream-ciphers |
| `salsa20` | `0.11.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/stream-ciphers |
| `same-file` | `1.0.6` | `Unlicense/MIT` | `MIT` | https://github.com/BurntSushi/same-file |
| `schannel` | `0.1.31` | `MIT` | `MIT` | https://github.com/steffengy/schannel-rs |
| `schemars` | `1.2.3` | `MIT` | `MIT` | https://github.com/GREsau/schemars |
| `schemars_derive` | `1.2.3` | `MIT` | `MIT` | https://github.com/GREsau/schemars |
| `scopeguard` | `1.2.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/bluss/scopeguard |
| `scroll` | `0.13.0` | `MIT` | `MIT` | https://github.com/m4b/scroll |
| `scroll_derive` | `0.13.2` | `MIT` | `MIT` | https://github.com/m4b/scroll |
| `scrypt` | `0.11.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/password-hashes/tree/master/scrypt |
| `scrypt` | `0.12.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/password-hashes |
| `seahash` | `4.1.0` | `MIT` | `MIT` | https://gitlab.redox-os.org/redox-os/seahash |
| `sec1` | `0.7.3` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats/tree/master/sec1 |
| `secrecy` | `0.10.3` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/iqlusioninc/crates/tree/main/secrecy |
| `secret-service` | `5.2.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/open-source-cooperative/secret-service-rs |
| `secretspec` | `0.22.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/cachix/secretspec |
| `secretspec-derive` | `0.22.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/cachix/secretspec |
| `secretspec-ipc` | `0.22.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/cachix/secretspec |
| `security-framework` | `3.7.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/kornelski/rust-security-framework |
| `security-framework-sys` | `2.17.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/kornelski/rust-security-framework |
| `seize` | `0.5.1` | `MIT` | `MIT` | https://github.com/ibraheemdev/seize |
| `self-replace` | `1.5.1` | `Apache-2.0` | `Apache-2.0` | https://github.com/mitsuhiko/self-replace |
| `self_cell` | `1.3.0` | `Apache-2.0 OR GPL-2.0-only` | `Apache-2.0` | https://github.com/Voultapher/self_cell |
| `semver` | `1.0.28` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dtolnay/semver |
| `send_wrapper` | `0.6.0` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/thk1/send_wrapper |
| `serde` | `1.0.229` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/serde-rs/serde |
| `serde_core` | `1.0.229` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/serde-rs/serde |
| `serde_derive` | `1.0.229` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/serde-rs/serde |
| `serde_derive_internals` | `0.30.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/serde-rs/serde |
| `serde_json` | `1.0.154` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/serde-rs/json |
| `serde_repr` | `0.1.21` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dtolnay/serde-repr |
| `serde_spanned` | `1.1.3` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/toml-rs/toml |
| `serde_urlencoded` | `0.7.1` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/nox/serde_urlencoded |
| `serdect` | `0.2.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats/tree/master/serdect |
| `serdect` | `0.3.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats |
| `sfa` | `1.0.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/fjall-rs/sfa |
| `sha1` | `0.10.7` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/hashes |
| `sha1` | `0.11.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/hashes |
| `sha1-checked` | `0.10.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/hashes |
| `sha2` | `0.10.9` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/hashes |
| `sha2` | `0.11.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/hashes |
| `sha3` | `0.10.9` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/hashes |
| `shellexpand` | `3.1.2` | `MIT/Apache-2.0` | `Apache-2.0` | https://gitlab.com/ijackson/rust-shellexpand |
| `shlex` | `2.0.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/comex/rust-shlex |
| `signal-hook` | `0.4.6` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/vorner/signal-hook |
| `signal-hook-registry` | `1.4.9` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/vorner/signal-hook |
| `signature` | `2.2.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/traits/tree/master/signature |
| `simd-adler32` | `0.3.10` | `MIT` | `MIT` | https://github.com/mcountryman/simd-adler32 |
| `simd_cesu8` | `1.2.1` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/seancroach/simd_cesu8 |
| `simdutf8` | `0.1.5` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rusticstuff/simdutf8 |
| `slab` | `0.4.12` | `MIT` | `MIT` | https://github.com/tokio-rs/slab |
| `smallvec` | `1.16.5` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/smallvec/smallvec |
| `smawk` | `0.3.3` | `MIT` | `MIT` | https://github.com/mgeisler/smawk |
| `snafu` | `0.9.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/shepmaster/snafu |
| `snafu-derive` | `0.9.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/shepmaster/snafu |
| `socket2` | `0.6.5` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rust-lang/socket2 |
| `spin` | `0.9.9` | `MIT` | `MIT` | https://github.com/zesterer/spin-rs |
| `spki` | `0.7.3` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats/tree/master/spki |
| `spki` | `0.8.1` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats |
| `ssh-cipher` | `0.2.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/SSH/tree/master/ssh-cipher |
| `ssh-encoding` | `0.2.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/SSH/tree/master/ssh-encoding |
| `ssh-key` | `0.6.7` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/SSH/tree/master/ssh-key |
| `stable_deref_trait` | `1.2.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/storyyeller/stable_deref_trait |
| `strsim` | `0.11.1` | `MIT` | `MIT` | https://github.com/rapidfuzz/strsim-rs |
| `strum` | `0.27.2` | `MIT` | `MIT` | https://github.com/Peternator7/strum |
| `strum_macros` | `0.27.2` | `MIT` | `MIT` | https://github.com/Peternator7/strum |
| `subtle` | `2.6.1` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/dalek-cryptography/subtle |
| `supports-color` | `3.0.2` | `Apache-2.0` | `Apache-2.0` | https://github.com/zkat/supports-color |
| `supports-hyperlinks` | `3.2.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/zkat/supports-hyperlinks |
| `supports-unicode` | `3.0.0` | `Apache-2.0` | `Apache-2.0` | https://github.com/zkat/supports-unicode |
| `syn` | `2.0.119` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dtolnay/syn |
| `syn` | `3.0.10` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dtolnay/syn |
| `sync_wrapper` | `1.0.3` | `Apache-2.0` | `Apache-2.0` | https://github.com/Actyx/sync_wrapper |
| `synstructure` | `0.13.2` | `MIT` | `MIT` | https://github.com/mystor/synstructure |
| `synstructure` | `0.14.0` | `MIT` | `MIT` | https://github.com/mystor/synstructure |
| `system-configuration` | `0.8.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/mullvad/system-configuration-rs |
| `system-configuration-sys` | `0.6.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/mullvad/system-configuration-rs |
| `take-once` | `0.1.3` | `MIT` | `MIT` | https://github.com/AmitPr/take-once |
| `tap` | `1.0.1` | `MIT` | `MIT` | https://github.com/myrrlyn/tap |
| `tar` | `0.4.47` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/composefs/tar-rs |
| `target-lexicon` | `0.13.6` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/target-lexicon |
| `tempfile` | `3.27.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/Stebalien/tempfile |
| `termcolor` | `1.4.1` | `Unlicense OR MIT` | `MIT` | https://github.com/BurntSushi/termcolor |
| `terminal_size` | `0.4.4` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/eminence/terminal-size |
| `textwrap` | `0.16.4` | `MIT` | `MIT` | https://github.com/mgeisler/textwrap |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dtolnay/thiserror |
| `thiserror-impl` | `2.0.21` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/dtolnay/thiserror |
| `time` | `0.3.55` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/time-rs/time |
| `time-core` | `0.1.9` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/time-rs/time |
| `time-macros` | `0.2.32` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/time-rs/time |
| `tiny-keccak` | `2.0.2` | `CC0-1.0` | `CC0-1.0` | https://github.com/debris/tiny-keccak |
| `tinystr` | `0.8.5` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `tinyvec` | `1.13.3` | `Zlib OR Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/Lokathor/tinyvec |
| `tokio` | `1.54.1` | `MIT` | `MIT` | https://github.com/tokio-rs/tokio |
| `tokio-macros` | `2.7.2` | `MIT` | `MIT` | https://github.com/tokio-rs/tokio |
| `tokio-rustls` | `0.26.6` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rustls/tokio-rustls |
| `tokio-util` | `0.7.20` | `MIT` | `MIT` | https://github.com/tokio-rs/tokio |
| `toml` | `1.2.3+spec-1.1.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/toml-rs/toml |
| `toml_datetime` | `1.1.3+spec-1.1.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/toml-rs/toml |
| `toml_edit` | `0.25.22+spec-1.1.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/toml-rs/toml |
| `toml_parser` | `1.1.7+spec-1.1.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/toml-rs/toml |
| `toml_writer` | `1.2.0+spec-1.1.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/toml-rs/toml |
| `tower` | `0.5.3` | `MIT` | `MIT` | https://github.com/tower-rs/tower |
| `tower-http` | `0.6.11` | `MIT` | `MIT` | https://github.com/tower-rs/tower-http |
| `tower-layer` | `0.3.3` | `MIT` | `MIT` | https://github.com/tower-rs/tower |
| `tower-service` | `0.3.3` | `MIT` | `MIT` | https://github.com/tower-rs/tower |
| `tracing` | `0.1.44` | `MIT` | `MIT` | https://github.com/tokio-rs/tracing |
| `tracing-attributes` | `0.1.31` | `MIT` | `MIT` | https://github.com/tokio-rs/tracing |
| `tracing-core` | `0.1.36` | `MIT` | `MIT` | https://github.com/tokio-rs/tracing |
| `try-lock` | `0.2.5` | `MIT` | `MIT` | https://github.com/seanmonstar/try-lock |
| `twofish` | `0.7.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/block-ciphers |
| `twox-hash` | `2.1.5` | `MIT` | `MIT` | https://github.com/shepmaster/twox-hash |
| `typenum` | `1.20.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/paholg/typenum |
| `uds_windows` | `1.2.1` | `MIT` | `MIT` | https://github.com/haraldh/rust_uds_windows |
| `unicase` | `2.10.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/seanmonstar/unicase |
| `unicode-ident` | `1.0.27` | `(MIT OR Apache-2.0) AND Unicode-3.0` | `Apache-2.0 AND Unicode-3.0` | https://github.com/dtolnay/unicode-ident |
| `unicode-segmentation` | `1.14.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/unicode-rs/unicode-segmentation |
| `unicode-width` | `0.1.14` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/unicode-rs/unicode-width |
| `unicode-width` | `0.2.3` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/unicode-rs/unicode-width |
| `unicode-xid` | `0.2.6` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/unicode-rs/unicode-xid |
| `universal-hash` | `0.5.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/traits |
| `universal-hash` | `0.6.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/RustCrypto/traits |
| `unscanny` | `0.1.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/typst/unscanny |
| `untrusted` | `0.7.1` | `ISC` | `ISC` | https://github.com/briansmith/untrusted |
| `untrusted` | `0.9.0` | `ISC` | `ISC` | https://github.com/briansmith/untrusted |
| `url` | `2.5.9` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/servo/rust-url |
| `utf8_iter` | `1.1.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/hsivonen/utf8_iter |
| `utf8parse` | `0.2.2` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/alacritty/vte |
| `utf_types` | `1.0.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/hsivonen/utf_types |
| `uuid` | `1.29.3` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/uuid-rs/uuid |
| `uv-auth` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-cache` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-cache-info` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-cache-key` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-dirs` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-distribution-filename` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-distribution-types` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-errors` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-fastid` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-flags` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-fs` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-git-types` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-install-wheel` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-keyring` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-macros` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-netrc` | `0.0.110` | `MIT` | `MIT` | https://github.com/astral-sh/uv |
| `uv-normalize` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-once-map` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-pep440` | `0.0.110` | `Apache-2.0 OR BSD-2-Clause` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-pep508` | `0.0.110` | `Apache-2.0 OR BSD-2-Clause` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-platform` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-platform-tags` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-preview` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-pypi-types` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-python-interpreter` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-python-types` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-redacted` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-shell` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-small-str` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-state` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-static` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-trampoline-builder` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-version` | `0.14.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-warnings` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `uv-windows` | `0.0.110` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/astral-sh/uv |
| `varint-rs` | `2.2.1` | `0BSD` | `0BSD` | https://git.sr.ht/~leonskij/varint |
| `version_check` | `0.9.5` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/SergioBenitez/version_check |
| `wait-timeout` | `0.2.1` | `MIT/Apache-2.0` | `Apache-2.0` | https://github.com/alexcrichton/wait-timeout |
| `walkdir` | `2.5.1` | `Unlicense/MIT` | `MIT` | https://github.com/BurntSushi/walkdir |
| `want` | `0.3.2` | `MIT` | `MIT` | https://github.com/seanmonstar/want |
| `wasi` | `0.11.1+wasi-snapshot-preview1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/bytecodealliance/wasi-rs |
| `wasm-bindgen` | `0.2.130` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen |
| `wasm-bindgen-futures` | `0.4.80` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/main/crates/futures |
| `wasm-bindgen-macro` | `0.2.130` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/main/crates/macro |
| `wasm-bindgen-macro-support` | `0.2.130` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/main/crates/macro-support |
| `wasm-bindgen-shared` | `0.2.130` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/main/crates/shared |
| `wasm-encoder` | `0.264.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasm-encoder |
| `wasm-metadata` | `0.264.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasm-metadata |
| `wasm-streams` | `0.5.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/MattiasBuelens/wasm-streams |
| `wasmparser` | `0.264.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasmparser |
| `wasmprinter` | `0.264.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasmprinter |
| `wasmtime` | `53.0.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-environ` | `53.0.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-cache` | `53.0.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-component-macro` | `53.0.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-component-util` | `53.0.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-core` | `53.0.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-cranelift` | `53.0.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-fiber` | `53.0.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-jit-debug` | `53.0.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-jit-icache-coherence` | `53.0.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-unwinder` | `53.0.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-versioned-export-macros` | `53.0.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-wit-bindgen` | `53.0.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-wasi` | `53.0.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-wasi-io` | `53.0.0-dev` | `Apache-2.0 WITH LLVM-exception` | `Apache-2.0 WITH LLVM-exception` | https://github.com/bytecodealliance/wasmtime |
| `wast` | `264.0.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wast |
| `wat` | `1.264.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wat |
| `web-sys` | `0.3.107` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/wasm-bindgen/wasm-bindgen/tree/main/crates/web-sys |
| `web-time` | `1.1.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/daxpedda/web-time |
| `webpki-root-certs` | `1.0.12` | `CDLA-Permissive-2.0` | `CDLA-Permissive-2.0` | https://github.com/rustls/webpki-roots |
| `which` | `8.0.7` | `MIT` | `MIT` | https://github.com/harryfei/which-rs |
| `winapi-util` | `0.1.11` | `Unlicense OR MIT` | `MIT` | https://github.com/BurntSushi/winapi-util |
| `windows` | `0.61.3` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-collections` | `0.2.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-core` | `0.61.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-core` | `0.62.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-future` | `0.2.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-implement` | `0.60.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-interface` | `0.59.3` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-link` | `0.1.3` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-link` | `0.100.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-link` | `0.101.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-link` | `0.2.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-numerics` | `0.2.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-registry` | `0.101.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-registry` | `0.5.3` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-result` | `0.101.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-result` | `0.3.4` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-result` | `0.4.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-strings` | `0.101.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-strings` | `0.4.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-strings` | `0.5.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-sys` | `0.101.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-sys` | `0.52.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-sys` | `0.61.2` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-targets` | `0.52.6` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-threading` | `0.1.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-version` | `0.100.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_aarch64_gnullvm` | `0.52.6` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_aarch64_msvc` | `0.52.6` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_i686_gnu` | `0.52.6` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_i686_gnullvm` | `0.52.6` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_i686_msvc` | `0.52.6` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_x86_64_gnu` | `0.52.6` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_x86_64_gnullvm` | `0.52.6` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_x86_64_msvc` | `0.52.6` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/microsoft/windows-rs |
| `winnow` | `1.0.5` | `MIT` | `MIT` | https://github.com/winnow-rs/winnow |
| `wit-component` | `0.264.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wit-component |
| `wit-parser` | `0.264.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wit-parser |
| `writeable` | `0.6.4` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `wyz` | `0.5.1` | `MIT` | `MIT` | https://github.com/myrrlyn/wyz |
| `x25519-dalek` | `2.0.1` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/x25519-dalek |
| `x509-cert` | `0.3.2` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/formats |
| `x509-parser` | `0.18.1` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/rusticata/x509-parser |
| `xattr` | `1.7.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/Stebalien/xattr |
| `xxhash-rust` | `0.8.21` | `BSL-1.0` | `BSL-1.0` | https://github.com/DoumanAsh/xxhash-rust |
| `yasna` | `0.6.0` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/qnighy/yasna.rs |
| `yoke` | `0.8.4` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `yoke-derive` | `0.8.4` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zbus` | `5.19.0` | `MIT` | `MIT` | https://github.com/z-galaxy/zbus |
| `zbus_macros` | `5.19.0` | `MIT` | `MIT` | https://github.com/z-galaxy/zbus |
| `zbus_names` | `4.3.5` | `MIT` | `MIT` | https://github.com/z-galaxy/zbus |
| `zcheapstr` | `1.4.0` | `MIT` | `MIT` | https://github.com/z-galaxy/zcheapstr |
| `zerocopy` | `0.8.66` | `BSD-2-Clause OR Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/google/zerocopy |
| `zerocopy-derive` | `0.8.66` | `BSD-2-Clause OR Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/google/zerocopy |
| `zerofrom` | `0.1.8` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zerofrom-derive` | `0.1.8` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zeroize` | `1.9.2` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/utils |
| `zeroize_derive` | `1.5.0` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/RustCrypto/utils |
| `zerotrie` | `0.2.5` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zerovec` | `0.11.9` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zerovec-derive` | `0.11.7` | `Unicode-3.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zlib-rs` | `0.6.10` | `Zlib` | `Zlib` | https://github.com/trifectatechfoundation/zlib-rs |
| `zmij` | `1.0.23` | `MIT` | `MIT` | https://github.com/dtolnay/zmij |
| `zstd` | `0.14.6` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/gyscos/zstd-rs |
| `zstd-safe` | `8.5.0` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/gyscos/zstd-rs |
| `zstd-sys` | `2.2.1+zstd.1.6.0` | `BSD-3-Clause AND BSD-2-Clause` | `BSD-3-Clause AND BSD-2-Clause` | https://github.com/gyscos/zstd-rs |
| `zvariant` | `5.15.1` | `MIT` | `MIT` | https://github.com/z-galaxy/zbus |
| `zvariant_derive` | `5.15.1` | `MIT` | `MIT` | https://github.com/z-galaxy/zbus |
| `zvariant_utils` | `4.2.0` | `MIT` | `MIT` | https://github.com/z-galaxy/zbus |

## 4. Python Dependencies (`pyproject.toml` & `uv.lock`)

### 4.1 Declared Direct Python Dependencies

- **Package Core Runtime (`python/parru/pyproject.toml` `[project.dependencies]`):** `pydantic==2.14.3`, `secretspec>=0.22.0`
- **Package Optional Extras (`python/parru/pyproject.toml` `[project.optional-dependencies]`):** `parru[codex]`: `llm>=0.38`, `openai>=3.76.1`, `llm-openai-via-codex>=0.1a1`; `parru[datasette]`: `datasette==1.0a49`; `parru[mcp]`: `fastmcp>=4.2.12`, `mcp>=2.4.1`
- **Workspace Member Runtime (`datasette-agent-parru`):** `datasette==1.0a49`, `datasette-agent==0.8a0`
- **Companion Host Native Runtime Wheel (`python/parru-duckdb-runtime`):** redistributes unmodified upstream **DuckDB `2.0.1`** (`libduckdb.so` on Linux `x86_64`, SHA-256 archive `e25502612fed533a243b61f23a2a574daad030e7e88906222a5f0ab30d06769e`; `libduckdb.dylib` on macOS `arm64`, SHA-256 archive `d71e4800350f1135bc3f80a2e5cbcc01e199ca03759edf5a376db308b514b341`) under `MIT` (Copyright 2018-2026 Stichting DuckDB Foundation, https://github.com/duckdb/duckdb/blob/v2.0.1/LICENSE)
- **Package Dev (`pyproject.toml` / `python/parru/pyproject.toml` `[dependency-groups.dev]`):** `cython==3.3.2`, `datasette==1.0a49`, `datasette-agent==0.8a0`, `dulwich>=1.2.22`, `grpcio==1.86.1`, `hatchling==1.33.0`, `ipython>=9.19.1`, `maturin==1.17.0`, `pytest==9.2.0`, `pytest-asyncio==1.5.0`, `pytest-cov==7.1.0`, `pytest-timeout==2.4.0`, `ruff==0.17.7`, `ty==1.0.0`
- **Guest-Staged Wasm64 Git Fetch (`python/parru/src/parru/uv_bootstrap.py`):** `dulwich>=1.2.22` (`Apache-2.0 OR GPL-2.0-or-later`, Parru elects `Apache-2.0`)

### 4.2 Complete Locked Python Third-Party Inventory (126 Packages)

| Package | Version | Scope | SPDX License | Elected License | Source / Project URL |
| --- | --- | --- | --- | --- | --- |
| `aiofile` | `3.14.0` | `optional` | `Apache-2.0` | `Apache-2.0` | https://github.com/mosquito/aiofile |
| `aiofiles` | `25.1.0` | `optional` | `Apache-2.0` | `Apache-2.0` | https://github.com/Tinche/aiofiles |
| `annotated-types` | `0.8.0` | `runtime` | `MIT` | `MIT` | https://github.com/annotated-types/annotated-types |
| `anyio` | `4.16.0` | `optional` | `MIT` | `MIT` | https://github.com/agronholm/anyio |
| `asttokens` | `3.0.2` | `dev` | `Apache-2.0` | `Apache-2.0` | https://github.com/gristlabs/asttokens |
| `asyncinject` | `0.7` | `optional` | `Apache-2.0` | `Apache-2.0` | https://github.com/simonw/asyncinject |
| `attrs` | `26.1.0` | `optional` | `MIT` | `MIT` | https://github.com/python-attrs/attrs |
| `beartype` | `0.23.1` | `optional` | `MIT` | `MIT` | https://github.com/beartype/beartype |
| `cachetools` | `8.0.5` | `optional` | `MIT` | `MIT` | https://github.com/tkem/cachetools |
| `caio` | `1.0.0` | `optional` | `Apache-2.0` | `Apache-2.0` | https://github.com/mosquito/caio |
| `certifi` | `2026.11.20` | `optional` | `MPL-2.0` | `MPL-2.0` | https://github.com/certifi/python-certifi |
| `cffi` | `2.1.1` | `optional` | `MIT-0` | `MIT-0` | https://github.com/python-cffi/cffi |
| `click` | `8.5.1` | `optional` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/pallets/click |
| `click-default-group` | `1.2.4` | `optional` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/click-contrib/click-default-group |
| `colorama` | `0.4.6` | `dev` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/tartley/colorama |
| `condense-json` | `1.1` | `optional` | `Apache-2.0` | `Apache-2.0` | https://github.com/simonw/condense-json |
| `coverage` | `7.18.0` | `dev` | `Apache-2.0` | `Apache-2.0` | https://github.com/coveragepy/coveragepy |
| `cryptography` | `51.0.1` | `optional` | `Apache-2.0 OR BSD-3-Clause` | `Apache-2.0` | https://github.com/pyca/cryptography |
| `cyclopts` | `5.7.6` | `optional` | `Apache-2.0` | `Apache-2.0` | https://github.com/BrianPugh/cyclopts |
| `cython` | `3.3.2` | `dev` | `Apache-2.0` | `Apache-2.0` | https://cython.org/ |
| `datasette` | `1.0a49` | `optional` | `Apache-2.0` | `Apache-2.0` | https://github.com/simonw/datasette |
| `datasette-agent` | `0.8a0` | `workspace` | `Apache-2.0` | `Apache-2.0` | https://github.com/datasette/datasette-agent |
| `datasette-llm` | `0.3a1` | `workspace` | `Apache-2.0` | `Apache-2.0` | https://github.com/datasette/datasette-llm |
| `datasette-secrets` | `0.2` | `workspace` | `Apache-2.0` | `Apache-2.0` | https://github.com/datasette/datasette-secrets |
| `dnspython` | `2.9.2` | `optional` | `ISC` | `ISC` | https://github.com/rthalley/dnspython |
| `docstring-parser` | `0.18.0` | `optional` | `MIT` | `MIT` | https://github.com/rr-/docstring_parser |
| `dulwich` | `1.2.22` | `dev` | `Apache-2.0 OR GPL-2.0-or-later` | `Apache-2.0` | https://github.com/jelmer/dulwich |
| `email-validator` | `2.4.0` | `optional` | `Unlicense` | `Unlicense` | https://github.com/JoshData/python-email-validator |
| `exceptiongroup` | `1.3.2` | `optional` | `MIT` | `MIT` | https://github.com/agronholm/exceptiongroup |
| `executing` | `2.3.0` | `dev` | `MIT` | `MIT` | https://github.com/alexmojaki/executing |
| `fastmcp` | `4.2.12` | `optional` | `Apache-2.0` | `Apache-2.0` | https://github.com/PrefectHQ/fastmcp |
| `fastmcp-slim` | `4.2.12` | `optional` | `Apache-2.0` | `Apache-2.0` | https://github.com/PrefectHQ/fastmcp |
| `griffelib` | `2.4.1` | `optional` | `ISC` | `ISC` | https://github.com/mkdocstrings/griffe |
| `grpcio` | `1.86.1` | `dev` | `Apache-2.0` | `Apache-2.0` | https://github.com/grpc/grpc |
| `h11` | `0.16.0` | `optional` | `MIT` | `MIT` | https://github.com/python-hyper/h11 |
| `hatchling` | `1.33.0` | `dev` | `MIT` | `MIT` | https://github.com/pypa/hatch/tree/master/backend |
| `httpcore2` | `2.18.1` | `optional` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/pydantic/httpx2/tree/main/src/httpcore2 |
| `httpx2` | `2.18.1` | `optional` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/pydantic/httpx2 |
| `httpx2-jsfetch` | `1.0` | `optional` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/pydantic/httpx2 |
| `hupper` | `1.12.1` | `optional` | `MIT` | `MIT` | https://github.com/Pylons/hupper |
| `idna` | `3.22` | `optional` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/kjd/idna |
| `iniconfig` | `2.3.1` | `dev` | `MIT` | `MIT` | https://github.com/pytest-dev/iniconfig |
| `ipython` | `9.19.1` | `dev` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/ipython/ipython |
| `ipython-pygments-lexers` | `1.2.0` | `dev` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/ipython/ipython-pygments-lexers |
| `itsdangerous` | `2.2.0` | `optional` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/pallets/itsdangerous |
| `jedi` | `0.20.2` | `dev` | `MIT` | `MIT` | https://github.com/davidhalter/jedi |
| `jinja2` | `3.1.6` | `optional` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/pallets/jinja |
| `jiter` | `0.21.0` | `optional` | `MIT` | `MIT` | https://github.com/pydantic/jiter |
| `joserfc` | `1.8.0` | `optional` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/authlib/joserfc |
| `jsonref` | `1.1.0` | `optional` | `MIT` | `MIT` | https://github.com/gazpachoking/jsonref |
| `jsonschema` | `4.26.0` | `optional` | `MIT` | `MIT` | https://github.com/python-jsonschema/jsonschema |
| `jsonschema-path` | `0.5.0` | `optional` | `Apache-2.0` | `Apache-2.0` | https://github.com/p1c2u/jsonschema-path |
| `jsonschema-specifications` | `2025.9.1` | `optional` | `MIT` | `MIT` | https://github.com/python-jsonschema/jsonschema-specifications |
| `llm` | `0.38` | `optional` | `Apache-2.0` | `Apache-2.0` | https://github.com/simonw/llm |
| `llm-openai-via-codex` | `0.1a1` | `optional` | `Apache-2.0` | `Apache-2.0` | https://github.com/simonw/llm-openai-via-codex |
| `markdown-it-py` | `4.4.0` | `optional` | `MIT` | `MIT` | https://github.com/executablebooks/markdown-it-py |
| `markupsafe` | `3.0.4` | `optional` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/pallets/markupsafe |
| `matplotlib-inline` | `0.2.2` | `dev` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/ipython/matplotlib-inline |
| `maturin` | `1.17.0` | `dev` | `MIT OR Apache-2.0` | `Apache-2.0` | https://github.com/PyO3/maturin |
| `mcp` | `2.4.1` | `optional` | `MIT` | `MIT` | https://github.com/modelcontextprotocol/python-sdk |
| `mcp-types` | `2.4.1` | `optional` | `MIT` | `MIT` | https://github.com/modelcontextprotocol/python-sdk |
| `mdurl` | `0.1.2` | `optional` | `MIT` | `MIT` | https://github.com/executablebooks/mdurl |
| `mergedeep` | `1.3.4` | `optional` | `MIT` | `MIT` | https://github.com/clarketm/mergedeep |
| `openai` | `3.76.1` | `optional` | `Apache-2.0` | `Apache-2.0` | https://github.com/openai/openai-python |
| `openapi-pydantic` | `0.6.0` | `optional` | `MIT` | `MIT` | https://github.com/mike-oakley/openapi-pydantic |
| `opentelemetry-api` | `1.46.2` | `optional` | `Apache-2.0` | `Apache-2.0` | https://github.com/open-telemetry/opentelemetry-python |
| `packaging` | `26.4` | `optional` | `Apache-2.0 OR BSD-2-Clause` | `Apache-2.0` | https://github.com/pypa/packaging |
| `parso` | `0.8.8` | `dev` | `MIT` | `MIT` | https://github.com/davidhalter/parso |
| `pathable` | `0.6.0` | `optional` | `Apache-2.0` | `Apache-2.0` | https://github.com/p1c2u/pathable |
| `pathspec` | `1.1.1` | `dev` | `MPL-2.0` | `MPL-2.0` | https://github.com/cpburnz/python-pathspec |
| `pexpect` | `4.9.0` | `dev` | `ISC` | `ISC` | https://github.com/pexpect/pexpect |
| `pip` | `26.3.1` | `optional` | `MIT` | `MIT` | https://github.com/pypa/pip |
| `platformdirs` | `4.15.1` | `optional` | `MIT` | `MIT` | https://github.com/tox-dev/platformdirs |
| `pluggy` | `1.7.0` | `optional` | `MIT` | `MIT` | https://github.com/pytest-dev/pluggy |
| `prompt-toolkit` | `3.0.53` | `dev` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/prompt-toolkit/python-prompt-toolkit |
| `psutil` | `7.2.2` | `dev` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/giampaolo/psutil |
| `ptyprocess` | `0.7.0` | `dev` | `ISC` | `ISC` | https://github.com/pexpect/ptyprocess |
| `pure-eval` | `0.2.4` | `dev` | `MIT` | `MIT` | https://github.com/alexmojaki/pure_eval |
| `puremagic` | `2.3.1` | `optional` | `MIT` | `MIT` | https://github.com/cdgriffith/puremagic |
| `py-key-value-aio` | `0.5.0` | `optional` | `Apache-2.0` | `Apache-2.0` | https://pypi.org/project/py-key-value-aio/ |
| `pycparser` | `3.12` | `optional` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/eliben/pycparser |
| `pydantic` | `2.14.3` | `runtime` | `MIT` | `MIT` | https://github.com/pydantic/pydantic |
| `pydantic-core` | `2.50.4` | `runtime` | `MIT` | `MIT` | https://github.com/pydantic/pydantic/tree/main/pydantic-core |
| `pydantic-settings` | `2.16.4` | `optional` | `MIT` | `MIT` | https://github.com/pydantic/pydantic-settings |
| `pygments` | `2.21.0` | `optional` | `BSD-2-Clause` | `BSD-2-Clause` | https://github.com/pygments/pygments |
| `pyjwt` | `2.15.1` | `optional` | `MIT` | `MIT` | https://github.com/jpadilla/pyjwt |
| `pyperclip` | `1.11.0` | `optional` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/asweigart/pyperclip |
| `pyreadline3` | `5.0.5` | `optional` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/pyreadline3/pyreadline3 |
| `pytest` | `9.2.0` | `dev` | `MIT` | `MIT` | https://github.com/pytest-dev/pytest |
| `pytest-asyncio` | `1.5.0` | `dev` | `Apache-2.0` | `Apache-2.0` | https://github.com/pytest-dev/pytest-asyncio |
| `pytest-cov` | `7.1.0` | `dev` | `MIT` | `MIT` | https://github.com/pytest-dev/pytest-cov |
| `pytest-timeout` | `2.4.0` | `dev` | `MIT` | `MIT` | https://github.com/pytest-dev/pytest-timeout |
| `python-dateutil` | `4.0.0` | `optional` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/dateutil/dateutil |
| `python-dotenv` | `1.2.4` | `optional` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/theskumar/python-dotenv |
| `python-multipart` | `0.0.36` | `optional` | `Apache-2.0` | `Apache-2.0` | https://github.com/Kludex/python-multipart |
| `python-ulid` | `4.2.0` | `optional` | `MIT` | `MIT` | https://github.com/mdomke/python-ulid |
| `pywin32` | `312` | `optional` | `PSF-2.0` | `PSF-2.0` | https://github.com/mhammond/pywin32 |
| `pyyaml` | `6.0.5` | `optional` | `MIT` | `MIT` | https://github.com/yaml/pyyaml |
| `referencing` | `0.37.0` | `optional` | `MIT` | `MIT` | https://github.com/python-jsonschema/referencing |
| `rich` | `15.0.0` | `optional` | `MIT` | `MIT` | https://github.com/Textualize/rich |
| `rich-rst` | `2.2.0` | `optional` | `MIT` | `MIT` | https://github.com/wasi-master/rich-rst |
| `rpds-py` | `2026.9.1` | `optional` | `MIT` | `MIT` | https://github.com/crate-py/rpds |
| `ruff` | `0.17.7` | `dev` | `MIT` | `MIT` | https://github.com/astral-sh/ruff |
| `secretspec` | `0.22.0` | `runtime` | `Apache-2.0` | `Apache-2.0` | https://github.com/cachix/secretspec |
| `setuptools` | `84.2.1` | `optional` | `MIT` | `MIT` | https://github.com/pypa/setuptools |
| `sniffio` | `1.3.1` | `optional` | `Apache-2.0 OR MIT` | `Apache-2.0` | https://github.com/python-trio/sniffio |
| `sqlite-fts4` | `1.0.3` | `optional` | `Apache-2.0` | `Apache-2.0` | https://github.com/simonw/sqlite-fts4 |
| `sqlite-utils` | `4.4` | `optional` | `Apache-2.0` | `Apache-2.0` | https://github.com/simonw/sqlite-utils |
| `sse-starlette` | `4.0.1` | `optional` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/sysid/sse-starlette |
| `stack-data` | `0.6.3` | `dev` | `MIT` | `MIT` | https://github.com/alexmojaki/stack_data |
| `starlette` | `1.10.0` | `optional` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/Kludex/starlette |
| `tabulate` | `0.10.0` | `optional` | `MIT` | `MIT` | https://github.com/astanin/python-tabulate |
| `tomlkit` | `0.15.3` | `dev` | `MIT` | `MIT` | https://github.com/python-poetry/tomlkit |
| `traitlets` | `5.16.1` | `dev` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/ipython/traitlets |
| `trove-classifiers` | `2026.9.21.13` | `dev` | `Apache-2.0` | `Apache-2.0` | https://github.com/pypa/trove-classifiers |
| `truststore` | `0.10.5` | `optional` | `MIT` | `MIT` | https://github.com/sethmlarson/truststore |
| `ty` | `1.0.0` | `dev` | `MIT` | `MIT` | https://github.com/astral-sh/ty |
| `typing-extensions` | `4.16.0` | `runtime` | `PSF-2.0` | `PSF-2.0` | https://github.com/python/typing_extensions |
| `typing-inspection` | `0.4.5` | `runtime` | `MIT` | `MIT` | https://github.com/pydantic/typing-inspection |
| `tzdata` | `2026.6` | `optional` | `Apache-2.0` | `Apache-2.0` | https://github.com/python/tzdata |
| `uncalled-for` | `0.7.0` | `optional` | `MIT` | `MIT` | https://github.com/chrisguidry/uncalled-for |
| `urllib3` | `2.8.1` | `dev` | `MIT` | `MIT` | https://github.com/urllib3/urllib3 |
| `uvicorn` | `0.58.0` | `optional` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/Kludex/uvicorn |
| `watchfiles` | `1.3.0` | `optional` | `MIT` | `MIT` | https://github.com/samuelcolvin/watchfiles |
| `wcwidth` | `0.9.6` | `dev` | `MIT` | `MIT` | https://github.com/jquast/wcwidth |
| `websockets` | `17.4` | `optional` | `BSD-3-Clause` | `BSD-3-Clause` | https://github.com/python-websockets/websockets |

## 5. Reference inventory of optional Wasm64 guest components (91 Artifacts — `v0.0.3-py3.15.3`)

Enumerated deterministically from `target/cdn-release/v0.0.3-py3.15.3/release-index.json`
and `guest/cpython/provenance/*.json` (`dylink-scientific-bundles.json`,
`dylink-packages.json`).

| # | Artifact Key | Asset Filename | Component | Version | Upstream License | SHA-256 | Upstream Source URL |
| ---: | --- | --- | --- | --- | --- | --- | --- |
| 1 | `cpython-component` | `parru-cpython-guest.wasm` | CPython (sealed Wasm64 component) | `3.15.3` | `PSF-2.0 AND Apache-2.0 AND Zlib AND bzip2-1.0.6 AND 0BSD AND BSD-3-Clause AND MIT AND ISC AND blessing` | `fe302b0df37f4a9fa33ca361f091902163adadec7aad136260d7878b67ea8856` | https://github.com/python/cpython |
| 2 | `cpython-dyn` | `parru-cpython-dyn.wasm` | CPython (dynamic Wasm64 main module) | `3.15.3` | `PSF-2.0 AND Apache-2.0 AND Zlib AND bzip2-1.0.6 AND 0BSD AND BSD-3-Clause AND MIT AND ISC AND blessing` | `18538f1f08e18ba591d77f6dc29be689655ee5eaf1d359fd510cd58070ab64da` | https://github.com/python/cpython |
| 3 | `cpython-dyn-cont` | `parru-cpython-dyn-cont.wasm` | CPython (dynamic Wasm64 + L4 continuation) | `3.15.3` | `PSF-2.0 AND Apache-2.0 AND Zlib AND bzip2-1.0.6 AND 0BSD AND BSD-3-Clause AND MIT AND ISC AND blessing` | `88299e9bf74060c0ebe750c83f770fe8daeec208a4bb0a5e5b23038744bc2925` | https://github.com/python/cpython |
| 4 | `dylink-argon2_cffi_bindings-scalar` | `libparru_pkg_argon2_cffi_bindings_scalar.wasm` | argon2_cffi_bindings (dylink scalar Wasm64) | `26.2.0` | `MIT AND (CC0-1.0 OR Apache-2.0)` | `c5d4adc24f0ff4b9866b507abff3a81b2939bb5eb4138aae4075d66b9ddb4dcf` | https://github.com/hynek/argon2-cffi-bindings |
| 5 | `dylink-ast_serialize-scalar` | `libparru_pkg_ast_serialize_scalar.wasm` | ast_serialize (dylink scalar Wasm64) | `0.13.1` | `MIT` | `f7cb4de0ceca7c4259fd9a1600432716baa939263ee4b1deee7d076e5c743e4e` | https://github.com/mypyc/ast_serialize |
| 6 | `dylink-bcrypt-scalar` | `libparru_pkg_bcrypt_scalar.wasm` | bcrypt (dylink scalar Wasm64) | `5.1.0` | `Apache-2.0` | `17f9572f76f2a0a5c0b6b784d4cec4d72d5a4a2d05df5eb540eeb95a4a5430ec` | https://github.com/pyca/bcrypt |
| 7 | `dylink-blas_lapack-scalar` | `libparru_blas_lapack_scalar.wasm` | blas_lapack (dylink scalar Wasm64) | `openblas-0.3.34+semicolon-lapack` | `BSD-3-Clause` | `39d52cb15fde8060fc8b585a67f17ac2c68ef1a07d705db64c048e817af492da` | https://github.com/OpenMathLib/OpenBLAS |
| 8 | `dylink-blas_lapack-simd128` | `libparru_blas_lapack_simd128.wasm` | blas_lapack (dylink simd128 Wasm64) | `openblas-0.3.34+semicolon-lapack` | `BSD-3-Clause` | `ea7daed2b76f195ec873cf67e9ed7f265ea04cf8b3c4f671fde10ae66ba00e18` | https://github.com/OpenMathLib/OpenBLAS |
| 9 | `dylink-brotli-scalar` | `libparru_pkg_brotli_scalar.wasm` | brotli (dylink scalar Wasm64) | `1.2.1` | `MIT` | `c63baaae6fb376e4d1db6063c281b147b926cbc7337211b57f801149d66055bd` | https://github.com/google/brotli |
| 10 | `dylink-cbor2-scalar` | `libparru_pkg_cbor2_scalar.wasm` | cbor2 (dylink scalar Wasm64) | `6.3.0` | `MIT` | `8990114cee2c9241d91f795de8cff80423e7179e4272bb9771ba95496147d32b` | https://github.com/agronholm/cbor2 |
| 11 | `dylink-cffi-scalar` | `libparru_pkg_cffi_scalar.wasm` | cffi (dylink scalar Wasm64) | `2.1.1` | `MIT-0` | `a9c93415b2934d06065d9204f9292c5f13ab9df36bcb74122940d22dba3dcad5` | https://github.com/python-cffi/cffi |
| 12 | `dylink-contourpy-scalar` | `libparru_pkg_contourpy_scalar.wasm` | contourpy (dylink scalar Wasm64) | `1.4.0` | `BSD-3-Clause` | `8770589a2bab9b83146d2d318d5709aa28260a027383d3986372ddd24cf05ef0` | https://github.com/contourpy/contourpy |
| 13 | `dylink-cryptography-scalar` | `libparru_pkg_cryptography_scalar.wasm` | cryptography (dylink scalar Wasm64) | `51.0.1` | `Apache-2.0 OR BSD-3-Clause` | `55f1c0f57205e63ba779743e86b51641a86693f16a0c9b14052dd0dcad845507` | https://github.com/pyca/cryptography |
| 14 | `dylink-google_crc32c-scalar` | `libparru_pkg_google_crc32c_scalar.wasm` | google_crc32c (dylink scalar Wasm64) | `1.9.1` | `Apache-2.0 AND BSD-3-Clause` | `9d1c035a4b1ce38893efb4920d5c8aa04692635f81ff070266e36615ed210e5d` | https://github.com/googleapis/google-cloud-python/tree/main/packages/google-crc32c |
| 15 | `dylink-greenlet-scalar` | `libparru_pkg_greenlet_scalar.wasm` | greenlet (dylink scalar Wasm64) | `3.5.6` | `MIT AND PSF-2.0` | `00ba4b86b6cdb2dc29ae324f3d9612f6720c7e47e18711977898acd1a6f6d65c` | https://github.com/python-greenlet/greenlet |
| 16 | `dylink-grimp-scalar` | `libparru_pkg_grimp_scalar.wasm` | grimp (dylink scalar Wasm64) | `3.21` | `BSD-2-Clause` | `d5d97485f7990787b2d1ed3607aeb85ecb810d4d3ad083c2becf2a30fcf432ee` | https://github.com/python-grimp/grimp |
| 17 | `dylink-grpcio-scalar` | `libparru_pkg_grpcio_scalar.wasm` | grpcio (dylink scalar Wasm64) | `1.86.1` | `Apache-2.0 AND BSD-3-Clause AND ISC AND MIT` | `abf9f2934fec4b6b979cce8c2c8e67b6da45cfd876cfb5bd6cd9f5b57c649055` | https://github.com/grpc/grpc |
| 18 | `dylink-hiredis-scalar` | `libparru_pkg_hiredis_scalar.wasm` | hiredis (dylink scalar Wasm64) | `3.5.0` | `MIT AND BSD-3-Clause` | `3bfa2b2c950e89da1dc805aff529260cbcae36e7ab51d125b65b13c437fb9c2e` | https://github.com/redis/hiredis-py |
| 19 | `dylink-hypothesis-scalar` | `libparru_pkg_hypothesis_scalar.wasm` | hypothesis (dylink scalar Wasm64) | `6.178.0` | `MPL-2.0` | `7aa3fda24251513456aa4b2ba03ab56c5f239317be3964a5421cc78934d48f95` | https://github.com/HypothesisWorks/hypothesis |
| 20 | `dylink-ijson-scalar` | `libparru_pkg_ijson_scalar.wasm` | ijson (dylink scalar Wasm64) | `3.6.0` | `BSD-3-Clause AND ISC` | `ea7a8b97ace5ed0736f4482aef23833045f1b7fe690b545c6b5558bed30063bf` | https://github.com/ICRAR/ijson |
| 21 | `dylink-jiter-scalar` | `libparru_pkg_jiter_scalar.wasm` | jiter (dylink scalar Wasm64) | `0.21.0` | `MIT` | `c375911d903848dc5a52d5dde66e123e973a546df4e4f24a24317c7d3065ba65` | https://github.com/pydantic/jiter |
| 22 | `dylink-kiwisolver-scalar` | `libparru_pkg_kiwisolver_scalar.wasm` | kiwisolver (dylink scalar Wasm64) | `1.5.1` | `BSD-3-Clause` | `43cb4369aa5b527ebb7596f8f2ddbbf54f73952026f6f197191388cadfdf0adf` | https://github.com/nucleic/kiwi |
| 23 | `dylink-libcst-scalar` | `libparru_pkg_libcst_scalar.wasm` | libcst (dylink scalar Wasm64) | `1.10.0` | `MIT` | `789c5ecb0655ea30bbbacf97919a8a5835ed2c8a351392f1b827f51c65eb132e` | https://github.com/Instagram/LibCST |
| 24 | `dylink-libcxx-scalar` | `libcxx_w64.wasm` | libcxx (dylink scalar Wasm64) | `24.0.0` | `Apache-2.0 WITH LLVM-exception` | `ab8e6a307f63b7bce5726bae58d6fb4d442314e0b16a47060dc9a81cfe0756df` | https://github.com/llvm/llvm-project |
| 25 | `dylink-librt-scalar` | `libparru_pkg_librt_scalar.wasm` | librt (dylink scalar Wasm64) | `0.17.0` | `MIT` | `cf8b809d913bdd24768a5dbde6dccf802183bca1c31760b5c5d7a2bde8cd93f0` | https://github.com/mypyc/librt |
| 26 | `dylink-lxml-scalar` | `libparru_pkg_lxml_scalar.wasm` | lxml (dylink scalar Wasm64) | `6.2.1` | `BSD-3-Clause AND MIT` | `e8deac08f11154b164335b95ba72b8bf3cf8b2322971365d5569759dc709c376` | https://github.com/lxml/lxml |
| 27 | `dylink-markupsafe-scalar` | `libparru_pkg_markupsafe_scalar.wasm` | markupsafe (dylink scalar Wasm64) | `3.0.4` | `BSD-3-Clause` | `9a25e9ab92dc40e1c9b9be96557bac7983500048956dc9d1b031b07f3cc58eb6` | https://github.com/pallets/markupsafe |
| 28 | `dylink-matplotlib-scalar` | `libparru_pkg_matplotlib_scalar.wasm` | matplotlib (dylink scalar Wasm64) | `3.11.2` | `PSF-2.0 AND BSD-3-Clause AND (FTL OR GPL-2.0-or-later) AND Qhull` | `2c2b9067f9cae23144d788069f9f998e7e889724db4a46f14c6f847a25d09f59` | https://github.com/matplotlib/matplotlib |
| 29 | `dylink-msgpack-scalar` | `libparru_pkg_msgpack_scalar.wasm` | msgpack (dylink scalar Wasm64) | `1.2.4` | `Apache-2.0` | `b4e69197619963bcc56962769c3a468bf78f10a99f2dfa797bdf1b10c1c796ff` | https://github.com/msgpack/msgpack-python |
| 30 | `dylink-msgspec-scalar` | `libparru_pkg_msgspec_scalar.wasm` | msgspec (dylink scalar Wasm64) | `0.23.0` | `BSD-3-Clause` | `02b4557110b29f445b82958a26979826521aa6f6992d6c86d67cf6e54d696610` | https://github.com/msgspec/msgspec |
| 31 | `dylink-numpy-scalar` | `libparru_numpy_scalar.wasm` | numpy (dylink scalar Wasm64) | `2.6.0rc1` | `BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0` | `2aea7a413343c7a6c501379f2808acb0733e6995563c0a5e26779b09aa84a4a4` | https://github.com/numpy/numpy |
| 32 | `dylink-numpy-simd128` | `libparru_numpy_simd128.wasm` | numpy (dylink simd128 Wasm64) | `2.6.0rc1` | `BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0` | `2b042ff2fe64d4692dc88918457c935f4e2d06343a02b7558987ad24a41a0fde` | https://github.com/numpy/numpy |
| 33 | `dylink-orjson-scalar` | `libparru_pkg_orjson_scalar.wasm` | orjson (dylink scalar Wasm64) | `3.13.0` | `MPL-2.0 AND (Apache-2.0 OR MIT)` | `abe0f3b64c1fd3e335ffc6f9a741cecc3efc71ece2a63af32229d3d270fb8088` | https://github.com/ijl/orjson |
| 34 | `dylink-pandas-scalar` | `libparru_pkg_pandas_scalar.wasm` | pandas (dylink scalar Wasm64) | `3.1.2` | `BSD-3-Clause` | `6975230618102ca9b41c2f3c338793795928296d614eb98876410c2f00f38f94` | https://github.com/pandas-dev/pandas |
| 35 | `dylink-pillow-scalar` | `libparru_pkg_pillow_scalar.wasm` | pillow (dylink scalar Wasm64) | `13.0.0` | `MIT-CMU AND IJG AND libpng-2.0 AND (FTL OR GPL-2.0-or-later) AND MIT-Modern-Variant AND MIT AND Apache-2.0` | `343275fe4f085c44db409ec1196d6166c3c9b60cb378782cc2356c38050af9f6` | https://github.com/python-pillow/Pillow |
| 36 | `dylink-polars_runtime_32-scalar` | `libparru_pkg_polars_runtime_32_scalar.wasm` | polars_runtime_32 (dylink scalar Wasm64) | `2.2.0` | `MIT` | `a913f09fdd3e1d81bcbfb7adda81f3ed1cfb7b6a24930ce7e5bd25fc359b6901` | https://github.com/pola-rs/polars |
| 37 | `dylink-polars_runtime_64-scalar` | `libparru_pkg_polars_runtime_64_scalar.wasm` | polars_runtime_64 (dylink scalar Wasm64) | `2.2.0` | `MIT` | `9a682bf171e607d0be617dca6876299aa4a507d8065e0db897c327b7d0bcde3d` | https://github.com/pola-rs/polars |
| 38 | `dylink-pyarrow-scalar` | `libparru_pkg_pyarrow_scalar.wasm` | pyarrow (dylink scalar Wasm64) | `27.0.0` | `Apache-2.0 AND BSD-3-Clause AND MIT AND (Apache-2.0 OR BSD-3-Clause OR LGPL-2.1-only)` | `b17191262f917c3ce71c1ba59346861efe8ec94196a86722db20bc6362b7d5f0` | https://github.com/apache/arrow |
| 39 | `dylink-pydantic_core-scalar` | `libparru_pkg_pydantic_core_scalar.wasm` | pydantic_core (dylink scalar Wasm64) | `2.50.5` | `MIT` | `206be035dec06516d63316e10db0a2d459a6663053c0091a82c0d442ae549713` | https://github.com/pydantic/pydantic/tree/main/pydantic-core |
| 40 | `dylink-pynacl-scalar` | `libparru_pkg_pynacl_scalar.wasm` | pynacl (dylink scalar Wasm64) | `1.6.2` | `Apache-2.0 AND ISC` | `cd5c7c113445471b46fad1ea6087392e2057fae0d53ee8cf9ab55b12bf9cb9b6` | https://github.com/pyca/pynacl |
| 41 | `dylink-pyyaml-scalar` | `libparru_pkg_pyyaml_scalar.wasm` | pyyaml (dylink scalar Wasm64) | `6.0.5` | `MIT` | `08e63d1c3cda77b7e0c4b186bd3252d59ce7f9e013412039644eb383800262cc` | https://github.com/yaml/pyyaml |
| 42 | `dylink-rapidfuzz-scalar` | `libparru_pkg_rapidfuzz_scalar.wasm` | rapidfuzz (dylink scalar Wasm64) | `4.0.1` | `MIT` | `7fe53a1d45230525c2ddf90a30351908ff3f85fe832d0188a4a1efdf24c83cae` | https://github.com/rapidfuzz/RapidFuzz |
| 43 | `dylink-regex-scalar` | `libparru_pkg_regex_scalar.wasm` | regex (dylink scalar Wasm64) | `2026.12.23` | `Apache-2.0 AND CNRI-Python` | `0337952a67d8aea5b91623df68904e5bd39a16bfbed441661508efa9c0425c33` | https://github.com/mrabarnett/mrab-regex |
| 44 | `dylink-rpds_py-scalar` | `libparru_pkg_rpds_py_scalar.wasm` | rpds_py (dylink scalar Wasm64) | `2026.9.1` | `MIT` | `f257a143e36d1965abd581c396be59ea0c33dc5aa57e4edfe526865c8288082a` | https://github.com/crate-py/rpds |
| 45 | `dylink-scipy-scalar` | `libparru_scipy_scalar.wasm` | scipy (dylink scalar Wasm64) | `2.0.0rc1` | `BSD-3-Clause AND BSD-2-Clause AND BSL-1.0 AND MIT AND Qhull AND BSD-3-Clause-LBNL AND Apache-2.0 WITH LLVM-exception AND Zlib AND Minpack` | `0107d9e7a4a83e135f4b62aadca8efed4d4fa6c22093f674f04f49bc349d02d6` | https://github.com/scipy/scipy |
| 46 | `dylink-scipy-simd128` | `libparru_scipy_simd128.wasm` | scipy (dylink simd128 Wasm64) | `2.0.0rc1` | `BSD-3-Clause AND BSD-2-Clause AND BSL-1.0 AND MIT AND Qhull AND BSD-3-Clause-LBNL AND Apache-2.0 WITH LLVM-exception AND Zlib AND Minpack` | `20a419f9aab3a39a242dc51944a232d2a5a4d5c9d41e67958a21ca402571ea22` | https://github.com/scipy/scipy |
| 47 | `dylink-tiktoken-scalar` | `libparru_pkg_tiktoken_scalar.wasm` | tiktoken (dylink scalar Wasm64) | `0.14.0` | `MIT` | `14914d612a08ad5800d157910013a5ebe9d4ca925104a186dc2fab9c863cbf6a` | https://github.com/openai/tiktoken |
| 48 | `dylink-time_machine-scalar` | `libparru_pkg_time_machine_scalar.wasm` | time_machine (dylink scalar Wasm64) | `3.6.0` | `MIT` | `2d1f7d8d246299df6c3477d1f0bdf125d697c691b62ba3a3ff2f66814f05e240` | https://github.com/adamchainz/time-machine |
| 49 | `dylink-tornado-scalar` | `libparru_pkg_tornado_scalar.wasm` | tornado (dylink scalar Wasm64) | `6.6.2` | `Apache-2.0` | `182fa2761000bad370550f0ade007cb9aa36eb93fa2b9fdbe8ab3e922e7698a5` | https://github.com/tornadoweb/tornado |
| 50 | `site-zip-argon2_cffi_bindings` | `parru-argon2_cffi_bindings-site.zip` | argon2_cffi_bindings (Python site-packages zip) | `26.2.0` | `MIT AND (CC0-1.0 OR Apache-2.0)` | `a1f2e7778571d0bd65ff9ea2417aa722af1d1a978e3774b3695706bc347d3c7d` | https://github.com/hynek/argon2-cffi-bindings |
| 51 | `site-zip-ast_serialize` | `parru-ast_serialize-site.zip` | ast_serialize (Python site-packages zip) | `0.13.1` | `MIT` | `8850d277a2e2021c8e4bee9264c503206175b0ebde8469bb97faa87c24130a9a` | https://github.com/mypyc/ast_serialize |
| 52 | `site-zip-bcrypt` | `parru-bcrypt-site.zip` | bcrypt (Python site-packages zip) | `5.1.0` | `Apache-2.0` | `624327747fd166f3fd1ef3646f9a0243e05ed21d1b7067f0a459a23f914a2fb4` | https://github.com/pyca/bcrypt |
| 53 | `site-zip-brotli` | `parru-brotli-site.zip` | brotli (Python site-packages zip) | `1.2.1` | `MIT` | `96a51f92965955a8014521362898963b53bb05059532ad8420b01ec8afa06be1` | https://github.com/google/brotli |
| 54 | `site-zip-cbor2` | `parru-cbor2-site.zip` | cbor2 (Python site-packages zip) | `6.3.0` | `MIT` | `d6d59811cd0436285df8ddeaa34cb93a367360c395200ef8d2e0bc5688a1ae95` | https://github.com/agronholm/cbor2 |
| 55 | `site-zip-cffi` | `parru-cffi-site.zip` | cffi (Python site-packages zip) | `2.1.1` | `MIT-0` | `ab6b93caec90ae828453d598234c166940f59a109fd344569457a9a2d4c59c1e` | https://github.com/python-cffi/cffi |
| 56 | `site-zip-contourpy` | `parru-contourpy-site.zip` | contourpy (Python site-packages zip) | `1.4.0` | `BSD-3-Clause` | `abc88f7f616c9f7c50f1d05b258ad49f13fc0a93e724669bccac9ee37b165261` | https://github.com/contourpy/contourpy |
| 57 | `site-zip-cryptography` | `parru-cryptography-site.zip` | cryptography (Python site-packages zip) | `51.0.1` | `Apache-2.0 OR BSD-3-Clause` | `141c05954d4337a5b1ddfd75561f46bdc6c9b042b9e0d21fc0c81bd7976bd94c` | https://github.com/pyca/cryptography |
| 58 | `site-zip-google_crc32c` | `parru-google_crc32c-site.zip` | google_crc32c (Python site-packages zip) | `1.9.1` | `Apache-2.0 AND BSD-3-Clause` | `ed8c0363316ec7c3cfa05763127b56622fa2852bab2c3e50233d5f1459e896e2` | https://github.com/googleapis/google-cloud-python/tree/main/packages/google-crc32c |
| 59 | `site-zip-greenlet` | `parru-greenlet-site.zip` | greenlet (Python site-packages zip) | `3.5.6` | `MIT AND PSF-2.0` | `8e9dfc7414be9f688df3a08486024c59e1afba28be0f771c2e5adfd90306a0da` | https://github.com/python-greenlet/greenlet |
| 60 | `site-zip-grimp` | `parru-grimp-site.zip` | grimp (Python site-packages zip) | `3.21` | `BSD-2-Clause` | `cf32f43c0afc3f13c696f8f445137297f628a48554092f40fcdf07ff4c806384` | https://github.com/python-grimp/grimp |
| 61 | `site-zip-grpcio` | `parru-grpcio-site.zip` | grpcio (Python site-packages zip) | `1.86.1` | `Apache-2.0 AND BSD-3-Clause AND ISC AND MIT` | `ddceadc1d3a49b0cb24142e0cd35b872b963a7c38462ae5235b914430e367579` | https://github.com/grpc/grpc |
| 62 | `site-zip-hiredis` | `parru-hiredis-site.zip` | hiredis (Python site-packages zip) | `3.5.0` | `MIT AND BSD-3-Clause` | `aeec13942a203567cde6048a9b74b973bd8ec86062136db98313abf3dbc7415d` | https://github.com/redis/hiredis-py |
| 63 | `site-zip-hypothesis` | `parru-hypothesis-site.zip` | hypothesis (Python site-packages zip) | `6.178.0` | `MPL-2.0` | `79fb0e6cdb7e036fc6b7c78ef399bd34572223cd1854d2dd0e36e38a233e8de0` | https://github.com/HypothesisWorks/hypothesis |
| 64 | `site-zip-ijson` | `parru-ijson-site.zip` | ijson (Python site-packages zip) | `3.6.0` | `BSD-3-Clause AND ISC` | `8ac2137a1e39f1df18f1af3dae2c661d90a91ede0d94d77dd4b02b40c51553d3` | https://github.com/ICRAR/ijson |
| 65 | `site-zip-jiter` | `parru-jiter-site.zip` | jiter (Python site-packages zip) | `0.21.0` | `MIT` | `6a5cace98ba8cefadcfcb37edb888a59d79e2609c13f287fe84e8700adef2909` | https://github.com/pydantic/jiter |
| 66 | `site-zip-kiwisolver` | `parru-kiwisolver-site.zip` | kiwisolver (Python site-packages zip) | `1.5.1` | `BSD-3-Clause` | `c61fbd4110b481c4713efb5d8afce2c9180f89d14ba0fd5bf21c9e9c025473c9` | https://github.com/nucleic/kiwi |
| 67 | `site-zip-libcst` | `parru-libcst-site.zip` | libcst (Python site-packages zip) | `1.10.0` | `MIT` | `4fbe050a46cb1eafbce4a76bccd21121446aa5b205dd4f5dd790016e05998c53` | https://github.com/Instagram/LibCST |
| 68 | `site-zip-librt` | `parru-librt-site.zip` | librt (Python site-packages zip) | `0.17.0` | `MIT` | `fc5b90dfcd943b52ea9aa1b0355b9faeeb579a2da1dda798c023ed7b25475ec4` | https://github.com/mypyc/librt |
| 69 | `site-zip-lxml` | `parru-lxml-site.zip` | lxml (Python site-packages zip) | `6.2.1` | `BSD-3-Clause AND MIT` | `f66c23b1f7e331b865664a123121a535fe1f4c3dd0d5488af4047ac83bb5908b` | https://github.com/lxml/lxml |
| 70 | `site-zip-markupsafe` | `parru-markupsafe-site.zip` | markupsafe (Python site-packages zip) | `3.0.4` | `BSD-3-Clause` | `b47d8f0fce64841a7f09909070fa1e642c1d0255b00855b6ce12f3cf5ddba4db` | https://github.com/pallets/markupsafe |
| 71 | `site-zip-matplotlib` | `parru-matplotlib-site.zip` | matplotlib (Python site-packages zip) | `3.11.2` | `PSF-2.0 AND BSD-3-Clause AND (FTL OR GPL-2.0-or-later) AND Qhull` | `d04959c15f8dc92aefea721a65c562a8a598829c76c66d45a4d71d8397488a57` | https://github.com/matplotlib/matplotlib |
| 72 | `site-zip-msgpack` | `parru-msgpack-site.zip` | msgpack (Python site-packages zip) | `1.2.4` | `Apache-2.0` | `77097ae9f4492df1bba130147af6aa3342a627d30bdd51fcb9afe84fc24ca3d0` | https://github.com/msgpack/msgpack-python |
| 73 | `site-zip-msgspec` | `parru-msgspec-site.zip` | msgspec (Python site-packages zip) | `0.23.0` | `BSD-3-Clause` | `4cf26a8899daa7ec26353d54d5d240d73398624054d7d34feecfae2e9d8098f9` | https://github.com/msgspec/msgspec |
| 74 | `site-zip-numpy` | `parru-numpy-site.zip` | numpy (Python site-packages zip) | `2.6.0rc1` | `BSD-3-Clause AND 0BSD AND MIT AND Zlib AND CC0-1.0` | `5eb8ccd001709331ebe5cb7a43b6113dfdda8b95467e9f19e9881b2881ca18fc` | https://github.com/numpy/numpy |
| 75 | `site-zip-orjson` | `parru-orjson-site.zip` | orjson (Python site-packages zip) | `3.13.0` | `MPL-2.0 AND (Apache-2.0 OR MIT)` | `971e4edcf905c6fa9cb6e9a7b78a999f8e12636ea6de3089968ee8f7160b2871` | https://github.com/ijl/orjson |
| 76 | `site-zip-pandas` | `parru-pandas-site.zip` | pandas (Python site-packages zip) | `3.1.2` | `BSD-3-Clause` | `a11ede17b2a9fb3eab650067b2d605b48c4f842e76a1b9fe833529e011390d3d` | https://github.com/pandas-dev/pandas |
| 77 | `site-zip-pillow` | `parru-pillow-site.zip` | pillow (Python site-packages zip) | `13.0.0` | `MIT-CMU AND IJG AND libpng-2.0 AND (FTL OR GPL-2.0-or-later) AND MIT-Modern-Variant AND MIT AND Apache-2.0` | `85e3c84fe024eee745cf37ea48db54ff41221da3393feab9ba53d7f919fc061c` | https://github.com/python-pillow/Pillow |
| 78 | `site-zip-polars_runtime_32` | `parru-polars_runtime_32-site.zip` | polars_runtime_32 (Python site-packages zip) | `2.2.0` | `MIT` | `32f42018b00dcc87576a90436c65989e0a7d4c5305c88ca05de06f559a4409d9` | https://github.com/pola-rs/polars |
| 79 | `site-zip-polars_runtime_64` | `parru-polars_runtime_64-site.zip` | polars_runtime_64 (Python site-packages zip) | `2.2.0` | `MIT` | `4045c70f17f4deed5a0c6fa7b2aef1a7b4c477bd1273430857c7dfe513f0073f` | https://github.com/pola-rs/polars |
| 80 | `site-zip-pyarrow` | `parru-pyarrow-site.zip` | pyarrow (Python site-packages zip) | `27.0.0` | `Apache-2.0 AND BSD-3-Clause AND MIT AND (Apache-2.0 OR BSD-3-Clause OR LGPL-2.1-only)` | `65d3683136188532f255f07566cb425d0db1643adf99228361d44890479992f9` | https://github.com/apache/arrow |
| 81 | `site-zip-pydantic_core` | `parru-pydantic_core-site.zip` | pydantic_core (Python site-packages zip) | `2.50.5` | `MIT` | `3d72486de02cb0d47c80ebc092c7cb0a2e52b571d958770e8c5e194e232d5bfc` | https://github.com/pydantic/pydantic/tree/main/pydantic-core |
| 82 | `site-zip-pynacl` | `parru-pynacl-site.zip` | pynacl (Python site-packages zip) | `1.6.2` | `Apache-2.0 AND ISC` | `345fa575543a9d4b945efdc546a7e0d034ace5b6620f88c2f1eb7f00493ab68b` | https://github.com/pyca/pynacl |
| 83 | `site-zip-pyyaml` | `parru-pyyaml-site.zip` | pyyaml (Python site-packages zip) | `6.0.5` | `MIT` | `2dbb0de3701db0bbd3dd61dc028962a211532a48f2f28c80bfbaa039ddfffbb9` | https://github.com/yaml/pyyaml |
| 84 | `site-zip-rapidfuzz` | `parru-rapidfuzz-site.zip` | rapidfuzz (Python site-packages zip) | `4.0.1` | `MIT` | `ba7d8d206f3615a696842cbc427ea62f778ea54a87f1f361d69eb2a0b923474d` | https://github.com/rapidfuzz/RapidFuzz |
| 85 | `site-zip-regex` | `parru-regex-site.zip` | regex (Python site-packages zip) | `2026.12.23` | `Apache-2.0 AND CNRI-Python` | `7ab8afa31486d10b5e40494b961c95b31acb544961f97030d46865c6ad5340a2` | https://github.com/mrabarnett/mrab-regex |
| 86 | `site-zip-rpds_py` | `parru-rpds_py-site.zip` | rpds_py (Python site-packages zip) | `2026.9.1` | `MIT` | `f60a40ea7c97a2d42c45ec34700e41a91087cb39e9ce416457ae6be066462071` | https://github.com/crate-py/rpds |
| 87 | `site-zip-scipy` | `parru-scipy-site.zip` | scipy (Python site-packages zip) | `2.0.0rc1` | `BSD-3-Clause AND BSD-2-Clause AND BSL-1.0 AND MIT AND Qhull AND BSD-3-Clause-LBNL AND Apache-2.0 WITH LLVM-exception AND Zlib AND Minpack` | `499bcf3608b2351c1ca84d73dab694a1b117e5731c4c879b4dbd6ffd3a7ccd0c` | https://github.com/scipy/scipy |
| 88 | `site-zip-tiktoken` | `parru-tiktoken-site.zip` | tiktoken (Python site-packages zip) | `0.14.0` | `MIT` | `63655b879e8eca499a7c6b715bb73987ba063b5d506fa8ef19d00863c3a13035` | https://github.com/openai/tiktoken |
| 89 | `site-zip-time_machine` | `parru-time_machine-site.zip` | time_machine (Python site-packages zip) | `3.6.0` | `MIT` | `110ad5b0d3915d44a084b72c3d822ba83ccc0c883fae4c4f9d59866d4e1a031b` | https://github.com/adamchainz/time-machine |
| 90 | `site-zip-tornado` | `parru-tornado-site.zip` | tornado (Python site-packages zip) | `6.6.2` | `Apache-2.0` | `c63595fb0ad8800c997f22415c6987dcb3369f5797301c9d6dd2f729675de628` | https://github.com/tornadoweb/tornado |
| 91 | `stdlib` | `parru-stdlib-3.15.3.zip` | CPython standard library archive | `3.15.3` | `PSF-2.0` | `09c9adbbd7f28c43068b33f4e1c5b593ab46aa17159cb781a47e60802897b33f` | https://github.com/python/cpython |

### 5.1 Embedded Guest Native C/C++ Ports (14 Provenance Sources)

Statically linked or bundled upstream C/C++ ports tracked across
`guest/cpython/provenance/*.json`:

| Port | Version | SPDX License | Elected License | Source Archive / Bundle SHA-256 | Provenance Manifest | Upstream URL |
| --- | --- | --- | --- | --- | --- | --- |
| `blis` | `2.1` | `BSD-3-Clause` | `BSD-3-Clause` | `901752ec596cd63421ea45a6a06a9f34491cf5ae01cea412ece05f97a2690a96` | `phase-f-blas.json` | https://github.com/flame/blis/archive/refs/tags/2.1.tar.gz |
| `bzip2` | `1.0.8` | `bzip2-1.0.6` | `bzip2-1.0.6` | `ab5a03176ee106d3f0fa90e381da478ddae405918153cca248e682cd0c4a2269` | `phase-h-codecs.json` | https://sourceware.org/bzip2/ |
| `cpython` | `3.15.3` | `PSF-2.0` | `PSF-2.0` | `56662f9aa410e0477977b21dcda5f81884e5e0083c915e7259d2f4ccde4fb1a8` | `phase-h-codecs.json` | https://github.com/python/cpython |
| `libedit` | `20250104-3.1` | `BSD-3-Clause` | `BSD-3-Clause` | `0dad2abdf9127cb65983f227cf382a87a3fd86ebd9a68788206e736047b8f182` | `phase-i-alpha-bundles.json` | https://thrysoee.dk/editline/ |
| `libffi` | `3.8.0` | `MIT` | `MIT` | `7da3e2d9a171eb0a038f592ecad3ff2bb2550f3496d87b3b29ad0cf4430c0db4` | `native-ports.json` | https://github.com/libffi/libffi/releases/download/v3.8.0/libffi-3.8.0.tar.gz |
| `ncursesw` | `6.4` | `MIT-open-group` | `MIT-open-group` | `0c72b8f42f471d5cd228c3e162395e40e4e5824727e3deefc6291fb1390b0054` | `phase-i-alpha-bundles.json` | https://invisible-island.net/ncurses/ |
| `openblas` | `0.3.34` | `BSD-3-Clause` | `BSD-3-Clause` | `cd7e129868320cc2d033afa920e31202dfe0b8066a5b66661900ccc0f197dfed` | `phase-f-blas.json` | https://github.com/OpenMathLib/OpenBLAS/archive/refs/tags/v0.3.34.tar.gz |
| `openlibm` | `0.8.8` | `MIT AND ISC AND BSD-2-Clause` | `MIT AND BSD-2-Clause AND ISC` | `721bab18ff37160fd9e903eb211ff26fdee38c3d0041d556b07d76089c435d17` | `phase-h-codecs.json` | https://github.com/JuliaMath/openlibm |
| `openssl` | `4.1.0` | `Apache-2.0` | `Apache-2.0` | `50c17baf54cb008f6ce42d50deb4b28050a1aad711636cabd4b241c7e90cc2fd` | `native-ports.json` | https://github.com/openssl/openssl/releases/download/openssl-4.1.0/openssl-4.1.0.tar.gz |
| `sqlite` | `3.55.0` | `blessing` | `blessing` | `c3408626159420e3096ff78825648787eb92e3e1250ecbae1ea096cfeb1fd782` | `phase-h-codecs.json` | https://www.sqlite.org/ |
| `tcltk9` | `9.0.5` | `TCL` | `TCL` | `7bd002da8f7197673f83b1c2a68f3d6e1648c3adabbbb7e55e62f1b331b25ab9` | `phase-i-alpha-bundles.json` | https://www.tcl-lang.org/ |
| `xz` | `5.8.4` | `0BSD` | `0BSD` | `4ce24038fd4221e0d13bc1a2de7a4db56e90b92b3bf75321f6c14be73f65de4b` | `phase-h-codecs.json` | https://github.com/tukaani-project/xz |
| `zlib` | `1.4` | `Zlib` | `Zlib` | `02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584` | `phase-h-codecs.json` | https://github.com/madler/zlib |
| `zstd` | `1.5.7` | `BSD-3-Clause OR GPL-2.0-only` | `BSD-3-Clause` | `eb33e51f49a15e023950cd7825ca74a4a2b43db8354825ac24fc1b7ee09e6fa3` | `phase-h-codecs.json` | https://github.com/meta/zstd |
