# Third-party licences

Generated with `cargo deny list` (every crate in Cargo.lock, all targets and features), 2026-12-06.
All permissive. r-efi offers LGPL-2.1-or-later only as one option next to MIT and Apache-2.0;
webpki-root-certs is Mozilla's root certificate list under CDLA-Permissive-2.0.
`cargo deny check licenses` enforces the allow-list in deny.toml.

```
Apache-2.0 (234):
  aes@0.8.4, alloy-consensus@2.5.0, alloy-consensus-any@2.5.0, alloy-dyn-abi@1.7.3, alloy-eip2124@0.2.0,
  alloy-eip2930@0.2.4, alloy-eip7702@0.6.4, alloy-eip7928@0.4.13, alloy-eip8141@0.1.1, alloy-eips@2.5.0,
  alloy-json-abi@1.7.3, alloy-json-rpc@2.6.1, alloy-network@2.5.0, alloy-network-primitives@2.5.0, alloy-
  primitives@1.7.3, alloy-rlp@0.3.17, alloy-rlp-derive@0.3.17, alloy-rpc-types-any@2.5.0, alloy-rpc-types-
  eth@2.5.0, alloy-serde@2.6.1, alloy-signer@2.5.0, alloy-signer-ledger@2.5.0, alloy-signer-local@2.5.0,
  alloy-sol-macro@1.7.3, alloy-sol-macro-expander@1.7.3, alloy-sol-macro-input@1.7.3, alloy-sol-type-
  parser@1.7.3, alloy-sol-types@1.7.3, alloy-trie@0.9.9, alloy-tx-macros@2.6.1, arrayvec@0.7.8, async-
  trait@0.1.92, atomic-waker@1.1.2, auto_impl@1.4.0, autocfg@1.5.1, aws-lc-rs@1.19.0, aws-lc-sys@0.47.0,
  base16ct@0.2.0, base64@0.23.1, bitflags@1.3.2, bitflags@2.13.2, block-buffer@0.10.4, block-buffer@0.12.1,
  bumpalo@3.20.4, cc@1.12.0, cfg-if@1.0.5, chacha20@0.10.2, cipher@0.4.4, cmake@0.1.58, coins-ledger@0.13.3,
  const-hex@1.20.0, const-oid@0.10.3, const-oid@0.9.6, core-foundation@0.10.1, core-foundation-sys@0.8.7,
  cpufeatures@0.2.17, cpufeatures@0.3.1, crc@3.4.0, crc-catalog@2.5.0, crypto-bigint@0.5.5, crypto-
  common@0.1.7, crypto-common@0.2.2, ctr@0.9.2, curve25519-dalek-derive@0.1.1, der@0.7.10, digest@0.10.7,
  digest@0.11.3, displaydoc@0.2.7, dunce@1.0.5, dyn-clone@1.0.20, ecdsa@0.16.9, ed25519@2.2.3,
  either@1.19.0, elliptic-curve@0.13.8, equivalent@1.0.3, errno@0.3.15, eth-keystore@0.5.0, ff@0.13.1, fiat-
  crypto@0.2.9, find-msvc-tools@0.1.16, form_urlencoded@1.2.3, futures@0.3.34, futures-channel@0.3.34,
  futures-core@0.3.34, futures-executor@0.3.34, futures-io@0.3.34, futures-macro@0.3.34, futures-
  sink@0.3.34, futures-task@0.3.34, futures-util@0.3.34, futures-utils-wasm@0.1.0, getrandom@0.2.17,
  getrandom@0.4.3, group@0.13.0, hashbrown@0.17.2, heck@0.5.0, hex@0.4.3, hmac@0.12.1, http@1.5.0,
  httparse@1.10.1, httpdate@1.0.3, hybrid-array@0.4.15, hyper-rustls@0.27.10, ident_case@1.0.1, idna@1.1.0,
  idna_adapter@1.2.2, indexmap@2.14.2, inout@0.1.4, ipnet@2.12.2, itertools@0.14.0, itoa@1.0.19, jni@0.22.4,
  jni-macros@0.22.4, jni-sys@0.4.1, jni-sys-macros@0.4.1, jobserver@0.1.35, js-sys@0.3.107, k256@0.13.4,
  keccak@0.1.6, keccak@0.2.2, libc@0.2.191, log@0.4.35, macro-string@0.2.0, mime@0.3.18, nybbles@0.4.9,
  once_cell@1.21.4, openssl-probe@0.2.2, paste@1.0.15, pastey@0.2.3, pbkdf2@0.11.0, percent-encoding@2.3.2,
  pin-project-lite@0.2.18, pin-utils@0.1.1, pkcs8@0.10.2, pkg-config@0.3.34, portable-atomic@1.15.0,
  portable-atomic-util@0.2.8, ppv-lite86@0.2.21, proc-macro-error-attr3@3.0.1, proc-macro-error3@3.0.1,
  proc-macro2@1.0.107, quote@1.0.47, r-efi@6.0.0, rand@0.10.4, rand@0.8.8, rand_chacha@0.3.1,
  rand_core@0.10.1, rand_core@0.6.4, ref-cast@1.0.27, ref-cast-impl@1.0.27, reqwest@0.13.5, rfc6979@0.4.0,
  rmcp@3.12.0, rpassword@7.5.5, rtoolbox@0.0.6, rustc_version@0.4.1, rustls@0.23.46, rustls-native-
  certs@0.8.5, rustls-pki-types@1.16.0, rustls-platform-verifier@0.7.1, rustls-platform-verifier-
  android@0.2.0, rustversion@1.0.23, ryu@1.0.23, salsa20@0.10.2, scrypt@0.10.0, sec1@0.7.3, security-
  framework@3.7.0, security-framework-sys@2.17.0, semver@1.0.28, serde@1.0.229, serde_core@1.0.229,
  serde_derive@1.0.229, serde_derive_internals@0.30.0, serde_json@1.0.154, serde_path_to_error@0.1.20,
  serde_spanned@1.1.3, serde_urlencoded@0.7.1, serde_with@3.25.0, serde_with_macros@3.25.0, serdect@0.2.0,
  sha2@0.10.9, sha2@0.11.2, sha3@0.10.9, sha3@0.11.0, shlex@2.0.1, signal-hook-registry@1.4.8,
  signature@2.2.0, simd_cesu8@1.2.0, simdutf8@0.1.5, smallvec@1.16.6, socket2@0.6.5, spki@0.7.3, sse-
  stream@0.2.6, stable_deref_trait@1.2.1, syn@2.0.119, syn@3.0.10, syn-solidity@1.7.3, sync_wrapper@1.0.2,
  thiserror@1.0.69, thiserror@2.0.21, thiserror-impl@1.0.69, thiserror-impl@2.0.21, tinyvec@1.13.3, tokio-
  rustls@0.26.6, toml@0.9.12+spec-1.1.0, toml_datetime@0.7.5+spec-1.1.0, toml_parser@1.1.7+spec-1.1.0,
  toml_writer@1.2.0+spec-1.1.0, typenum@1.20.1, unicode-general-category@1.1.0, unicode-ident@1.0.27,
  unicode-normalization@0.1.26, unicode-segmentation@1.13.3, unicode-xid@0.2.6, url@2.5.9, utf8_iter@1.1.0,
  utf_types@1.0.0, uuid@0.8.2, uuid@1.29.3, uvsign@0.2.3, vcpkg@0.2.15, version_check@0.9.5,
  wasi@0.11.1+wasi-snapshot-preview1, wasm-bindgen@0.2.130, wasm-bindgen-futures@0.4.80, wasm-bindgen-
  macro@0.2.130, wasm-bindgen-macro-support@0.2.130, wasm-bindgen-shared@0.2.130, wasm-streams@0.5.0, web-
  sys@0.3.107, windows-link@0.2.1, windows-sys@0.61.2, zerocopy@0.8.66, zeroize@1.9.2
Apache-2.0 WITH LLVM-exception (1):
  wasi@0.11.1+wasi-snapshot-preview1
BSD-1-Clause (1):
  fiat-crypto@0.2.9
BSD-2-Clause (1):
  zerocopy@0.8.66
BSD-3-Clause (5):
  aws-lc-sys@0.47.0, curve25519-dalek@4.1.3, ed25519-dalek@2.2.0, matchit@0.8.4, subtle@2.6.1
BSL-1.0 (1):
  ryu@1.0.23
CC0-1.0 (1):
  dunce@1.0.5
CDLA-Permissive-2.0 (1):
  webpki-root-certs@1.0.12
ISC (7):
  aws-lc-rs@1.19.0, aws-lc-sys@0.47.0, hyper-rustls@0.27.10, rustls@0.23.46, rustls-native-certs@0.8.5,
  rustls-webpki@0.103.17, untrusted@0.9.0
LGPL-2.1-or-later (1):
  r-efi@6.0.0
MIT (282):
  aes@0.8.4, alloy-consensus@2.5.0, alloy-consensus-any@2.5.0, alloy-dyn-abi@1.7.3, alloy-eip2124@0.2.0,
  alloy-eip2930@0.2.4, alloy-eip7702@0.6.4, alloy-eip7928@0.4.13, alloy-eip8141@0.1.1, alloy-eips@2.5.0,
  alloy-json-abi@1.7.3, alloy-json-rpc@2.6.1, alloy-network@2.5.0, alloy-network-primitives@2.5.0, alloy-
  primitives@1.7.3, alloy-rlp@0.3.17, alloy-rlp-derive@0.3.17, alloy-rpc-types-any@2.5.0, alloy-rpc-types-
  eth@2.5.0, alloy-serde@2.6.1, alloy-signer@2.5.0, alloy-signer-ledger@2.5.0, alloy-signer-local@2.5.0,
  alloy-sol-macro@1.7.3, alloy-sol-macro-expander@1.7.3, alloy-sol-macro-input@1.7.3, alloy-sol-type-
  parser@1.7.3, alloy-sol-types@1.7.3, alloy-trie@0.9.9, alloy-tx-macros@2.6.1, arrayvec@0.7.8, async-
  trait@0.1.92, atomic-waker@1.1.2, auto_impl@1.4.0, autocfg@1.5.1, aws-lc-sys@0.47.0, axum@0.8.9, axum-
  core@0.5.6, base16ct@0.2.0, base64@0.23.1, bitflags@1.3.2, bitflags@2.13.2, block-buffer@0.10.4, block-
  buffer@0.12.1, bumpalo@3.20.4, byteorder@1.5.0, bytes@1.12.2, cc@1.12.0, cfg-if@1.0.5, chacha20@0.10.2,
  cipher@0.4.4, cmake@0.1.58, coins-ledger@0.13.3, combine@4.6.9, const-hex@1.20.0, const-oid@0.10.3, const-
  oid@0.9.6, convert_case@0.10.0, core-foundation@0.10.1, core-foundation-sys@0.8.7, cpufeatures@0.2.17,
  cpufeatures@0.3.1, crc@3.4.0, crc-catalog@2.5.0, crypto-bigint@0.5.5, crypto-common@0.1.7, crypto-
  common@0.2.2, ctr@0.9.2, curve25519-dalek-derive@0.1.1, darling@0.23.0, darling@0.24.1,
  darling_core@0.23.0, darling_core@0.24.1, darling_macro@0.23.0, darling_macro@0.24.1, der@0.7.10,
  derive_more@2.1.1, derive_more-impl@2.1.1, digest@0.10.7, digest@0.11.3, displaydoc@0.2.7, dyn-
  clone@1.0.20, ecdsa@0.16.9, ed25519@2.2.3, either@1.19.0, elliptic-curve@0.13.8, equivalent@1.0.3,
  errno@0.3.15, ff@0.13.1, fiat-crypto@0.2.9, find-msvc-tools@0.1.16, form_urlencoded@1.2.3, fs_extra@1.3.0,
  futures@0.3.34, futures-channel@0.3.34, futures-core@0.3.34, futures-executor@0.3.34, futures-io@0.3.34,
  futures-macro@0.3.34, futures-sink@0.3.34, futures-task@0.3.34, futures-util@0.3.34, futures-utils-
  wasm@0.1.0, generic-array@0.14.7, getrandom@0.2.17, getrandom@0.4.3, group@0.13.0, hashbrown@0.17.2,
  heck@0.5.0, hex@0.4.3, hidapi-rusb@1.3.3, hmac@0.12.1, http@1.5.0, http-body@1.1.0, http-body-util@0.1.5,
  httparse@1.10.1, httpdate@1.0.3, hybrid-array@0.4.15, hyper@1.13.0, hyper-rustls@0.27.10, hyper-
  util@0.1.21, ident_case@1.0.1, idna@1.1.0, idna_adapter@1.2.2, indexmap@2.14.2, inout@0.1.4, ipnet@2.12.2,
  itertools@0.14.0, itoa@1.0.19, jiff@1.0.3, jiff-core@1.0.2, jni@0.22.4, jni-macros@0.22.4, jni-sys@0.4.1,
  jni-sys-macros@0.4.1, jobserver@0.1.35, js-sys@0.3.107, k256@0.13.4, keccak@0.1.6, keccak@0.2.2,
  libc@0.2.191, libusb1-sys@0.7.0, log@0.4.35, macro-string@0.2.0, matchit@0.8.4, memchr@2.8.3,
  memoffset@0.7.1, mime@0.3.18, mio@1.2.5, nix@0.26.4, nybbles@0.4.9, once_cell@1.21.4, openssl-probe@0.2.2,
  paste@1.0.15, pastey@0.2.3, pbkdf2@0.11.0, percent-encoding@2.3.2, pin-project-lite@0.2.18, pin-
  utils@0.1.1, pkcs8@0.10.2, pkg-config@0.3.34, portable-atomic@1.15.0, portable-atomic-util@0.2.8, ppv-
  lite86@0.2.21, proc-macro-error-attr3@3.0.1, proc-macro-error3@3.0.1, proc-macro2@1.0.107, quote@1.0.47,
  r-efi@6.0.0, rand@0.10.4, rand@0.8.8, rand_chacha@0.3.1, rand_core@0.10.1, rand_core@0.6.4, ref-
  cast@1.0.27, ref-cast-impl@1.0.27, reqwest@0.13.5, rfc6979@0.4.0, ruint@1.21.1, ruint-macro@1.2.1,
  rusb@0.9.4, rustc_version@0.4.1, rustls@0.23.46, rustls-native-certs@0.8.5, rustls-pki-types@1.16.0,
  rustls-platform-verifier@0.7.1, rustls-platform-verifier-android@0.2.0, rustversion@1.0.23,
  salsa20@0.10.2, same-file@1.0.6, schannel@0.1.30, schemars@1.2.3, schemars_derive@1.2.3, scrypt@0.10.0,
  sec1@0.7.3, security-framework@3.7.0, security-framework-sys@2.17.0, semver@1.0.28, serde@1.0.229,
  serde_core@1.0.229, serde_derive@1.0.229, serde_derive_internals@0.30.0, serde_json@1.0.154,
  serde_path_to_error@0.1.20, serde_spanned@1.1.3, serde_urlencoded@0.7.1, serde_with@3.25.0,
  serde_with_macros@3.25.0, serdect@0.2.0, sha2@0.10.9, sha2@0.11.2, sha3@0.10.9, sha3@0.11.0, shlex@2.0.1,
  signal-hook-registry@1.4.8, signature@2.2.0, simd_cesu8@1.2.0, simdutf8@0.1.5, slab@0.4.12,
  smallvec@1.16.6, socket2@0.6.5, spki@0.7.3, sse-stream@0.2.6, stable_deref_trait@1.2.1, strsim@0.11.1,
  syn@2.0.119, syn@3.0.10, syn-solidity@1.7.3, synstructure@0.14.0, thiserror@1.0.69, thiserror@2.0.21,
  thiserror-impl@1.0.69, thiserror-impl@2.0.21, tinyvec@1.13.3, tokio@1.54.1, tokio-macros@2.7.2, tokio-
  rustls@0.26.6, tokio-stream@0.1.19, tokio-util@0.7.20, toml@0.9.12+spec-1.1.0,
  toml_datetime@0.7.5+spec-1.1.0, toml_parser@1.1.7+spec-1.1.0, toml_writer@1.2.0+spec-1.1.0, tower@0.5.3,
  tower-http@0.6.11, tower-layer@0.3.3, tower-service@0.3.3, tracing@0.1.44, tracing-attributes@0.1.31,
  tracing-core@0.1.36, try-lock@0.2.5, typenum@1.20.1, unicode-ident@1.0.27, unicode-normalization@0.1.26,
  unicode-segmentation@1.13.3, unicode-xid@0.2.6, url@2.5.9, utf8_iter@1.1.0, utf_types@1.0.0, uuid@0.8.2,
  uuid@1.29.3, uvsign@0.2.3, vcpkg@0.2.15, version_check@0.9.5, walkdir@2.5.1, want@0.3.2, wasi@0.11.1+wasi-
  snapshot-preview1, wasm-bindgen@0.2.130, wasm-bindgen-futures@0.4.80, wasm-bindgen-macro@0.2.130, wasm-
  bindgen-macro-support@0.2.130, wasm-bindgen-shared@0.2.130, wasm-streams@0.5.0, web-sys@0.3.107, winapi-
  util@0.1.11, windows-link@0.2.1, windows-sys@0.61.2, winnow@0.7.15, winnow@1.0.5, zerocopy@0.8.66,
  zeroize@1.9.2, zmij@1.0.23
MIT-0 (2):
  aws-lc-sys@0.47.0, dunce@1.0.5
Unicode-3.0 (20):
  icu_collections@2.4.0, icu_locale_core@2.4.0, icu_normalizer@2.4.0, icu_normalizer_data@2.4.0,
  icu_properties@2.4.0, icu_properties_data@2.4.0, icu_provider@2.4.0, litemap@0.8.3, potential_utf@0.1.6,
  tinystr@0.8.5, unicode-ident@1.0.27, unicode-normalization@0.1.26, writeable@0.6.4, yoke@0.8.4, yoke-
  derive@0.8.4, zerofrom@0.1.8, zerofrom-derive@0.1.8, zerotrie@0.2.5, zerovec@0.11.9, zerovec-derive@0.11.7
Unlicense (7):
  byteorder@1.5.0, jiff@1.0.3, jiff-core@1.0.2, memchr@2.8.3, same-file@1.0.6, walkdir@2.5.1, winapi-
  util@0.1.11
Zlib (2):
  foldhash@0.2.0, tinyvec@1.13.3
```
