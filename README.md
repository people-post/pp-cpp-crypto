# pp-cpp-crypto

Shared C++ crypto for People Post apps (`namespace pp::crypto`, since `v2.0.0`; CS002).

## Contents

- Vendored **libsodium** (CMake target `sodium`), built with its SIMD implementations (picked by the CPU at run time)
- Vendored lean **BoringSSL** (CMake targets `crypto` / `ssl`, headers in `PP_CRYPTO_BORINGSSL_INCLUDE_DIR`): the AEAD
  engine, and TLS for consumers that want it. Windows x86 builds need NASM for its assembly
- Lean **mlkem-native** (ML-KEM-768) and **mldsa-native** (ML-DSA-65) — CMake targets `mlkem_native` / `mldsa_native`
- Thin C++ wrappers: `pp::crypto::MlDsa`, `pp::crypto::MlKem`, `pp::crypto::XChaCha20Poly1305` (AEAD over BoringSSL, libsodium-compatible bytes; `SealInto` / `OpenInto` for
  allocation-free packets), `pp::crypto::EnsureSodiumInit`, hex / base64 /
  base64url helpers, `pp::crypto::Blake2b256`
- `pp::crypto::HmacSha256`: HMAC-SHA256 under one key with its pads hashed once (BoringSSL; libsodium-compatible tags)
- `pp::crypto::HkdfSha256`: HKDF-SHA256 (RFC 5869) into a buffer the caller owns (BoringSSL; libsodium's bytes)
- `pp::crypto::SecretBytes` / `SecretArray<N>`: secret bytes that are wiped when destroyed, assigned or moved
  from, have no unset or default value, and have one way out (`View()`) and one way to copy; plus `WipeBytes` /
  `WipeWhole` (`docs/SECRETS.md`)
- `pp::crypto::Sha256`: SHA-256 fed in pieces, over BoringSSL (the CPU's SHA extensions where it has them; libsodium's digests, several times faster)
- `pp::crypto::ReplayWindow`: replay protection for out-of-order sequence numbers
- `pp::crypto::PeerIdFromMlDsaPublicKey`: the mesh PeerId of an ML-DSA-65 key (byte layout and golden vectors in `crypto/PeerId.h`)
- `crypto/AlgId.h`: the algorithm registry (ids per kind: signature `ml-dsa-65` 1, KEM `ml-kem-768` 1, AEAD
  `xchacha20-poly1305` 1, hash `blake2b-256` 1 / `sha2-256` 2, KDF `hkdf-sha256` 1; 0 is invalid) with each id's sizes, and
  typed blobs (`u8 id ‖ body`: `EncodeTypedBlob` / `DecodeTypedBlob`; a nonzero unknown id — "update needed" — told
  apart from a malformed blob: empty, id 0, or a known id with the wrong size)

## Frozen vectors

In [pp-specs](https://github.com/people-post/pp-specs/blob/main/vectors/README.md), which every implementation reads at a pinned tag: the tests fetch them
([`cmake/PpSpecs.cmake`](cmake/PpSpecs.cmake); `-DPP_SPECS_SOURCE_DIR=<checkout>` for a local one). A new case is written
by the test here (`PP_WRITE_<NAME>_VECTORS=<path>`), added to pp-specs by pull request, and the pin moved.

- `alg_id_vectors.json`: the registry and typed blobs of every kind (accepted, unknown nonzero id,
  malformed including id 0), read by every other implementation of the registry. Deterministic: the test rebuilds it and compares; `PP_WRITE_ALG_ID_VECTORS=<path>`
  writes it (a new id only — ids never change).
- `seeded_keygen_vectors.json`: seeded ML-DSA-65 / ML-KEM-768 keygen goldens (key hashes and PeerIds from
  fixed seeds, a frozen signature that must verify, a frozen ciphertext that must decapsulate). They guard identity
  recovery across library updates; a key row never changes. `PP_WRITE_SEEDED_KEYGEN_VECTORS=<path>` writes a fresh
  file (new signature and ciphertext, the same keys) for a new row.

Public headers live under `include/crypto/`.

Product wire formats (e.g. `account:` IDs, `key_init` base64) stay in consuming apps.

## Build

```bash
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

As the top-level project it builds its tests (`PP_CRYPTO_BUILD_TESTS`). It builds against pp-cpp-common, and its
tests against pp-cpp-third-party's googletest and pp-specs' vectors, each at the pin in
[`cmake/PpPins.cmake`](cmake/PpPins.cmake) (`-D<PREFIX>_SOURCE_DIR=<checkout>` or `-DPP_SIBLINGS_DIR=..` for local
ones). [`cmake/PpFetchPin.cmake`](cmake/PpFetchPin.cmake) is pp-cpp-common's file, checked in CI.

CI builds and tests on Ubuntu 24.04, Windows 2022 and macOS, and builds a consumer
([`cmake/consumers/basic`](cmake/consumers/basic/CMakeLists.txt)).

## Consume

Add the repository's root at a release tag cut from `main`, and link `pp::crypto` (the C libraries' targets `sodium`,
`mldsa_native` and `mlkem_native` are there too). [docs/BUILD.md](docs/BUILD.md#inside-another-project) has the
snippet and what a consumer needs; inside another project its tests stay off.

Release flow: land on `main` (the only branch; there is no `develop`) → tag `vX.Y.Z` on `main`. A release bumps the
version as the last commit of the feature PR (`release: vX.Y.Z` or `chore: vX.Y.Z`), not in a separate PR; the merge
commit is tagged `vX.Y.Z` once every check of the PR has passed.

## Re-import vendors

```bash
./scripts/vendor_import.sh
```

[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) lists what is vendored, with each component's licence and what pp
changed; a re-import that moves a version updates `third_party/UPSTREAM.json` and the notices in the same PR, and
`scripts/check_third_party_notices.py` (pp-cpp-common's canonical check) fails until they agree (pp-specs
cpp-source-layout CS023).

## Formatting

Every first-party C/C++ source is formatted with [`.clang-format`](.clang-format) by exactly clang-format 23.1.5 (`pip install clang-format==23.1.5`; other versions format differently). Run `./scripts/check_format.sh --fix` before committing; CI fails on an unformatted file. Vendored code is left as it came.
