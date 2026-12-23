# Agent guide for pp-cpp-crypto

Read the [common agent guide](https://github.com/people-post/pp-specs/blob/main/agents/COMMON.md) first. This file adds
what is specific to this repository.

## What this repository is

pp's cryptography (`pp::crypto`, headers under `include/crypto/`): vendored libsodium, a lean BoringSSL (the AEAD engine
and TLS), ML-KEM-768 and ML-DSA-65 (mlkem-native, mldsa-native), and thin C++ wrappers over them: the AEAD, HMAC, HKDF,
BLAKE2b, encodings, the replay window, the mesh PeerId of a key, and the algorithm registry (`crypto/AlgId.h`) with its
typed blobs. Secret bytes are held in `SecretBytes` / `SecretArray<N>` (`crypto/Secret.h`, `docs/SECRETS.md`). Product
wire formats (account ids, key exchange messages) are not here; they live with the products that define them.

## What it builds on

pp-cpp-common (`Error` / `Roe`). Its tests use pp-cpp-third-party's googletest and pp-specs' frozen vectors. All three
are pinned in `cmake/PpPins.cmake`; `cmake/PpFetchPin.cmake` is pp-cpp-common's copy.

## Docs

- [README.md](README.md): what each part is, the frozen vectors, re-importing the vendored libraries, the release flow.
- [docs/BUILD.md](docs/BUILD.md): building alone and inside another project, and what a consumer must not replace.
- `third_party/UPSTREAM.json`: the upstream versions; `README.pp-cpp-crypto.md` in BoringSSL, mlkem-native and
  mldsa-native: what was trimmed.

## Build, test and checks

```bash
cmake -S . -B build && cmake --build build && ctest --test-dir build --output-on-failure
./scripts/check_format.sh                  # clang-format 23.1.5; --fix to format
python3 scripts/check_third_party_notices.py   # THIRD_PARTY_NOTICES.md in step with third_party/UPSTREAM.json
./scripts/check_common_cmake_copies.sh     # PpFetchPin.cmake matches pp-cpp-common at its pin
```

CI builds and tests on Linux, Windows and macOS, and builds `cmake/consumers/basic` (another project that adds this
one).

## Rules here

- **Keys and signatures are frozen.** `seeded_keygen_vectors.json` guards identity recovery: a key row never changes.
  Algorithm ids never change; a new algorithm is a new id. New vector cases are written by the tests
  (`PP_WRITE_<NAME>_VECTORS`, README) and brought to pp-specs first.
- **The vendored libraries are this repository's.** A consumer's copy of `sodium`, `mlkem_native`, `mldsa_native`,
  `crypto` or `ssl` stops the configure, and BoringSSL claims no `OpenSSL::` name. Change them only through
  `scripts/vendor_import.sh` and record it in `third_party/UPSTREAM.json`; the vendored code is not formatted.
- **Windows x64:** BoringSSL's assembly needs NASM; without it the build falls back to C with a warning, so CI installs
  it.
- **libsodium's CMake is generated** (`scripts/generate_libsodium_cmake.py`); regenerate it rather than editing it.

## Common tasks

| Task | Where to look |
|------|---------------|
| A new wrapper | `include/crypto/`, `src/`, a test in `tests/` |
| A new algorithm id | `include/crypto/AlgId.h`, then `alg_id_vectors.json` in pp-specs |
| Update a vendored library | `scripts/vendor_import.sh`, `third_party/UPSTREAM.json` |
| Change what a consumer sees | `CMakeLists.txt`, [docs/BUILD.md](docs/BUILD.md), `cmake/consumers/basic` |
| Release | README, "Consume": version bump last, tag the green merge commit |
