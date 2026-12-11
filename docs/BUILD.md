# Building pp-cpp-crypto

## On its own

```bash
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

As the top-level project it builds its tests (`PP_CRYPTO_BUILD_TESTS`, on by default there).

## Inside another project

Add the repository's root at a release tag, with `pp_pin` and `pp_pin_make_available` (pp-cpp-common's
`cmake/PpFetchPin.cmake`), `FetchContent` or `add_subdirectory`:

```cmake
include(FetchContent)
FetchContent_Declare(pp_cpp_crypto
  GIT_REPOSITORY https://github.com/people-post/pp-cpp-crypto.git
  GIT_TAG v2.1.0)
FetchContent_MakeAvailable(pp_cpp_crypto)
target_link_libraries(your_target PRIVATE pp::crypto)
```

What it needs and what it reads:

- **CMake** 3.24 or newer.
- **Languages:** C and C++ (`project()` must enable both). **C++20**, required of its own target only. On Windows x64,
  BoringSSL's assembly needs NASM (found as `ASM_NASM`); without it BoringSSL builds without assembly, with a warning.
- **Windows:** `pp::crypto` carries `NOMINMAX`. It does not choose the MSVC runtime library.
- **Pins:** pp-cpp-common (always) and, with the tests, pp-cpp-third-party and pp-specs, from
  [`cmake/PpPins.cmake`](../cmake/PpPins.cmake). A build that pinned them first keeps its own tags (a newer pin here
  than the one used prints a warning); a `pp_common` target already in the build is used as it is.
- **Options:** `PP_CRYPTO_BUILD_TESTS` (default: on only as the top-level project); the pins' `-D<PREFIX>_GIT_TAG`,
  `-D<PREFIX>_SOURCE_DIR` and `-DPP_SIBLINGS_DIR`. With the tests on, a googletest the build already has
  (`GTest::gtest`) is used as it is.
- **Its own libraries:** libsodium, ML-KEM, ML-DSA and BoringSSL are this repository's (built the way it needs them).
  A target of the same name from another copy (`sodium`, `mlkem_native`, `mldsa_native`, BoringSSL's `crypto` and
  `ssl`) stops the configure. BoringSSL claims no `OpenSSL::` name; a consumer that wants BoringSSL under that name
  aliases it itself (`PP_CRYPTO_BORINGSSL_INCLUDE_DIR` has its headers).
- It sets no cache value of anyone else's and no directory-wide definitions.

CI's `consumer` job configures and builds [`cmake/consumers/basic`](../cmake/consumers/basic/CMakeLists.txt), a project
that defines its own googletest first and then adds this repository this way, and configures it again with the tests
on.
