cmake_minimum_required(VERSION 3.24)
project(pp-cpp-crypto VERSION 2.3.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Tests are this repository's own CI's: on as the top-level project, off inside another project's build (pp-specs
# cpp-source-layout CS014).
option(PP_CRYPTO_BUILD_TESTS "Build pp-cpp-crypto unit tests" ${PROJECT_IS_TOP_LEVEL})

set(PP_CRYPTO_THIRD_PARTY_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party")

# The repositories it builds against, at their pins. By path: a consumer's own PpPins on the module path is not this one.
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/PpPins.cmake")

# The vendored libraries' own options are plain variables here, which their option() and set(CACHE) honour.
set(CMAKE_POLICY_DEFAULT_CMP0077 NEW)
set(CMAKE_POLICY_DEFAULT_CMP0126 NEW)

# --- Vendored natives: this repository's own (CS020), added once ---
# libsodium, ML-KEM, ML-DSA and BoringSSL are part of this library's job and built the way it needs them, so a target
# of the same name from another copy is refused rather than used (CS015): it may be another version, or another build
# (BoringSSL, not OpenSSL). A second add of this tree (the same sources) reuses the targets.
function(pp_crypto_own_target target dir out)
  set(${out} FALSE PARENT_SCOPE)
  if(TARGET ${target})
    get_target_property(_src ${target} SOURCE_DIR)
    cmake_path(IS_PREFIX dir "${_src}" NORMALIZE _ours)
    if(NOT _ours)
      message(FATAL_ERROR "pp-cpp-crypto: the build already has a target '${target}' (from ${_src}), not this "
                          "repository's ${dir}. pp-cpp-crypto builds its own; remove the other copy, or add "
                          "pp-cpp-crypto in its place.")
    endif()
    set(${out} TRUE PARENT_SCOPE)
  endif()
endfunction()

pp_crypto_own_target(sodium "${PP_CRYPTO_THIRD_PARTY_DIR}/libsodium" _have)
if(NOT _have)
  set(SODIUM_MINIMAL OFF)
  add_subdirectory("${PP_CRYPTO_THIRD_PARTY_DIR}/libsodium"
                   "${CMAKE_CURRENT_BINARY_DIR}/third_party/libsodium" EXCLUDE_FROM_ALL)
endif()

pp_crypto_own_target(mlkem_native "${PP_CRYPTO_THIRD_PARTY_DIR}/mlkem-native" _have)
if(NOT _have)
  add_subdirectory("${PP_CRYPTO_THIRD_PARTY_DIR}/mlkem-native"
                   "${CMAKE_CURRENT_BINARY_DIR}/third_party/mlkem-native" EXCLUDE_FROM_ALL)
endif()

pp_crypto_own_target(mldsa_native "${PP_CRYPTO_THIRD_PARTY_DIR}/mldsa-native" _have)
if(NOT _have)
  add_subdirectory("${PP_CRYPTO_THIRD_PARTY_DIR}/mldsa-native"
                   "${CMAKE_CURRENT_BINARY_DIR}/third_party/mldsa-native" EXCLUDE_FROM_ALL)
endif()

# BoringSSL: the AEAD engine (see third_party/boringssl/README.pp-cpp-crypto.md) and TLS for consumers. The
# vendored tree carries no tests, so it is configured with BUILD_TESTING off; the function scope keeps that and the
# other settings out of the consumer's cache.
function(pp_crypto_add_boringssl)
  set(BUILD_TESTING OFF)
  set(BUILD_SHARED_LIBS OFF)
  # Linked statically into the consumer: none of BoringSSL belongs in its install (and on iOS, where every
  # executable is a bundle, its install rule for the bssl tool fails the configure).
  set(INSTALL_ENABLED 0)
  if(WIN32 AND CMAKE_SYSTEM_PROCESSOR MATCHES "AMD64|x86_64|amd64|x86|i[3-6]86")
    include(CheckLanguage)
    check_language(ASM_NASM)
    if(NOT CMAKE_ASM_NASM_COMPILER)
      message(WARNING "pp-cpp-crypto: NASM not found; BoringSSL builds without assembly (slower AEAD)")
      set(OPENSSL_NO_ASM ON)
    endif()
  endif()
  add_subdirectory("${PP_CRYPTO_THIRD_PARTY_DIR}/boringssl"
                   "${CMAKE_CURRENT_BINARY_DIR}/third_party/boringssl" EXCLUDE_FROM_ALL)
  # For a consumer's find_package(OpenSSL) shim (curl wants a header directory, not a target).
  set(PP_CRYPTO_BORINGSSL_INCLUDE_DIR "${PP_CRYPTO_THIRD_PARTY_DIR}/boringssl/include"
      CACHE INTERNAL "BoringSSL public headers (targets crypto / ssl)")
endfunction()

pp_crypto_own_target(crypto "${PP_CRYPTO_THIRD_PARTY_DIR}/boringssl" _have)
if(NOT _have)
  pp_crypto_add_boringssl()
endif()

# --- pp_common (Error / Roe), at its pin ---

if(NOT TARGET pp_common)
  pp_pin_make_available(pp-cpp-common)
endif()

if(NOT TARGET pp_common)
  message(FATAL_ERROR "pp-cpp-crypto requires target pp_common")
endif()

# --- C++ wrappers ---

add_library(pp_crypto STATIC
  src/AlgId.cpp
  src/Aead.cpp
  src/Hkdf.cpp
  src/Hmac.cpp
  src/SodiumUtil.cpp
  src/MlDsa.cpp
  src/MlKem.cpp
  src/PeerId.cpp
  src/ReplayWindow.cpp
  src/Secret.cpp
  src/Sha256.cpp
)
add_library(pp::crypto ALIAS pp_crypto)

target_include_directories(pp_crypto PUBLIC
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:include>
)

target_link_libraries(pp_crypto PUBLIC
  pp_common
  sodium
  mldsa_native
  mlkem_native
)
target_link_libraries(pp_crypto PRIVATE crypto)

if(MSVC)
  target_compile_definitions(pp_crypto PUBLIC NOMINMAX)
endif()

# FetchContent consumers link the build-tree targets. Skip install(EXPORT):
# sodium / mldsa_native / mlkem_native / crypto are EXCLUDE_FROM_ALL vendored deps.

if(PP_CRYPTO_BUILD_TESTS)
  enable_testing()
  # googletest is pp-cpp-third-party's (CS020); a build that already has one keeps it.
  if(NOT TARGET GTest::gtest)
    pp_pin_make_available(pp-cpp-third-party)
  endif()
  include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/PpSpecs.cmake")

  add_executable(pp_crypto_test
    tests/aead_test.cpp
    tests/alg_id_test.cpp
    tests/alg_id_vectors_test.cpp
    tests/hkdf_test.cpp
    tests/hmac_test.cpp
    tests/ml_dsa_test.cpp
    tests/ml_kem_test.cpp
    tests/peer_id_test.cpp
    tests/replay_window_test.cpp
    tests/secret_test.cpp
    tests/secret_wipe_test.cpp
    tests/seeded_keygen_test.cpp
    tests/sha256_test.cpp
    tests/sodium_util_test.cpp)
  # Frozen vector files, in pp-specs; PP_WRITE_ALG_ID_VECTORS / PP_WRITE_SEEDED_KEYGEN_VECTORS=<path> write fresh ones,
  # for a pp-specs pull request.
  target_compile_definitions(pp_crypto_test PRIVATE
    PP_ALG_ID_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/alg_id_vectors.json"
    PP_SEEDED_KEYGEN_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/seeded_keygen_vectors.json")
  target_link_libraries(pp_crypto_test PRIVATE
    pp_crypto
    GTest::gtest
    GTest::gtest_main)
  include(GoogleTest)
  # PRE_TEST: CMake 4.4 leaves TEST_TARGET out of POST_BUILD discovery, so two test targets in one directory would
  # write the same discovery file.
  gtest_discover_tests(pp_crypto_test DISCOVERY_MODE PRE_TEST)
endif()
