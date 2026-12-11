# A minimal project that adds pp-cpp-crypto the documented way (docs/BUILD.md), after its own googletest, as a project
# outside pp would (pp-specs cpp-source-layout CS019). CI configures and builds it without this repository's tests,
# and configures it again with them on, which then take the consumer's googletest.
#
#   cmake -S cmake/consumers/basic -B build-consumer [-DPP_CPP_CRYPTO_DIR=<checkout>]

cmake_minimum_required(VERSION 3.24)
project(pp_crypto_consumer LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# The consumer's own googletest, made available before pp-cpp-crypto.
include(FetchContent)
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
FetchContent_Declare(googletest GIT_REPOSITORY https://github.com/google/googletest.git GIT_TAG v1.14.0)
FetchContent_MakeAvailable(googletest)
get_target_property(_consumer_gtest_dir gtest SOURCE_DIR)

get_filename_component(_default_dir "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
set(PP_CPP_CRYPTO_DIR "${_default_dir}" CACHE PATH "The pp-cpp-crypto checkout to add")
add_subdirectory("${PP_CPP_CRYPTO_DIR}" pp-cpp-crypto)

if(TARGET pp_crypto_test AND NOT PP_CRYPTO_BUILD_TESTS)
  message(FATAL_ERROR "pp-cpp-crypto added its tests inside another project's build")
endif()
if(TARGET pp_common_test)
  message(FATAL_ERROR "pp-cpp-crypto's pp-cpp-common added its tests inside another project's build")
endif()
get_target_property(_gtest_dir gtest SOURCE_DIR)
if(NOT _gtest_dir STREQUAL _consumer_gtest_dir)
  message(FATAL_ERROR "pp-cpp-crypto replaced the consumer's googletest")
endif()

add_executable(pp_crypto_consumer main.cpp)
target_link_libraries(pp_crypto_consumer PRIVATE pp::crypto)
