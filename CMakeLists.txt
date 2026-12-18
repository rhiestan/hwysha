# Copyright 2026 The hwysha Authors
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.16...3.31)

# The version lives in include/hwysha/version.h so C++ and CMake agree.
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/include/hwysha/version.h"
     _hwysha_version_lines REGEX "#define HWYSHA_VERSION_(MAJOR|MINOR|PATCH) ")
foreach(_line IN LISTS _hwysha_version_lines)
  string(REGEX MATCH "HWYSHA_VERSION_([A-Z]+) ([0-9]+)" _ "${_line}")
  set(_hwysha_${CMAKE_MATCH_1} "${CMAKE_MATCH_2}")
endforeach()

project(hwysha
  VERSION "${_hwysha_MAJOR}.${_hwysha_MINOR}.${_hwysha_PATCH}"
  DESCRIPTION "Portable, fast SHA-2 and SHA-3 built on Google Highway"
  HOMEPAGE_URL "https://github.com/rhiestan/hwysha"
  LANGUAGES CXX)

if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
  set(_hwysha_top_level ON)
else()
  set(_hwysha_top_level OFF)
endif()

# ----------------------------------------------------------------- options
option(HWYSHA_BUILD_TESTS "Build the test suite" ${_hwysha_top_level})
option(HWYSHA_BUILD_TOOLS "Build the hwysum command line tool" ${_hwysha_top_level})
option(HWYSHA_BUILD_BENCHMARKS "Build hwysha_bench (compares with OpenSSL)" ${_hwysha_top_level})
option(HWYSHA_INSTALL "Generate install rules" ${_hwysha_top_level})
option(HWYSHA_SYSTEM_HWY "Use an installed Highway (find_package) instead of the submodule" OFF)
option(HWYSHA_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(HWYSHA_SANITIZE "Build with AddressSanitizer and UBSan (GCC/Clang only)" OFF)
option(HWYSHA_BUILD_FUZZERS "Build the libFuzzer fuzz target (Clang only)" OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

if(NOT DEFINED CMAKE_CXX_STANDARD)
  set(CMAKE_CXX_STANDARD 17)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  set(CMAKE_CXX_EXTENSIONS OFF)
endif()

include(GNUInstallDirs)

# Put all executables and DLLs in one directory so that tests and tools find
# shared libraries on Windows without PATH tweaks.
if(_hwysha_top_level AND NOT CMAKE_RUNTIME_OUTPUT_DIRECTORY)
  set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${PROJECT_BINARY_DIR}/bin)
endif()

# ----------------------------------------------------------------- Highway
if(HWYSHA_SYSTEM_HWY)
  find_package(hwy 1.4 REQUIRED CONFIG)
else()
  set(_hwy_dir "${CMAKE_CURRENT_SOURCE_DIR}/third_party/highway")
  if(NOT EXISTS "${_hwy_dir}/CMakeLists.txt")
    message(FATAL_ERROR
      "Highway submodule missing. Run: git submodule update --init --recursive")
  endif()
  # Defaults for Highway's options; users can still override them in the cache.
  set(HWY_ENABLE_TESTS OFF CACHE BOOL "Enable HWY tests")
  set(HWY_ENABLE_EXAMPLES OFF CACHE BOOL "Build examples")
  set(HWY_ENABLE_CONTRIB OFF CACHE BOOL "Include contrib/")
  set(HWY_ENABLE_INSTALL ${HWYSHA_INSTALL} CACHE BOOL "Install library")
  set(BUILD_TESTING OFF CACHE BOOL "")
  add_subdirectory("${_hwy_dir}" third_party/highway)
  if(NOT TARGET hwy::hwy)
    add_library(hwy::hwy ALIAS hwy)
  endif()
  # Treat Highway's headers as system headers (as they are for an installed,
  # imported hwy::hwy). Highway deliberately uses GNU extensions such as
  # __int128 and `, ##__VA_ARGS__`; our strict -Wpedantic -Werror must only
  # apply to hwysha's own code.
  get_target_property(_hwy_includes hwy INTERFACE_INCLUDE_DIRECTORIES)
  set_property(TARGET hwy APPEND PROPERTY
    INTERFACE_SYSTEM_INCLUDE_DIRECTORIES ${_hwy_includes})
endif()

# ----------------------------------------------------------------- warnings
# Applied to our own targets only, never to third-party code.
function(hwysha_set_warnings target)
  if(MSVC)
    target_compile_options(${target} PRIVATE /W4 /permissive- /Zc:__cplusplus /utf-8)
    if(HWYSHA_WARNINGS_AS_ERRORS)
      target_compile_options(${target} PRIVATE /WX)
    endif()
  else()
    target_compile_options(${target} PRIVATE
      -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion)
    if(HWYSHA_WARNINGS_AS_ERRORS)
      target_compile_options(${target} PRIVATE -Werror)
    endif()
  endif()
  if(HWYSHA_SANITIZE AND NOT MSVC)
    target_compile_options(${target} PRIVATE
      -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    target_link_options(${target} PRIVATE -fsanitize=address,undefined)
  endif()
  if(HWYSHA_BUILD_FUZZERS)
    # Coverage instrumentation that guides libFuzzer, for our code only.
    target_compile_options(${target} PRIVATE -fsanitize=fuzzer-no-link)
  endif()
endfunction()

# ----------------------------------------------------------------- library
add_library(hwysha
  src/cpu_features.cc
  src/dispatch.cc
  src/sha256.cc
  src/sha256_arm.cc   # empty unless compiling for ARM64
  src/sha256_x86.cc   # empty unless compiling for x86-64
  src/sha256_hwy.cc   # compiled once per Highway SIMD target
  src/sha512.cc
  src/sha512_arm.cc   # empty unless compiling for ARM64
  src/sha512_x86.cc   # empty unless compiling for x86-64 with SHA512 support
  src/sha512_hwy.cc   # compiled once per Highway SIMD target
  src/sha3.cc
  src/keccak_arm.cc   # empty unless compiling for ARM64
  src/keccak_hwy.cc   # compiled once per Highway target
  src/sp800_185.cc    # cSHAKE, KMAC, TupleHash
  src/hmac.cc         # helpers of the header-only HMAC and HKDF
)
add_library(hwysha::hwysha ALIAS hwysha)

# keccak_hwy.cc is deliberately scalar code. For AVX-512 targets, Clang's
# SLP vectorizer turns parts of it into vector instructions with many moves
# between general-purpose and vector registers, which measured 2.5x slower
# on AMD Zen 4. Keep it scalar on every target.
if(CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND CMAKE_CXX_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC")
  set_source_files_properties(src/keccak_hwy.cc PROPERTIES
    COMPILE_OPTIONS "/clang:-fno-slp-vectorize")
elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  set_source_files_properties(src/keccak_hwy.cc PROPERTIES
    COMPILE_OPTIONS "-fno-slp-vectorize")
elseif(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
  set_source_files_properties(src/keccak_hwy.cc PROPERTIES
    COMPILE_OPTIONS "-fno-tree-slp-vectorize")
endif()

target_include_directories(hwysha
  PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
  PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_features(hwysha PUBLIC cxx_std_17)
target_link_libraries(hwysha PRIVATE hwy::hwy)
set_target_properties(hwysha PROPERTIES
  CXX_VISIBILITY_PRESET hidden
  VISIBILITY_INLINES_HIDDEN ON
  POSITION_INDEPENDENT_CODE ON
  VERSION ${PROJECT_VERSION}
  SOVERSION ${PROJECT_VERSION_MAJOR})
if(BUILD_SHARED_LIBS)
  target_compile_definitions(hwysha PUBLIC HWYSHA_SHARED PRIVATE HWYSHA_BUILDING)
endif()
hwysha_set_warnings(hwysha)

# ----------------------------------------------------------------- tools
if(HWYSHA_BUILD_TOOLS)
  add_executable(hwysum tools/hwysum.cc)
  target_link_libraries(hwysum PRIVATE hwysha::hwysha)
  if(WIN32)
    # Standard fopen() is fine here; silence MSVC's "use fopen_s" warning.
    target_compile_definitions(hwysum PRIVATE _CRT_SECURE_NO_WARNINGS)
  endif()
  hwysha_set_warnings(hwysum)
endif()

# ----------------------------------------------------------------- benchmark
# hwysha_bench compares against OpenSSL, which it loads at run time: building
# it needs no OpenSSL installation (see bench/hwysha_bench.cc).
if(HWYSHA_BUILD_BENCHMARKS)
  add_executable(hwysha_bench bench/hwysha_bench.cc)
  target_link_libraries(hwysha_bench PRIVATE hwysha::hwysha ${CMAKE_DL_LIBS})
  if(WIN32)
    target_link_libraries(hwysha_bench PRIVATE advapi32)  # RegGetValueA
    target_compile_definitions(hwysha_bench PRIVATE _CRT_SECURE_NO_WARNINGS)
  endif()
  hwysha_set_warnings(hwysha_bench)
endif()

# ----------------------------------------------------------------- fuzzer
# Fuzzers; see docs/testing.md. The differential fuzzer (fuzz/hash_fuzzer.cc)
# compares with OpenSSL as well if its development files are installed.
if(HWYSHA_BUILD_FUZZERS)
  if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "HWYSHA_BUILD_FUZZERS requires Clang (libFuzzer)")
  endif()
  add_executable(hwysha_fuzz fuzz/hash_fuzzer.cc)
  target_link_libraries(hwysha_fuzz PRIVATE hwysha::hwysha hwy::hwy)
  target_link_options(hwysha_fuzz PRIVATE -fsanitize=fuzzer)
  find_package(OpenSSL 1.1.1 COMPONENTS Crypto)
  if(OpenSSL_FOUND)
    target_link_libraries(hwysha_fuzz PRIVATE OpenSSL::Crypto)
    target_compile_definitions(hwysha_fuzz PRIVATE HWYSHA_FUZZ_WITH_OPENSSL=1)
    message(STATUS "hwysha_fuzz: comparing with OpenSSL ${OPENSSL_VERSION}")
  else()
    message(STATUS "hwysha_fuzz: OpenSSL not found, comparing kernels only")
  endif()
  hwysha_set_warnings(hwysha_fuzz)

  # Stateful fuzzer (fuzz/api_fuzzer.cc): sequences of API calls on several
  # hasher objects, against a model.
  add_executable(hwysha_api_fuzz fuzz/api_fuzzer.cc)
  target_link_libraries(hwysha_api_fuzz PRIVATE hwysha::hwysha hwy::hwy)
  target_link_options(hwysha_api_fuzz PRIVATE -fsanitize=fuzzer)
  hwysha_set_warnings(hwysha_api_fuzz)
endif()

# ----------------------------------------------------------------- tests
if(HWYSHA_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()

# ----------------------------------------------------------------- install
if(HWYSHA_INSTALL)
  include(CMakePackageConfigHelpers)

  install(TARGETS hwysha EXPORT hwysha-targets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
  install(DIRECTORY include/hwysha DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
  if(HWYSHA_BUILD_TOOLS)
    install(TARGETS hwysum RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
  endif()

  set(_cmake_dir ${CMAKE_INSTALL_LIBDIR}/cmake/hwysha)
  install(EXPORT hwysha-targets NAMESPACE hwysha:: DESTINATION ${_cmake_dir})
  configure_package_config_file(cmake/hwysha-config.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/hwysha-config.cmake
    INSTALL_DESTINATION ${_cmake_dir})
  write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/hwysha-config-version.cmake
    COMPATIBILITY SameMinorVersion)
  install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/hwysha-config.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/hwysha-config-version.cmake
    DESTINATION ${_cmake_dir})
  install(FILES LICENSE README.md DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/hwysha)
endif()
