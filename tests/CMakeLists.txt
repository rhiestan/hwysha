# Copyright 2026 The hwysha Authors
# SPDX-License-Identifier: Apache-2.0

add_executable(hwysha_tests
  main.cc
  test_util.cc
  api_test.cc
  kernel_test.cc
  long_message_test.cc
  thread_test.cc
  nist_sha2_test.cc
  nist_sha3_test.cc
  sp800_185_test.cc
  hmac_test.cc
)
# hwy::hwy for hwy::SetSupportedTargetsForTest (tests/kernel_util.h).
find_package(Threads REQUIRED)  # thread_test.cc
target_link_libraries(hwysha_tests PRIVATE hwysha::hwysha hwy::hwy
  Threads::Threads)
# SYSTEM: do not apply our strict warning flags to doctest itself.
target_include_directories(hwysha_tests SYSTEM PRIVATE
  ${PROJECT_SOURCE_DIR}/third_party/doctest)
target_compile_definitions(hwysha_tests PRIVATE
  HWYSHA_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/vectors")
hwysha_set_warnings(hwysha_tests)

# doctest's TEST_CASE/SUBCASE macros use __COUNTER__, which recent Clang
# reports under -Wpedantic. The expansion happens in our files, so SYSTEM
# includes do not help; disable just this warning where the compiler knows it.
include(CheckCXXCompilerFlag)
check_cxx_compiler_flag(-Wc2y-extensions HWYSHA_HAS_WC2Y_EXTENSIONS)
if(HWYSHA_HAS_WC2Y_EXTENSIONS)
  target_compile_options(hwysha_tests PRIVATE -Wno-c2y-extensions)
endif()

add_test(NAME hwysha_tests COMMAND hwysha_tests)
# The 1 GiB test vector (tests/long_message_test.cc), skipped by the run
# above. A few seconds in Release builds; label "slow" so that
# `ctest -LE slow` can leave it out (sanitizer and Debug builds).
add_test(NAME hwysha_tests_long
  COMMAND hwysha_tests --no-skip "--test-case=*1 GiB*")
set_tests_properties(hwysha_tests_long PROPERTIES LABELS slow)
