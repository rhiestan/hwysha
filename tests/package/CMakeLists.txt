# Copyright 2026 The hwysha Authors
# SPDX-License-Identifier: Apache-2.0
#
# Consumer smoke test: builds against an *installed* hwysha via find_package.
# CI configures it with -DCMAKE_PREFIX_PATH=<install dir> after `cmake --install`.

cmake_minimum_required(VERSION 3.16)
project(hwysha_package_test LANGUAGES CXX)

find_package(hwysha REQUIRED CONFIG)

add_executable(package_test main.cc)
target_link_libraries(package_test PRIVATE hwysha::hwysha)

enable_testing()
add_test(NAME package_test COMMAND package_test)
