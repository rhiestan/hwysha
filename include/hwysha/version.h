// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

/// @file
/// Library version. CMake reads these numbers, so this file is the single
/// source of truth for the version.

#ifndef HWYSHA_VERSION_H_
#define HWYSHA_VERSION_H_

#define HWYSHA_VERSION_MAJOR 0
#define HWYSHA_VERSION_MINOR 1
#define HWYSHA_VERSION_PATCH 0

#define HWYSHA_VERSION_STRINGIFY_(x) #x
#define HWYSHA_VERSION_STRINGIFY(x) HWYSHA_VERSION_STRINGIFY_(x)

/// Version as a string literal, e.g. "0.1.0".
// clang-format off
#define HWYSHA_VERSION_STRING                          \
  HWYSHA_VERSION_STRINGIFY(HWYSHA_VERSION_MAJOR) "."   \
  HWYSHA_VERSION_STRINGIFY(HWYSHA_VERSION_MINOR) "."   \
  HWYSHA_VERSION_STRINGIFY(HWYSHA_VERSION_PATCH)
// clang-format on

#endif  // HWYSHA_VERSION_H_
