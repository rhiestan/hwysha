// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

/// @file
/// Symbol visibility macros.
///
/// `HWYSHA_API` marks every class and function that is part of the binary
/// interface of the library. When hwysha is built as a static library (the
/// default) the macro expands to nothing. When it is built as a shared library
/// CMake defines `HWYSHA_SHARED` for both the library and its consumers, and
/// `HWYSHA_BUILDING` only while compiling the library itself.

#ifndef HWYSHA_EXPORT_H_
#define HWYSHA_EXPORT_H_

/// @def HWYSHA_API
/// Exports (while building) or imports (while using) a symbol of the shared
/// library; empty for the static library.

#if defined(HWYSHA_SHARED)
#if defined(_WIN32) || defined(__CYGWIN__)
#if defined(HWYSHA_BUILDING)
#define HWYSHA_API __declspec(dllexport)
#else
#define HWYSHA_API __declspec(dllimport)
#endif
#else  // ELF / Mach-O
#define HWYSHA_API __attribute__((visibility("default")))
#endif
#else  // static library
#define HWYSHA_API
#endif

#endif  // HWYSHA_EXPORT_H_
