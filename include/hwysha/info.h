// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

/// @file
/// Runtime introspection: which code paths does the library use on this CPU?
/// Useful for diagnostics (`hwysum --info`) and for benchmark reports.

#ifndef HWYSHA_INFO_H_
#define HWYSHA_INFO_H_

#include <string>

#include "hwysha/export.h"

namespace hwysha {

/// Groups of algorithms that share one compression kernel.
enum class Kernel {
  kSha256,  ///< SHA-224, SHA-256
  kSha512,  ///< SHA-384, SHA-512, SHA-512/224, SHA-512/256
  kKeccak,  ///< SHA3-*, SHAKE*
};

/// Name of the implementation selected for `kernel` on this CPU, for example
/// "scalar" or "SHA-NI".
HWYSHA_API const char* KernelName(Kernel kernel);

/// Space-separated list of the Highway SIMD targets that this build contains
/// and that the running CPU supports, best first (e.g. "AVX3 AVX2 SSE4").
HWYSHA_API std::string HighwayTargets();

/// Library version, e.g. "0.1.0".
HWYSHA_API const char* Version();

}  // namespace hwysha

#endif  // HWYSHA_INFO_H_
