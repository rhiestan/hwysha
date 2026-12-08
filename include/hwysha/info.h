// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

/// @file
/// Runtime introspection: which code paths does the library use on this CPU?
/// Useful for diagnostics (`hwysum --info`) and for benchmark reports.

#ifndef HWYSHA_INFO_H_
#define HWYSHA_INFO_H_

#include <string>
#include <vector>

#include "hwysha/export.h"

namespace hwysha {

/// Groups of algorithms that share one compression kernel.
enum class Kernel {
  kSha256,  ///< SHA-224, SHA-256
  kSha512,  ///< SHA-384, SHA-512, SHA-512/224, SHA-512/256
  kKeccak,  ///< SHA3-*, SHAKE*
};

/// Name of the implementation currently used for `kernel`, for example
/// "SHA-NI", "ARMv8-SHA2" or "scalar".
HWYSHA_API const char* KernelName(Kernel kernel);

/// Names of all implementations of `kernel` that this build contains and the
/// running CPU supports, best first. The last entry is always "scalar".
HWYSHA_API std::vector<std::string> AvailableKernels(Kernel kernel);

/// Uses the implementation `name` (one of AvailableKernels()) for `kernel`
/// from now on; nullptr or "" restores the automatic choice. Returns false,
/// changing nothing, if `name` is not available.
///
/// Intended for tests and benchmarks. Hashers already in use keep the kernel
/// they started with; the switch affects messages started (constructed,
/// Reset() or finalized) afterwards. Safe to call concurrently with hashing.
HWYSHA_API bool SelectKernel(Kernel kernel, const char* name);

/// Space-separated list of the Highway SIMD targets that this build contains
/// and that the running CPU supports, best first (e.g. "AVX3 AVX2 SSE4").
HWYSHA_API std::string HighwayTargets();

/// Library version, e.g. "0.1.0".
HWYSHA_API const char* Version();

}  // namespace hwysha

#endif  // HWYSHA_INFO_H_
