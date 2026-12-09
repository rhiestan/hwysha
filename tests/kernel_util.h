// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// Runs test code once per kernel implementation that the CPU supports, so
// that every accelerated kernel is validated, not only the fastest one.
// Kernels built with Highway are additionally run once per Highway target
// (SSE2 ... AVX-512, NEON, SVE, ...), not only with the best one.

#ifndef HWYSHA_TESTS_KERNEL_UTIL_H_
#define HWYSHA_TESTS_KERNEL_UTIL_H_

#include <cstdint>
#include <string>
#include <vector>

#include "doctest.h"
#include "hwy/targets.h"
#include "hwysha/info.h"

namespace hwysha_test {

/// Restores automatic kernel selection when it goes out of scope, also when
/// a failed REQUIRE throws.
class KernelSelectionGuard {
 public:
  explicit KernelSelectionGuard(hwysha::Kernel kernel) : kernel_(kernel) {}
  ~KernelSelectionGuard() { hwysha::SelectKernel(kernel_, nullptr); }
  KernelSelectionGuard(const KernelSelectionGuard&) = delete;
  KernelSelectionGuard& operator=(const KernelSelectionGuard&) = delete;

 private:
  hwysha::Kernel kernel_;
};

/// Whether the kernel `name` is compiled once per Highway target and picks
/// one at run time with HWY_DYNAMIC_DISPATCH (the src/*_hwy.cc files).
inline bool IsHighwayKernel(const std::string& name) {
  return name == "Highway" || name == "unrolled";
}

/// The Highway targets that the library contains and the CPU supports, best
/// first. Determined once, before any test restricts the targets.
inline const std::vector<int64_t>& AllHighwayTargets() {
  // Same as hwy::SupportedAndGeneratedTargets(), which MSVC refuses to
  // inline although it is marked so (warning C4714).
  static const std::vector<int64_t> targets = [] {
    std::vector<int64_t> list;
    for (int64_t bits = hwy::SupportedTargets() & HWY_TARGETS; bits != 0;
         bits &= bits - 1) {
      list.push_back(bits & -bits);  // lowest bit = best remaining target
    }
    return list;
  }();
  return targets;
}

/// Makes Highway dispatch to `target` only, as if the CPU supported nothing
/// better, until the guard goes out of scope.
class HighwayTargetGuard {
 public:
  explicit HighwayTargetGuard(int64_t target) {
    hwy::SetSupportedTargetsForTest(target);
  }
  ~HighwayTargetGuard() { hwy::SetSupportedTargetsForTest(0); }
  HighwayTargetGuard(const HighwayTargetGuard&) = delete;
  HighwayTargetGuard& operator=(const HighwayTargetGuard&) = delete;
};

/// Calls `body()` once for every available implementation of `kernel`, with
/// that implementation selected, and for Highway kernels once per Highway
/// target. Assertion messages name the kernel and the target.
template <class Body>
void ForEachKernel(hwysha::Kernel kernel, const Body& body) {
  KernelSelectionGuard guard(kernel);
  for (const std::string& name : hwysha::AvailableKernels(kernel)) {
    REQUIRE(hwysha::SelectKernel(kernel, name.c_str()));
    CAPTURE(name);
    if (!IsHighwayKernel(name)) {
      body();
      continue;
    }
    for (const int64_t target : AllHighwayTargets()) {
      const std::string target_name = hwy::TargetName(target);
      CAPTURE(target_name);
      HighwayTargetGuard target_guard(target);
      body();
    }
  }
}

}  // namespace hwysha_test

#endif  // HWYSHA_TESTS_KERNEL_UTIL_H_
