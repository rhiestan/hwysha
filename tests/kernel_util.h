// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// Runs test code once per kernel implementation that the CPU supports, so
// that every accelerated kernel is validated, not only the fastest one.

#ifndef HWYSHA_TESTS_KERNEL_UTIL_H_
#define HWYSHA_TESTS_KERNEL_UTIL_H_

#include <string>

#include "doctest.h"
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

/// Calls `body()` once for every available implementation of `kernel`, with
/// that implementation selected. Assertion messages name the kernel.
template <class Body>
void ForEachKernel(hwysha::Kernel kernel, const Body& body) {
  KernelSelectionGuard guard(kernel);
  for (const std::string& name : hwysha::AvailableKernels(kernel)) {
    REQUIRE(hwysha::SelectKernel(kernel, name.c_str()));
    CAPTURE(name);
    body();
  }
}

}  // namespace hwysha_test

#endif  // HWYSHA_TESTS_KERNEL_UTIL_H_
