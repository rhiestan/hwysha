// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// Test runner. Prints which kernels are active so CI logs show what code
// path was actually tested on each runner, then hands over to doctest.

#define DOCTEST_CONFIG_IMPLEMENT
#include "doctest.h"

#include <cstdio>

#include "hwysha/hwysha.h"

int main(int argc, char** argv) {
  std::printf("hwysha %s\n", hwysha::Version());
  std::printf("  Highway targets: %s\n", hwysha::HighwayTargets().c_str());
  std::printf("  SHA-256 kernel:  %s\n",
              hwysha::KernelName(hwysha::Kernel::kSha256));
  std::printf("  SHA-512 kernel:  %s\n",
              hwysha::KernelName(hwysha::Kernel::kSha512));
  std::printf("  Keccak kernel:   %s\n\n",
              hwysha::KernelName(hwysha::Kernel::kKeccak));

  doctest::Context context;
  context.applyCommandLine(argc, argv);
  return context.run();
}
