// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// Test runner. Prints which kernels are active so CI logs show what code
// path was actually tested on each runner, then hands over to doctest.

#define DOCTEST_CONFIG_IMPLEMENT
#include "doctest.h"

#include <cstdio>
#include <string>

#include "hwysha/hwysha.h"

int main(int argc, char** argv) {
  std::printf("hwysha %s\n", hwysha::Version());
  std::printf("  Highway targets: %s\n", hwysha::HighwayTargets().c_str());
  const struct {
    const char* label;
    hwysha::Kernel kernel;
  } kFamilies[] = {{"SHA-256", hwysha::Kernel::kSha256},
                   {"SHA-512", hwysha::Kernel::kSha512},
                   {"Keccak ", hwysha::Kernel::kKeccak}};
  // Every kernel listed is tested; the first one is the default.
  for (const auto& f : kFamilies) {
    std::string names;
    for (const std::string& n : hwysha::AvailableKernels(f.kernel)) {
      names += names.empty() ? n : ", " + n;
    }
    std::printf("  %s kernels: %s\n", f.label, names.c_str());
  }
  std::printf("\n");

  doctest::Context context;
  context.applyCommandLine(argc, argv);
  return context.run();
}
