// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// Minimal program using the installed library; exits with 0 on success.

#include <cstdio>

#include "hwysha/hwysha.h"

int main() {
  const auto digest = hwysha::Sha256::Hash("abc");
  // SHA-256("abc") starts with ba 78 16 bf (FIPS 180-4 example).
  const bool ok = digest[0] == 0xba && digest[1] == 0x78 && digest[2] == 0x16 &&
                  digest[3] == 0xbf;
  std::printf("hwysha %s: %s\n", hwysha::Version(), ok ? "OK" : "FAILED");
  return ok ? 0 : 1;
}
