// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// The non-template helpers of hmac.h. They live in the library, not in the
// header, so the compiler cannot see through them at the call site: the
// wipe is not removed as a dead store, and the comparison is not turned
// into one that stops at the first difference.

#include "hwysha/hmac.h"
#include "internal.h"

namespace hwysha {
namespace detail {

void WipeBytes(void* ptr, size_t size) noexcept { SecureZero(ptr, size); }

bool ConstantTimeEqual(const uint8_t* a, const uint8_t* b,
                       size_t size) noexcept {
  // Every byte is looked at, whatever the earlier ones were.
  uint8_t difference = 0;
  for (size_t i = 0; i < size; ++i) {
    difference |= static_cast<uint8_t>(a[i] ^ b[i]);
  }
  return difference == 0;
}

}  // namespace detail
}  // namespace hwysha
