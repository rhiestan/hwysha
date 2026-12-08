// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

/// @file
/// Private helpers shared by the implementation files: endian-independent
/// loads and stores, rotations, secure zeroing, and the kernel registry.
/// Not installed; not part of the public API.

#ifndef HWYSHA_SRC_INTERNAL_H_
#define HWYSHA_SRC_INTERNAL_H_

#include <cstddef>
#include <cstdint>

#include "hwysha/info.h"
#include "hwysha/sha2.h"
#include "hwysha/sha3.h"

namespace hwysha {
namespace detail {

// ---------------------------------------------------------------------------
// Byte order. SHA-2 is big-endian, Keccak little-endian. Assembling words
// byte by byte is endian-independent and modern compilers (GCC, Clang, MSVC)
// recognize these patterns and emit a single load plus byte swap.

inline uint32_t LoadBE32(const uint8_t* p) {
  return (uint32_t{p[0]} << 24) | (uint32_t{p[1]} << 16) |
         (uint32_t{p[2]} << 8) | uint32_t{p[3]};
}

inline uint64_t LoadBE64(const uint8_t* p) {
  return (uint64_t{LoadBE32(p)} << 32) | LoadBE32(p + 4);
}

inline void StoreBE32(uint32_t v, uint8_t* p) {
  p[0] = static_cast<uint8_t>(v >> 24);
  p[1] = static_cast<uint8_t>(v >> 16);
  p[2] = static_cast<uint8_t>(v >> 8);
  p[3] = static_cast<uint8_t>(v);
}

inline void StoreBE64(uint64_t v, uint8_t* p) {
  StoreBE32(static_cast<uint32_t>(v >> 32), p);
  StoreBE32(static_cast<uint32_t>(v), p + 4);
}

inline uint64_t LoadLE64(const uint8_t* p) {
  uint64_t v = 0;
  for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
  return v;
}

// ---------------------------------------------------------------------------
// Rotations by 0 <= n < word size. The `& (bits - 1)` keeps n == 0 free of
// undefined behavior (a shift by the full word width); GCC, Clang and MSVC
// recognize the pattern and emit a single rotate instruction.

inline uint32_t RotR32(uint32_t x, int n) {
  return (x >> n) | (x << ((32 - n) & 31));
}
inline uint64_t RotR64(uint64_t x, int n) {
  return (x >> n) | (x << ((64 - n) & 63));
}
inline uint64_t RotL64(uint64_t x, int n) {
  return (x << n) | (x >> ((64 - n) & 63));
}

// ---------------------------------------------------------------------------

/// Overwrites `size` bytes with zeros in a way the optimizer may not remove
/// (a plain memset before an object dies is a "dead store" and is often
/// elided). Writing through a volatile pointer is portable across compilers.
void SecureZero(void* ptr, size_t size) noexcept;

// ---------------------------------------------------------------------------
// Kernels. Each algorithm family has a portable scalar reference kernel;
// faster kernels are added per instruction set. GetKernels() selects the
// best kernel for the running CPU once and caches the result.

void Sha256BlocksScalar(uint32_t state[8], const uint8_t* blocks,
                        size_t num_blocks);
void Sha512BlocksScalar(uint64_t state[8], const uint8_t* blocks,
                        size_t num_blocks);
void KeccakPermuteScalar(uint64_t state[25]);

struct Kernels {
  Sha256BlocksFn sha256;
  const char* sha256_name;
  Sha512BlocksFn sha512;
  const char* sha512_name;
  KeccakPermuteFn keccak;
  const char* keccak_name;
};

/// Returns the kernels to use on this CPU. Thread-safe.
const Kernels& GetKernels() noexcept;

}  // namespace detail
}  // namespace hwysha

#endif  // HWYSHA_SRC_INTERNAL_H_
