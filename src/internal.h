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

#include "hwy/detect_compiler_arch.h"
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
// Per-function instruction set selection.
//
// Accelerated kernels use instructions the compiler may not assume for the
// whole program (the baseline is plain x86-64 or ARMv8.0). GCC and Clang
// enable them per function with __attribute__((target(...))); every helper
// that is inlined into such a function needs the same attribute. MSVC allows
// all intrinsics anywhere and needs no attribute.

#if HWY_COMPILER_MSVC
#define HWYSHA_TARGET(gcc_clang_target)
#else
#define HWYSHA_TARGET(gcc_clang_target) \
  __attribute__((target(gcc_clang_target)))
#endif

// GCC <= 12 and Clang <= 12 only know the "+crypto" umbrella extension
// (the same distinction Highway makes for AES in hwy/ops/set_macros-inl.h).
#if (HWY_COMPILER_GCC_ACTUAL && HWY_COMPILER_GCC_ACTUAL < 1300) || \
    (HWY_COMPILER_CLANG && HWY_COMPILER_CLANG < 1300)
#define HWYSHA_TARGET_ARM_SHA2 HWYSHA_TARGET("+crypto")
#else
#define HWYSHA_TARGET_ARM_SHA2 HWYSHA_TARGET("+sha2")
#endif

// FEAT_SHA512 (and FEAT_SHA3) are enabled together by "+sha3" in GCC and
// Clang; it implies "+sha2".
#define HWYSHA_TARGET_ARM_SHA512 HWYSHA_TARGET("+sha3")

#define HWYSHA_TARGET_X86_SHA HWYSHA_TARGET("sha,sse4.1")

// Forces inlining of small helpers in kernels, so that template-unrolled
// rounds compile to straight-line code on every compiler.
#if HWY_COMPILER_MSVC
#define HWYSHA_INLINE __forceinline
#else
#define HWYSHA_INLINE inline __attribute__((always_inline))
#endif

// ---------------------------------------------------------------------------

/// Overwrites `size` bytes with zeros in a way the optimizer may not remove
/// (a plain memset before an object dies is a "dead store" and is often
/// elided). Writing through a volatile pointer is portable across compilers.
void SecureZero(void* ptr, size_t size) noexcept;

// ---------------------------------------------------------------------------
// Kernels. Each algorithm family has a portable scalar reference kernel and
// optional accelerated kernels for specific instruction sets. dispatch.cc
// keeps a registry per family and selects the best kernel the CPU supports.

// SHA-256 round constants (FIPS 180-4, 4.2.2), shared by all SHA-256 kernels.
// 16-byte aligned so SIMD kernels can load four at a time.
alignas(16) extern const uint32_t kSha256K[64];
// SHA-512 round constants (FIPS 180-4, 4.2.3), shared by all SHA-512 kernels.
alignas(16) extern const uint64_t kSha512K[80];

void Sha256BlocksScalar(uint32_t state[8], const uint8_t* blocks,
                        size_t num_blocks);
void Sha512BlocksScalar(uint64_t state[8], const uint8_t* blocks,
                        size_t num_blocks);
void KeccakPermuteScalar(uint64_t state[25]);

// Accelerated kernels. Each is compiled only for the architecture it targets
// (see the HWYSHA_HAVE_* macros below) and may only be called if the CPU
// feature named in its comment is present (see cpu_features.h).

#if HWY_ARCH_X86_64
#define HWYSHA_HAVE_SHA256_X86 1
// Requires CpuFeatures::x86_sha. sha256_x86.cc
void Sha256BlocksShaNi(uint32_t state[8], const uint8_t* blocks,
                       size_t num_blocks);
#else
#define HWYSHA_HAVE_SHA256_X86 0
#endif

#if HWY_ARCH_ARM_A64
#define HWYSHA_HAVE_SHA256_ARM 1
// Requires CpuFeatures::arm_sha2. sha256_arm.cc
void Sha256BlocksArmv8(uint32_t state[8], const uint8_t* blocks,
                       size_t num_blocks);
#else
#define HWYSHA_HAVE_SHA256_ARM 0
#endif

// Portable SIMD kernel built with Highway (vector message schedule, scalar
// rounds), dispatched internally to the best Highway target. Always usable.
// sha512_hwy.cc
void Sha512BlocksHighway(uint64_t state[8], const uint8_t* blocks,
                         size_t num_blocks);

#if HWY_ARCH_ARM_A64
#define HWYSHA_HAVE_SHA512_ARM 1
// Requires CpuFeatures::arm_sha512. sha512_arm.cc
void Sha512BlocksArmv8(uint64_t state[8], const uint8_t* blocks,
                       size_t num_blocks);
#else
#define HWYSHA_HAVE_SHA512_ARM 0
#endif

/// The kernel that newly initialized engines use. Thread-safe; selected on
/// first use, and changeable through hwysha::SelectKernel().
Sha256BlocksFn ActiveSha256Kernel() noexcept;
Sha512BlocksFn ActiveSha512Kernel() noexcept;
KeccakPermuteFn ActiveKeccakKernel() noexcept;

}  // namespace detail
}  // namespace hwysha

#endif  // HWYSHA_SRC_INTERNAL_H_
