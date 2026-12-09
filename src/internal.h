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
#include <cstring>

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

// Little-endian 64-bit access, used for the Keccak lanes. On little-endian
// hosts (all supported CPUs) it is a plain unaligned load or store; MSVC does
// not merge the portable byte-by-byte version into one instruction.
#if defined(_MSC_VER) || \
    (defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
inline uint64_t LoadLE64(const uint8_t* p) {
  uint64_t v;
  std::memcpy(&v, p, sizeof(v));
  return v;
}
inline void StoreLE64(uint64_t v, uint8_t* p) { std::memcpy(p, &v, sizeof(v)); }
#else
inline uint64_t LoadLE64(const uint8_t* p) {
  uint64_t v = 0;
  for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
  return v;
}
inline void StoreLE64(uint64_t v, uint8_t* p) {
  for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(v >> (8 * i));
}
#endif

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
#define HWYSHA_TARGET_ARM_SHA3 HWYSHA_TARGET("+sha3")

#define HWYSHA_TARGET_X86_SHA HWYSHA_TARGET("sha,sse4.1")
#define HWYSHA_TARGET_X86_SHA512 HWYSHA_TARGET("sha512,avx2")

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
/// elided). Calls memset through a volatile function pointer, as OpenSSL's
/// OPENSSL_cleanse does: the compiler cannot know which function it calls,
/// yet the zeroing runs at memset speed.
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
// Keccak-f[1600] round constants RC[i_r] (FIPS 202, 3.2.5), generated by
// the rc(t) LFSR of Algorithm 5. Defined here as constexpr (not in a .cc
// file) so that every kernel can fold the values into its code.
inline constexpr uint64_t kKeccakRoundConstants[24] = {
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a,
    0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008a,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800a, 0x800000008000000a, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
};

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

// The SHA512 intrinsics are recent: GCC 14 and Clang 18 (both ship
// <sha512intrin.h>; __has_builtin is no help, as Clang reports x86 builtins
// only when the target feature is enabled for the whole file), MSVC 17.14
// (earlier MSVC versions may have them too, but have not been checked).
#if HWY_ARCH_X86_64 && !HWY_COMPILER_MSVC && defined(__has_include)
#if __has_include(<sha512intrin.h>)
#define HWYSHA_HAVE_SHA512_X86 1
#endif
#elif HWY_ARCH_X86_64 && HWY_COMPILER_MSVC && _MSC_VER >= 1944
#define HWYSHA_HAVE_SHA512_X86 1
#endif
#ifndef HWYSHA_HAVE_SHA512_X86
#define HWYSHA_HAVE_SHA512_X86 0
#endif
#if HWYSHA_HAVE_SHA512_X86
// Requires CpuFeatures::x86_sha512. sha512_x86.cc
void Sha512BlocksX86(uint64_t state[8], const uint8_t* blocks,
                     size_t num_blocks);
#endif

#if HWY_ARCH_ARM_A64
#define HWYSHA_HAVE_SHA256_ARM 1
// Requires CpuFeatures::arm_sha2. sha256_arm.cc
void Sha256BlocksArmv8(uint32_t state[8], const uint8_t* blocks,
                       size_t num_blocks);
#else
#define HWYSHA_HAVE_SHA256_ARM 0
#endif

// Portable SIMD kernels built with Highway (vector message schedule, scalar
// rounds), dispatched internally to the best Highway target. Always usable.
// sha256_hwy.cc
void Sha256BlocksHighway(uint32_t state[8], const uint8_t* blocks,
                         size_t num_blocks);
bool Sha256HighwayWorthwhile();
// sha512_hwy.cc
void Sha512BlocksHighway(uint64_t state[8], const uint8_t* blocks,
                         size_t num_blocks);
// Whether the Highway kernel beats the scalar one here: false if the best
// Highway target only emulates vectors (EMU128, e.g. MSVC for ARM64).
bool Sha512HighwayWorthwhile();

// Keccak-f[1600] unrolled and computed row by row, compiled per Highway
// target for its scalar instruction set (e.g. BMI1 andn, BMI2 rorx).
// Always usable. keccak_hwy.cc
void KeccakPermuteUnrolled(uint64_t state[25]);

#if HWY_ARCH_ARM_A64
#define HWYSHA_HAVE_SHA512_ARM 1
// Requires CpuFeatures::arm_sha512. sha512_arm.cc
void Sha512BlocksArmv8(uint64_t state[8], const uint8_t* blocks,
                       size_t num_blocks);
#else
#define HWYSHA_HAVE_SHA512_ARM 0
#endif

#if HWY_ARCH_ARM_A64
#define HWYSHA_HAVE_KECCAK_ARM 1
// Requires CpuFeatures::arm_sha3. keccak_arm.cc
void KeccakPermuteArmv8(uint64_t state[25]);
#else
#define HWYSHA_HAVE_KECCAK_ARM 0
#endif

/// The kernel that newly initialized engines use. Thread-safe; selected on
/// first use, and changeable through hwysha::SelectKernel().
Sha256BlocksFn ActiveSha256Kernel() noexcept;
Sha512BlocksFn ActiveSha512Kernel() noexcept;
KeccakPermuteFn ActiveKeccakKernel() noexcept;

}  // namespace detail
}  // namespace hwysha

#endif  // HWYSHA_SRC_INTERNAL_H_
