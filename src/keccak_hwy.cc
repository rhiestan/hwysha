// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// Keccak-f[1600] (FIPS 202, 3.3) with every lane index resolved at compile
// time.
//
// The reference kernel in sha3.cc loops over arrays exactly as the standard
// describes the step mappings. Here each round is straight-line code over
// constant indices (lane x + 5y), so the compiler keeps as many lanes in
// registers as the architecture allows and needs no address arithmetic.
// The round body was generated from the step mapping definitions; each line
// names its source and destination lanes, so it can be checked against
// FIPS 202 by hand.
//
// Keccak does not map well to SIMD for a single message (25 lanes, rotations
// by lane-specific amounts), so this kernel stays scalar. Highway is used
// to compile it once per target: on x86 with AVX2 the same source uses BMI1
// `andn` for chi and BMI2 `rorx` for the rotations.

#undef HWY_TARGET_INCLUDE
#define HWY_TARGET_INCLUDE "keccak_hwy.cc"
#include "hwy/foreach_target.h"  // IWYU pragma: keep
#include "hwy/highway.h"
#include "internal.h"

#if HWY_COMPILER_MSVC && HWY_ARCH_X86_64 && HWY_TARGET <= HWY_AVX2
#include <immintrin.h>  // _rorx_u64, _andn_u64
#endif

HWY_BEFORE_NAMESPACE();
namespace hwysha {
namespace detail {
namespace HWY_NAMESPACE {
namespace {

// Rotate left by the compile-time constant N (1 <= N <= 63).
template <int N>
HWY_INLINE uint64_t RotL(uint64_t x) {
#if HWY_COMPILER_MSVC && HWY_ARCH_X86_64 && HWY_TARGET <= HWY_AVX2
  // GCC and Clang emit BMI2 rorx from the plain rotate; MSVC needs the
  // intrinsic.
  return _rorx_u64(x, 64 - N);
#else
  return RotL64(x, N);
#endif
}

// ~a & b, a single `andn` (x86 BMI1) or `bic` (ARM) instruction.
HWY_INLINE uint64_t AndNot(uint64_t a, uint64_t b) {
#if HWY_COMPILER_MSVC && HWY_ARCH_X86_64 && HWY_TARGET <= HWY_AVX2
  return _andn_u64(a, b);
#else
  return ~a & b;
#endif
}

// One round of Keccak-f[1600] from state a into state e (3.3):
// theta, rho, pi, chi and iota with the round constant rc.
//
// Instead of finishing each step mapping for all 25 lanes before the next,
// the round is computed one output row at a time, as in the Keccak team's
// optimized implementations: the five lanes B[0..4, y] that chi combines
// into row y are produced by theta, rho and pi just before chi uses them.
// This keeps few values alive at once, which matters on x86-64 with its 16
// general-purpose registers. Lane B[x, y] comes from A[x', y'] with
// x = y', y = 2x' + 3y' (pi), rotated by its rho offset.
HWY_INLINE void Round(const uint64_t* HWY_RESTRICT a, uint64_t* HWY_RESTRICT e,
                      uint64_t rc) {
  // theta (3.2.1): column parities C[x] and the values D[x] added to every
  // lane of column x.
  const uint64_t c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
  const uint64_t c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
  const uint64_t c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
  const uint64_t c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
  const uint64_t c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
  const uint64_t d0 = c4 ^ RotL<1>(c1);
  const uint64_t d1 = c0 ^ RotL<1>(c2);
  const uint64_t d2 = c1 ^ RotL<1>(c3);
  const uint64_t d3 = c2 ^ RotL<1>(c4);
  const uint64_t d4 = c3 ^ RotL<1>(c0);
  uint64_t b0, b1, b2, b3, b4;

  // Output row 0: theta, rho and pi for its five lanes, then chi and iota.
  b0 = a[0] ^ d0;
  b1 = RotL<44>(a[6] ^ d1);
  b2 = RotL<43>(a[12] ^ d2);
  b3 = RotL<21>(a[18] ^ d3);
  b4 = RotL<14>(a[24] ^ d4);
  e[0] = b0 ^ AndNot(b1, b2);
  e[1] = b1 ^ AndNot(b2, b3);
  e[2] = b2 ^ AndNot(b3, b4);
  e[3] = b3 ^ AndNot(b4, b0);
  e[4] = b4 ^ AndNot(b0, b1);
  e[0] ^= rc;

  // Output row 1: theta, rho and pi for its five lanes, then chi.
  b0 = RotL<28>(a[3] ^ d3);
  b1 = RotL<20>(a[9] ^ d4);
  b2 = RotL<3>(a[10] ^ d0);
  b3 = RotL<45>(a[16] ^ d1);
  b4 = RotL<61>(a[22] ^ d2);
  e[5] = b0 ^ AndNot(b1, b2);
  e[6] = b1 ^ AndNot(b2, b3);
  e[7] = b2 ^ AndNot(b3, b4);
  e[8] = b3 ^ AndNot(b4, b0);
  e[9] = b4 ^ AndNot(b0, b1);

  // Output row 2: theta, rho and pi for its five lanes, then chi.
  b0 = RotL<1>(a[1] ^ d1);
  b1 = RotL<6>(a[7] ^ d2);
  b2 = RotL<25>(a[13] ^ d3);
  b3 = RotL<8>(a[19] ^ d4);
  b4 = RotL<18>(a[20] ^ d0);
  e[10] = b0 ^ AndNot(b1, b2);
  e[11] = b1 ^ AndNot(b2, b3);
  e[12] = b2 ^ AndNot(b3, b4);
  e[13] = b3 ^ AndNot(b4, b0);
  e[14] = b4 ^ AndNot(b0, b1);

  // Output row 3: theta, rho and pi for its five lanes, then chi.
  b0 = RotL<27>(a[4] ^ d4);
  b1 = RotL<36>(a[5] ^ d0);
  b2 = RotL<10>(a[11] ^ d1);
  b3 = RotL<15>(a[17] ^ d2);
  b4 = RotL<56>(a[23] ^ d3);
  e[15] = b0 ^ AndNot(b1, b2);
  e[16] = b1 ^ AndNot(b2, b3);
  e[17] = b2 ^ AndNot(b3, b4);
  e[18] = b3 ^ AndNot(b4, b0);
  e[19] = b4 ^ AndNot(b0, b1);

  // Output row 4: theta, rho and pi for its five lanes, then chi.
  b0 = RotL<62>(a[2] ^ d2);
  b1 = RotL<55>(a[8] ^ d3);
  b2 = RotL<39>(a[14] ^ d4);
  b3 = RotL<41>(a[15] ^ d0);
  b4 = RotL<2>(a[21] ^ d1);
  e[20] = b0 ^ AndNot(b1, b2);
  e[21] = b1 ^ AndNot(b2, b3);
  e[22] = b2 ^ AndNot(b3, b4);
  e[23] = b3 ^ AndNot(b4, b0);
  e[24] = b4 ^ AndNot(b0, b1);
}

}  // namespace

void KeccakPermuteHwy(uint64_t* HWY_RESTRICT state) {
  // Two copies of the state: each pair of rounds goes a -> e -> a.
  uint64_t a[25], e[25];
  for (int i = 0; i < 25; ++i) a[i] = state[i];
  for (int round = 0; round < 24; round += 2) {
    Round(a, e, kKeccakRoundConstants[round]);
    Round(e, a, kKeccakRoundConstants[round + 1]);
  }
  for (int i = 0; i < 25; ++i) state[i] = a[i];
}

}  // namespace HWY_NAMESPACE
}  // namespace detail
}  // namespace hwysha
HWY_AFTER_NAMESPACE();

#if HWY_ONCE
namespace hwysha {
namespace detail {

HWY_EXPORT(KeccakPermuteHwy);

void KeccakPermuteUnrolled(uint64_t state[25]) {
  HWY_DYNAMIC_DISPATCH(KeccakPermuteHwy)(state);
}

}  // namespace detail
}  // namespace hwysha
#endif  // HWY_ONCE
