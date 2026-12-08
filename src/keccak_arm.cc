// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// Keccak-f[1600] with the ARMv8.2 SHA3 instructions (FEAT_SHA3), available
// on Apple M1 and later and on Arm Neoverse V1/N2 and later. They were
// designed for Keccak:
//
//   eor3 a, b, c      a ^ b ^ c              (theta: column parities)
//   rax1 a, b         a ^ rotl(b, 1)         (theta: D[x])
//   xar  a, b, n      rotr(a ^ b, n)         (theta + rho in one step)
//   bcax a, b, c      a ^ (b & ~c)           (chi)
//
// They exist only as NEON (vector) instructions. Each lane of the state is
// kept in the low half of a 128-bit register; the high half is ignored. The
// round has the same structure as keccak_hwy.cc (one output row at a time,
// alternating between two copies of the state), with about half as many
// instructions.

#include "internal.h"

#if HWYSHA_HAVE_KECCAK_ARM

#if HWY_COMPILER_MSVC
#include <arm64_neon.h>
#else
#include <arm_neon.h>
#endif

namespace hwysha {
namespace detail {
namespace {

// One round from state a into state e, with round constant rc. Lane
// B[x, y] comes from A[x', y'] with x = y', y = 2x' + 3y' (pi).
HWYSHA_TARGET_ARM_SHA3 HWYSHA_INLINE void Round(const uint64x2_t* a,
                                                uint64x2_t* e, uint64_t rc) {
  // theta (3.2.1): column parities C[x] with eor3, and D[x] with rax1.
  const uint64x2_t c0 = veor3q_u64(veor3q_u64(a[0], a[5], a[10]), a[15], a[20]);
  const uint64x2_t c1 = veor3q_u64(veor3q_u64(a[1], a[6], a[11]), a[16], a[21]);
  const uint64x2_t c2 = veor3q_u64(veor3q_u64(a[2], a[7], a[12]), a[17], a[22]);
  const uint64x2_t c3 = veor3q_u64(veor3q_u64(a[3], a[8], a[13]), a[18], a[23]);
  const uint64x2_t c4 = veor3q_u64(veor3q_u64(a[4], a[9], a[14]), a[19], a[24]);
  const uint64x2_t d0 = vrax1q_u64(c4, c1);
  const uint64x2_t d1 = vrax1q_u64(c0, c2);
  const uint64x2_t d2 = vrax1q_u64(c1, c3);
  const uint64x2_t d3 = vrax1q_u64(c2, c4);
  const uint64x2_t d4 = vrax1q_u64(c3, c0);
  uint64x2_t b0, b1, b2, b3, b4;

  // Output row 0: theta and rho (xar), pi, then chi (bcax) and iota.
  b0 = veorq_u64(a[0], d0);
  b1 = vxarq_u64(a[6], d1, 20);   // rotl 44
  b2 = vxarq_u64(a[12], d2, 21);  // rotl 43
  b3 = vxarq_u64(a[18], d3, 43);  // rotl 21
  b4 = vxarq_u64(a[24], d4, 50);  // rotl 14
  e[0] = vbcaxq_u64(b0, b2, b1);
  e[1] = vbcaxq_u64(b1, b3, b2);
  e[2] = vbcaxq_u64(b2, b4, b3);
  e[3] = vbcaxq_u64(b3, b0, b4);
  e[4] = vbcaxq_u64(b4, b1, b0);
  e[0] = veorq_u64(e[0], vdupq_n_u64(rc));

  // Output row 1: theta and rho (xar), pi, then chi (bcax).
  b0 = vxarq_u64(a[3], d3, 36);   // rotl 28
  b1 = vxarq_u64(a[9], d4, 44);   // rotl 20
  b2 = vxarq_u64(a[10], d0, 61);  // rotl 3
  b3 = vxarq_u64(a[16], d1, 19);  // rotl 45
  b4 = vxarq_u64(a[22], d2, 3);   // rotl 61
  e[5] = vbcaxq_u64(b0, b2, b1);
  e[6] = vbcaxq_u64(b1, b3, b2);
  e[7] = vbcaxq_u64(b2, b4, b3);
  e[8] = vbcaxq_u64(b3, b0, b4);
  e[9] = vbcaxq_u64(b4, b1, b0);

  // Output row 2: theta and rho (xar), pi, then chi (bcax).
  b0 = vxarq_u64(a[1], d1, 63);   // rotl 1
  b1 = vxarq_u64(a[7], d2, 58);   // rotl 6
  b2 = vxarq_u64(a[13], d3, 39);  // rotl 25
  b3 = vxarq_u64(a[19], d4, 56);  // rotl 8
  b4 = vxarq_u64(a[20], d0, 46);  // rotl 18
  e[10] = vbcaxq_u64(b0, b2, b1);
  e[11] = vbcaxq_u64(b1, b3, b2);
  e[12] = vbcaxq_u64(b2, b4, b3);
  e[13] = vbcaxq_u64(b3, b0, b4);
  e[14] = vbcaxq_u64(b4, b1, b0);

  // Output row 3: theta and rho (xar), pi, then chi (bcax).
  b0 = vxarq_u64(a[4], d4, 37);   // rotl 27
  b1 = vxarq_u64(a[5], d0, 28);   // rotl 36
  b2 = vxarq_u64(a[11], d1, 54);  // rotl 10
  b3 = vxarq_u64(a[17], d2, 49);  // rotl 15
  b4 = vxarq_u64(a[23], d3, 8);   // rotl 56
  e[15] = vbcaxq_u64(b0, b2, b1);
  e[16] = vbcaxq_u64(b1, b3, b2);
  e[17] = vbcaxq_u64(b2, b4, b3);
  e[18] = vbcaxq_u64(b3, b0, b4);
  e[19] = vbcaxq_u64(b4, b1, b0);

  // Output row 4: theta and rho (xar), pi, then chi (bcax).
  b0 = vxarq_u64(a[2], d2, 2);    // rotl 62
  b1 = vxarq_u64(a[8], d3, 9);    // rotl 55
  b2 = vxarq_u64(a[14], d4, 25);  // rotl 39
  b3 = vxarq_u64(a[15], d0, 23);  // rotl 41
  b4 = vxarq_u64(a[21], d1, 62);  // rotl 2
  e[20] = vbcaxq_u64(b0, b2, b1);
  e[21] = vbcaxq_u64(b1, b3, b2);
  e[22] = vbcaxq_u64(b2, b4, b3);
  e[23] = vbcaxq_u64(b3, b0, b4);
  e[24] = vbcaxq_u64(b4, b1, b0);
}

}  // namespace

HWYSHA_TARGET_ARM_SHA3 void KeccakPermuteArmv8(uint64_t state[25]) {
  uint64x2_t a[25], e[25];
  for (int i = 0; i < 25; ++i) a[i] = vdupq_n_u64(state[i]);
  for (int round = 0; round < 24; round += 2) {
    Round(a, e, kKeccakRoundConstants[round]);
    Round(e, a, kKeccakRoundConstants[round + 1]);
  }
  for (int i = 0; i < 25; ++i) state[i] = vgetq_lane_u64(a[i], 0);
}

}  // namespace detail
}  // namespace hwysha

#endif  // HWYSHA_HAVE_KECCAK_ARM
