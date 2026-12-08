// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// SHA-256 compression with the ARMv8 Cryptographic Extension (FEAT_SHA256),
// available on practically all 64-bit ARM application processors (Apple
// M-series, AWS Graviton, Ampere, Microsoft Cobalt, Snapdragon, ...).
//
// The instructions keep the state as two vectors ABCD and EFGH (A in lane 0),
// which matches the memory order of H0..H7:
//
//   sha256h   ABCD, EFGH, WK   four rounds, returns the new ABCD
//   sha256h2  EFGH, ABCD, WK   the same four rounds, returns the new EFGH
//                              (needs the *old* ABCD)
//   sha256su0 W0, W1           first half of the message schedule
//   sha256su1 X, W2, W3        second half
//
// For groups of four message words Wn = W[4n .. 4n+3] the schedule of
// FIPS 180-4 6.2.2 step 1 becomes
//
//   Wn = sha256su1(sha256su0(W(n-4), W(n-3)), W(n-2), W(n-1)).

#include "internal.h"

#if HWYSHA_HAVE_SHA256_ARM

#if HWY_COMPILER_MSVC
#include <arm64_neon.h>
#else
#include <arm_neon.h>
#endif

#include <utility>  // std::integer_sequence

namespace hwysha {
namespace detail {
namespace {

struct Sha256Armv8State {
  uint32x4_t abcd;
  uint32x4_t efgh;
  uint32x4_t w[4];  // w[n % 4] holds group n
};

// Four rounds 4g .. 4g+3 and, while groups 4..15 remain to be computed, the
// schedule of group g+4 (which replaces group g in w[]).
template <int G>
HWYSHA_TARGET_ARM_SHA2 HWYSHA_INLINE void FourRounds(Sha256Armv8State& s) {
  uint32x4_t& w = s.w[G % 4];
  const uint32x4_t wk = vaddq_u32(w, vld1q_u32(kSha256K + 4 * G));

  const uint32x4_t abcd_old = s.abcd;
  s.abcd = vsha256hq_u32(s.abcd, s.efgh, wk);
  s.efgh = vsha256h2q_u32(s.efgh, abcd_old, wk);

  if constexpr (G <= 11) {
    // Group G+4 from groups G .. G+3; it takes the slot of group G.
    w = vsha256su1q_u32(vsha256su0q_u32(w, s.w[(G + 1) % 4]),
                        s.w[(G + 2) % 4], s.w[(G + 3) % 4]);
  }
}

template <int... G>
HWYSHA_TARGET_ARM_SHA2 HWYSHA_INLINE void AllRounds(
    Sha256Armv8State& s, std::integer_sequence<int, G...>) {
  (FourRounds<G>(s), ...);  // C++17 fold: G = 0, 1, ..., 15 in order
}

}  // namespace

HWYSHA_TARGET_ARM_SHA2 void Sha256BlocksArmv8(uint32_t state[8],
                                              const uint8_t* blocks,
                                              size_t num_blocks) {
  Sha256Armv8State s;
  s.abcd = vld1q_u32(state);
  s.efgh = vld1q_u32(state + 4);

  for (; num_blocks != 0; --num_blocks, blocks += 64) {
    const uint32x4_t abcd_saved = s.abcd;
    const uint32x4_t efgh_saved = s.efgh;
    // Groups 0..3 are the message block itself; each 32-bit word is
    // big-endian in memory. All four are needed for the schedule of group 4.
    for (int i = 0; i < 4; ++i) {
      s.w[i] = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blocks + 16 * i)));
    }
    AllRounds(s, std::make_integer_sequence<int, 16>());
    // Compute the intermediate hash value (6.2.2 step 4).
    s.abcd = vaddq_u32(s.abcd, abcd_saved);
    s.efgh = vaddq_u32(s.efgh, efgh_saved);
  }

  vst1q_u32(state, s.abcd);
  vst1q_u32(state + 4, s.efgh);
}

}  // namespace detail
}  // namespace hwysha

#endif  // HWYSHA_HAVE_SHA256_ARM
