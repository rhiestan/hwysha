// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// SHA-512 compression with the ARMv8.2 SHA512 instructions (FEAT_SHA512),
// available on Apple M1 and later, Arm Neoverse N2/V1 and later (AWS
// Graviton 3+, Microsoft Cobalt 100, Google Axion), recent Snapdragon.
//
// The instructions process two rounds at a time on 128-bit vectors of two
// 64-bit words:
//
//   sha512h   X, FG, DE, WK   first half of two rounds (the "T1" part)
//   sha512h2  X, CD, AB       second half ("T2" part), producing new A, B
//   sha512su0 W0, W1          first half of the message schedule
//   sha512su1 X, W7, W45      second half
//
// The eight state words live in four vectors (AB, CD, EF, GH) plus a fifth
// that receives the new value. Rather than moving data, each double round
// renames the five registers; after five double rounds the names are back
// where they started. This is the scheme of the Linux kernel's
// arch/arm64/crypto/sha512-ce-core.S, written here with ACLE intrinsics.

#include "internal.h"

#if HWYSHA_HAVE_SHA512_ARM

#if HWY_COMPILER_MSVC
#include <arm64_neon.h>
#else
#include <arm_neon.h>
#endif

#include <utility>  // std::integer_sequence

namespace hwysha {
namespace detail {
namespace {

// Register renaming: for double round i, the roles of the five state
// vectors are s[kRoles[i % 5][0..4]]. Role 0 holds the current AB pair,
// 1 = CD, 2 = EF, 3 = GH (overwritten with the new AB), 4 receives the new EF.
constexpr int kRoles[5][5] = {
    {0, 1, 2, 3, 4}, {3, 0, 4, 2, 1}, {2, 3, 1, 4, 0},
    {4, 2, 0, 1, 3}, {1, 4, 3, 0, 2},
};

struct Sha512Armv8State {
  uint64x2_t s[5];  // state vectors, see kRoles
  uint64x2_t w[8];  // message words W[2n], W[2n+1] in w[n % 8]
};

// Rounds 2i and 2i+1, plus (for i < 32) the schedule of W[2i+16], W[2i+17],
// which replace W[2i], W[2i+1] in w[i % 8].
template <int I>
HWYSHA_TARGET_ARM_SHA512 HWYSHA_INLINE void DoubleRound(Sha512Armv8State& st) {
  constexpr int ab = kRoles[I % 5][0];
  constexpr int cd = kRoles[I % 5][1];
  constexpr int ef = kRoles[I % 5][2];
  constexpr int gh = kRoles[I % 5][3];
  constexpr int out = kRoles[I % 5][4];
  uint64x2_t* s = st.s;
  uint64x2_t& w = st.w[I % 8];

  // W + K for both rounds, in the swapped lane order sha512h expects.
  uint64x2_t wk = vaddq_u64(w, vld1q_u64(kSha512K + 2 * I));
  wk = vextq_u64(wk, wk, 1);
  const uint64x2_t fg = vextq_u64(s[ef], s[gh], 1);
  const uint64x2_t de = vextq_u64(s[cd], s[ef], 1);
  s[gh] = vaddq_u64(s[gh], wk);

  if constexpr (I < 32) {
    // W[2i+16..17] = s1(W[2i+14..15]) + W[2i+9..10] + s0(W[2i+1..2]) + W[2i..1]
    const uint64x2_t w9_10 =
        vextq_u64(st.w[(I + 4) % 8], st.w[(I + 5) % 8], 1);
    w = vsha512su0q_u64(w, st.w[(I + 1) % 8]);
    s[gh] = vsha512hq_u64(s[gh], fg, de);
    w = vsha512su1q_u64(w, st.w[(I + 7) % 8], w9_10);
  } else {
    s[gh] = vsha512hq_u64(s[gh], fg, de);
  }
  s[out] = vaddq_u64(s[cd], s[gh]);
  s[gh] = vsha512h2q_u64(s[gh], s[cd], s[ab]);
}

template <int... I>
HWYSHA_TARGET_ARM_SHA512 HWYSHA_INLINE void AllRounds(
    Sha512Armv8State& st, std::integer_sequence<int, I...>) {
  (DoubleRound<I>(st), ...);  // C++17 fold: I = 0, 1, ..., 39 in order
}

}  // namespace

HWYSHA_TARGET_ARM_SHA512 void Sha512BlocksArmv8(uint64_t state[8],
                                                const uint8_t* blocks,
                                                size_t num_blocks) {
  Sha512Armv8State st;
  uint64x2_t h[4];
  for (int i = 0; i < 4; ++i) h[i] = vld1q_u64(state + 2 * i);

  for (; num_blocks != 0; --num_blocks, blocks += 128) {
    for (int i = 0; i < 4; ++i) st.s[i] = h[i];
    // The 16 message words; each 64-bit word is big-endian in memory.
    for (int i = 0; i < 8; ++i) {
      st.w[i] = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(blocks + 16 * i)));
    }
    // 40 double rounds = 8 full cycles of the renaming, so s[0..3] are again
    // AB, CD, EF, GH at the end.
    AllRounds(st, std::make_integer_sequence<int, 40>());
    // Compute the intermediate hash value (FIPS 180-4 6.4.2 step 4).
    for (int i = 0; i < 4; ++i) h[i] = vaddq_u64(h[i], st.s[i]);
  }

  for (int i = 0; i < 4; ++i) vst1q_u64(state + 2 * i, h[i]);
}

}  // namespace detail
}  // namespace hwysha

#endif  // HWYSHA_HAVE_SHA512_ARM
