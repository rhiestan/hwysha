// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// SHA-512 compression with the x86 SHA512 extension, available on Intel
// Arrow Lake, Lunar Lake and later. The instructions are the 64-bit
// counterparts of SHA-NI (see sha256_x86.cc), on 256-bit vectors:
//
//   vsha512rnds2 CDGH, ABEF, WK   two rounds; WK holds W[t] + K[t] for those
//                                 two rounds in its two 64-bit lanes, and
//                                 returns the new ABEF
//   vsha512msg1  W0, W1           first half of the message schedule; uses
//                                 only the lowest word of W1
//   vsha512msg2  W, W3            second half
//
// ABEF and CDGH hold A (or C) in the highest lane. With four message words
// per vector, the schedule recurrence of FIPS 180-4 6.4.2 step 1,
// W[t] = s1(W[t-2]) + W[t-7] + s0(W[t-15]) + W[t-16], becomes, for groups of
// four words Wn = W[4n .. 4n+3]:
//
//   Wn = vsha512msg2(vsha512msg1(W(n-4), W(n-3)) + W[4n-7 .. 4n-4], W(n-1))
//
// where W[4n-7 .. 4n-4] = the upper three words of W(n-2) and the lowest
// word of W(n-1). As in the SHA-256 kernel, the schedule is interleaved with
// the rounds.

#include "internal.h"

#if HWYSHA_HAVE_SHA512_X86

#include <immintrin.h>

#include <utility>  // std::integer_sequence

namespace hwysha {
namespace detail {
namespace {

// Working set of one block: the state in the instruction's layout and the
// four most recent groups of message words.
struct Sha512NiState {
  __m256i abef;
  __m256i cdgh;
  __m256i w[4];  // w[n % 4] holds group n (or its partial schedule)
};

// W[4n-7 .. 4n-4] from groups n-2 (`older`) and n-1 (`newer`): the upper
// three words of `older` followed by the lowest word of `newer`.
HWYSHA_TARGET_X86_SHA512 HWYSHA_INLINE __m256i Words7Back(__m256i older,
                                                          __m256i newer) {
  // blend: [newer0, older1, older2, older3]; rotate lanes down by one.
  return _mm256_permute4x64_epi64(_mm256_blend_epi32(older, newer, 0x03), 0x39);
}

// Four rounds 4G .. 4G+3, plus the schedule work that is due at this point.
// `G` is a template parameter so that every array index is a compile-time
// constant and the w[] array lives entirely in registers.
template <int G>
HWYSHA_TARGET_X86_SHA512 HWYSHA_INLINE void FourRounds(Sha512NiState& s,
                                                       const uint8_t* block) {
  __m256i& w = s.w[G % 4];
  if constexpr (G < 4) {
    // Each 64-bit word is big-endian in memory: reverse the bytes in each
    // lane (the shuffle works within 128-bit halves).
    const __m256i kByteSwap =
        _mm256_set_epi64x(0x08090a0b0c0d0e0fLL, 0x0001020304050607LL,
                          0x08090a0b0c0d0e0fLL, 0x0001020304050607LL);
    w = _mm256_shuffle_epi8(
        _mm256_loadu_si256(reinterpret_cast<const __m256i*>(block + 32 * G)),
        kByteSwap);
  }
  const __m256i wk = _mm256_add_epi64(
      w,
      _mm256_loadu_si256(reinterpret_cast<const __m256i*>(kSha512K + 4 * G)));

  // Rounds 4G, 4G+1.
  s.cdgh = _mm256_sha512rnds2_epi64(s.cdgh, s.abef, _mm256_castsi256_si128(wk));

  // Complete group G+1 (for 4 <= G+1 <= 19): it already holds
  // vsha512msg1(W(G-3), W(G-2)) from the call with G-2.
  if constexpr (G >= 3 && G <= 18) {
    __m256i& next = s.w[(G + 1) % 4];
    next = _mm256_add_epi64(next, Words7Back(s.w[(G + 3) % 4], w));
    next = _mm256_sha512msg2_epi64(next, w);
  }

  // Rounds 4G+2, 4G+3: the next two W+K values are in the high half.
  s.abef =
      _mm256_sha512rnds2_epi64(s.abef, s.cdgh, _mm256_extracti128_si256(wk, 1));

  // Start group G+3 (for 4 <= G+3 <= 19) in the slot of group G-1, which is
  // no longer needed: vsha512msg1(W(G-1), W(G)).
  if constexpr (G >= 1 && G <= 16) {
    __m256i& later = s.w[(G + 3) % 4];
    later = _mm256_sha512msg1_epi64(later, _mm256_castsi256_si128(w));
  }
}

template <int... G>
HWYSHA_TARGET_X86_SHA512 HWYSHA_INLINE void AllRounds(
    Sha512NiState& s, const uint8_t* block, std::integer_sequence<int, G...>) {
  (FourRounds<G>(s, block), ...);  // C++17 fold: G = 0, 1, ..., 19 in order
}

}  // namespace

HWYSHA_TARGET_X86_SHA512 void Sha512BlocksX86(uint64_t state[8],
                                              const uint8_t* blocks,
                                              size_t num_blocks) {
  // Convert H0..H7 (memory order A B C D E F G H) into ABEF / CDGH, with A
  // and C in the highest lane. Lane order is written lowest first.
  const __m256i abcd = _mm256_loadu_si256(reinterpret_cast<__m256i*>(state));
  const __m256i efgh =
      _mm256_loadu_si256(reinterpret_cast<__m256i*>(state + 4));
  Sha512NiState s;
  // [A B E F] and [C D G H], then reverse the lanes.
  s.abef = _mm256_permute4x64_epi64(_mm256_permute2x128_si256(abcd, efgh, 0x20),
                                    0x1B);
  s.cdgh = _mm256_permute4x64_epi64(_mm256_permute2x128_si256(abcd, efgh, 0x31),
                                    0x1B);

  for (; num_blocks != 0; --num_blocks, blocks += 128) {
    const __m256i abef_saved = s.abef;
    const __m256i cdgh_saved = s.cdgh;
    AllRounds(s, blocks, std::make_integer_sequence<int, 20>());
    // Compute the intermediate hash value (6.4.2 step 4).
    s.abef = _mm256_add_epi64(s.abef, abef_saved);
    s.cdgh = _mm256_add_epi64(s.cdgh, cdgh_saved);
  }

  // Convert back to A B C D E F G H.
  const __m256i abef = _mm256_permute4x64_epi64(s.abef, 0x1B);  // [A B E F]
  const __m256i cdgh = _mm256_permute4x64_epi64(s.cdgh, 0x1B);  // [C D G H]
  _mm256_storeu_si256(reinterpret_cast<__m256i*>(state),
                      _mm256_permute2x128_si256(abef, cdgh, 0x20));
  _mm256_storeu_si256(reinterpret_cast<__m256i*>(state + 4),
                      _mm256_permute2x128_si256(abef, cdgh, 0x31));
}

}  // namespace detail
}  // namespace hwysha

#endif  // HWYSHA_HAVE_SHA512_X86
