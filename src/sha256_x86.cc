// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// SHA-256 compression with the x86 SHA extensions ("SHA-NI"), available on
// AMD Zen and later, Intel Goldmont, Ice Lake and later.
//
// The instructions work on the state split into two vectors, ABEF and CDGH
// (A in the highest lane):
//
//   sha256rnds2 CDGH, ABEF, WK   two rounds; WK holds W[t] + K[t] for those
//                                two rounds in its low 64 bits, and returns
//                                the new ABEF ("CDGH" input becomes "ABEF")
//   sha256msg1  W0, W1           first half of the message schedule
//   sha256msg2  W, W3            second half
//
// With 4 message words per vector, the schedule recurrence of FIPS 180-4
// 6.2.2 step 1, W[t] = s1(W[t-2]) + W[t-7] + s0(W[t-15]) + W[t-16], becomes,
// for groups of four words Wn = W[4n .. 4n+3]:
//
//   Wn = sha256msg2(sha256msg1(W(n-4), W(n-3)) + alignr(W(n-1), W(n-2), 4),
//                   W(n-1))
//
// where alignr(...) supplies W[t-7]. The kernel interleaves this computation
// with the rounds, as recommended in Intel's "Intel SHA Extensions" white
// paper (Gulley et al., 2013).

#include "internal.h"

#if HWYSHA_HAVE_SHA256_X86

#include <immintrin.h>

#include <utility>  // std::integer_sequence

namespace hwysha {
namespace detail {
namespace {

// Working set of one block: the state in the instruction's layout and the
// four most recent groups of message words.
struct Sha256NiState {
  __m128i abef;
  __m128i cdgh;
  __m128i w[4];  // w[n % 4] holds group n (or its partial schedule)
};

// Four rounds 4g .. 4g+3, plus the schedule work that is due at this point.
// `G` is a template parameter so that every array index is a compile-time
// constant and the w[] array lives entirely in registers.
template <int G>
HWYSHA_TARGET_X86_SHA HWYSHA_INLINE void FourRounds(Sha256NiState& s,
                                                    const uint8_t* block) {
  // Each 32-bit word is big-endian in memory: reverse the bytes in each lane.
  const __m128i kByteSwap =
      _mm_set_epi64x(0x0c0d0e0f08090a0bLL, 0x0405060700010203LL);

  __m128i& w = s.w[G % 4];
  if constexpr (G < 4) {
    w = _mm_shuffle_epi8(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(block + 16 * G)),
        kByteSwap);
  }
  const __m128i wk = _mm_add_epi32(
      w, _mm_load_si128(reinterpret_cast<const __m128i*>(kSha256K + 4 * G)));

  // Rounds 4G, 4G+1.
  s.cdgh = _mm_sha256rnds2_epu32(s.cdgh, s.abef, wk);

  // Complete group G+1 (for 4 <= G+1 <= 15): it already holds
  // sha256msg1(W(G-3), W(G-2)) from the call with G-2.
  if constexpr (G >= 3 && G <= 14) {
    __m128i& next = s.w[(G + 1) % 4];
    next = _mm_add_epi32(next, _mm_alignr_epi8(w, s.w[(G + 3) % 4], 4));
    next = _mm_sha256msg2_epu32(next, w);
  }

  // Rounds 4G+2, 4G+3: the next two W+K values are in the high half.
  s.abef = _mm_sha256rnds2_epu32(s.abef, s.cdgh, _mm_shuffle_epi32(wk, 0x0E));

  // Start group G+3 (for 4 <= G+3 <= 15) in the slot of group G-1, which is
  // no longer needed: sha256msg1(W(G-1), W(G)).
  if constexpr (G >= 1 && G <= 12) {
    __m128i& later = s.w[(G + 3) % 4];
    later = _mm_sha256msg1_epu32(later, w);
  }
}

template <int... G>
HWYSHA_TARGET_X86_SHA HWYSHA_INLINE void AllRounds(
    Sha256NiState& s, const uint8_t* block, std::integer_sequence<int, G...>) {
  (FourRounds<G>(s, block), ...);  // C++17 fold: G = 0, 1, ..., 15 in order
}

}  // namespace

HWYSHA_TARGET_X86_SHA void Sha256BlocksShaNi(uint32_t state[8],
                                             const uint8_t* blocks,
                                             size_t num_blocks) {
  // Convert H0..H7 (memory order A B C D E F G H) into ABEF / CDGH, with A
  // and C in the highest lane.
  const __m128i dcba = _mm_loadu_si128(reinterpret_cast<__m128i*>(state));
  const __m128i hgfe = _mm_loadu_si128(reinterpret_cast<__m128i*>(state + 4));
  const __m128i cdab = _mm_shuffle_epi32(dcba, 0xB1);
  const __m128i efgh = _mm_shuffle_epi32(hgfe, 0x1B);
  Sha256NiState s;
  s.abef = _mm_alignr_epi8(cdab, efgh, 8);
  s.cdgh = _mm_blend_epi16(efgh, cdab, 0xF0);

  for (; num_blocks != 0; --num_blocks, blocks += 64) {
    const __m128i abef_saved = s.abef;
    const __m128i cdgh_saved = s.cdgh;
    AllRounds(s, blocks, std::make_integer_sequence<int, 16>());
    // Compute the intermediate hash value (6.2.2 step 4).
    s.abef = _mm_add_epi32(s.abef, abef_saved);
    s.cdgh = _mm_add_epi32(s.cdgh, cdgh_saved);
  }

  // Convert back to A B C D E F G H.
  const __m128i feba = _mm_shuffle_epi32(s.abef, 0x1B);
  const __m128i dchg = _mm_shuffle_epi32(s.cdgh, 0xB1);
  _mm_storeu_si128(reinterpret_cast<__m128i*>(state),
                   _mm_blend_epi16(feba, dchg, 0xF0));      // D C B A
  _mm_storeu_si128(reinterpret_cast<__m128i*>(state + 4),
                   _mm_alignr_epi8(dchg, feba, 8));         // H G F E
}

}  // namespace detail
}  // namespace hwysha

#endif  // HWYSHA_HAVE_SHA256_X86
