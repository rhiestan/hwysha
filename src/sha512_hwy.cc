// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// SHA-512 compression for CPUs without SHA-512 instructions, built with
// Google Highway: the message schedule runs on SIMD vectors, the rounds on
// scalar registers.
//
// Why split the work this way? The 80 rounds form one long dependency chain
// (each round needs the previous round's a and e), so SIMD cannot speed up
// the rounds themselves. The message schedule, however, is independent of
// the rounds and can be computed two words at a time. Moving it to vector
// units shortens the scalar instruction stream by about a third, and the
// CPU overlaps the vector and scalar work.
//
// This file is compiled once per Highway target (SSE2 ... AVX-512, NEON,
// SVE, ...) via hwy/foreach_target.h; HWY_DYNAMIC_DISPATCH picks the best
// one at run time. Each compilation uses that target's instruction set for
// the scalar code as well, e.g. BMI2 `rorx` rotations on AVX2 and later.

#undef HWY_TARGET_INCLUDE
#define HWY_TARGET_INCLUDE "sha512_hwy.cc"
#include "hwy/foreach_target.h"  // IWYU pragma: keep
#include "hwy/highway.h"
#include "internal.h"

#if HWY_COMPILER_MSVC && HWY_ARCH_X86_64 && HWY_TARGET <= HWY_AVX2
#include <immintrin.h>  // _rorx_u64
#endif

HWY_BEFORE_NAMESPACE();
namespace hwysha {
namespace detail {
namespace HWY_NAMESPACE {
namespace {

namespace hn = hwy::HWY_NAMESPACE;

// Two 64-bit lanes: exactly one pair of message words. FixedTag works on
// every target, including scalable vectors (SVE, RVV).
using D = hn::FixedTag<uint64_t, 2>;
using V = hn::Vec<D>;

// ---------------------------------------------------------------- schedule

// FIPS 180-4 4.1.3, applied to two words at once.
HWY_INLINE V SmallSigma0(V x) {
  return hn::Xor3(hn::RotateRight<1>(x), hn::RotateRight<8>(x),
                  hn::ShiftRight<7>(x));
}
HWY_INLINE V SmallSigma1(V x) {
  return hn::Xor3(hn::RotateRight<19>(x), hn::RotateRight<61>(x),
                  hn::ShiftRight<6>(x));
}

// The 16 most recent message words as eight pairs; pair n = W[2n], W[2n+1]
// lives in slot n % 8. Slot indices are template parameters, so with the
// array version all of them are compile-time constants and the compiler
// keeps the eight vectors in registers.
//
// SVE and RVV vector types are "sizeless": they cannot be array elements or
// class members. On those targets the pairs live in memory instead and are
// loaded when used; this is the only difference.
//
// Access goes through Get<J>/Set<J> rather than a class so that no
// constructor is involved: Highway compiles only functions, not implicit
// special members, for the current target, and GCC/Clang refuse to inline
// vector code into a function compiled for a lesser target.
#if HWY_TARGET_IS_SVE || HWY_TARGET == HWY_RVV
struct Schedule {
  HWY_ALIGN uint64_t words[16];
};
template <int J>
HWY_INLINE V Get(const Schedule& w) {
  return hn::Load(D(), w.words + 2 * J);
}
template <int J>
HWY_INLINE void Set(Schedule& w, V v) {
  hn::Store(v, D(), w.words + 2 * J);
}
#else
using Schedule = V[8];
template <int J>
HWY_INLINE V Get(const Schedule& w) {
  return w[J];
}
template <int J>
HWY_INLINE void Set(Schedule& w, V v) {
  w[J] = v;
}
#endif

// Pair n of the schedule for n >= 8 (6.4.2 step 1):
//   W[t] = s1(W[t-2]) + W[t-7] + s0(W[t-15]) + W[t-16],  t = 2n, 2n+1
// W[t-2] and W[t-16] are whole pairs; W[t-7] and W[t-15] straddle two pairs
// and are assembled with CombineShiftRightBytes. The new pair replaces pair
// n-8 in slot J = n % 8.
template <int J>
HWY_INLINE void SchedulePair(Schedule& w) {
  const D d;
  const V w2 = Get<(J + 7) % 8>(w);  // pair n-1
  const V w7 = hn::CombineShiftRightBytes<8>(d, Get<(J + 5) % 8>(w),
                                             Get<(J + 4) % 8>(w));
  const V w15 =
      hn::CombineShiftRightBytes<8>(d, Get<(J + 1) % 8>(w), Get<J>(w));
  Set<J>(w, hn::Add(hn::Add(SmallSigma1(w2), w7),
                    hn::Add(SmallSigma0(w15), Get<J>(w))));
}

// Stores W + K of pair n (in slot J) for the scalar rounds.
template <int J>
HWY_INLINE void StoreWK(const Schedule& w, size_t n, uint64_t* wk) {
  const D d;
  hn::Store(hn::Add(Get<J>(w), hn::Load(d, kSha512K + 2 * n)), d, wk + 2 * n);
}

// Loads message words 2J, 2J+1 (big-endian in memory) into slot J.
template <int J>
HWY_INLINE void LoadMessage(Schedule& w, const uint8_t* block) {
  const hn::Repartition<uint8_t, D> d8;
  Set<J>(w,
         hn::ReverseLaneBytes(hn::BitCast(D(), hn::LoadU(d8, block + 16 * J))));
}

// Pairs n .. n+3 (n % 8 == J) of the schedule, as W + K.
template <int J>
HWY_INLINE void ScheduleFourPairs(Schedule& w, size_t n, uint64_t* wk) {
  SchedulePair<J + 0>(w);
  StoreWK<J + 0>(w, n + 0, wk);
  SchedulePair<J + 1>(w);
  StoreWK<J + 1>(w, n + 1, wk);
  SchedulePair<J + 2>(w);
  StoreWK<J + 2>(w, n + 2, wk);
  SchedulePair<J + 3>(w);
  StoreWK<J + 3>(w, n + 3, wk);
}

// ---------------------------------------------------------------- rounds

// Rotate right by the compile-time constant N.
template <int N>
HWY_INLINE uint64_t Rot(uint64_t x) {
#if HWY_COMPILER_MSVC && HWY_ARCH_X86_64 && HWY_TARGET <= HWY_AVX2
  // BMI2 rotate: does not modify flags and writes to a separate destination,
  // which saves register copies. GCC and Clang would emit it from RotR64 too,
  // but MSVC only does so when asked explicitly.
  return _rorx_u64(x, N);
#else
  return RotR64(x, N);
#endif
}

// One round of 6.4.2 step 3, with W[t] + K[t] precomputed.
//
// Instead of moving all eight working variables each round (h = g, g = f,
// ...), the caller rotates the *names*: the variable passed as h receives
// the new a, the one passed as d the new e. Calling Round eight times with
// the arguments shifted by one position returns every name to its role.
//
// Two standard reformulations of the logical functions (4.1.3) save
// instructions:
//   Ch(e, f, g)  = ((f ^ g) & e) ^ g
//   Maj(a, b, c) = ((a ^ b) & (b ^ c)) ^ b, where b ^ c is the previous
//                  round's a ^ b, carried in `bc`.
HWY_INLINE void Round(uint64_t a, uint64_t b, uint64_t& d, uint64_t e,
                      uint64_t f, uint64_t g, uint64_t& h, uint64_t wk,
                      uint64_t& bc) {
  const uint64_t s1 = Rot<14>(e) ^ Rot<18>(e) ^ Rot<41>(e);
  const uint64_t ch = ((f ^ g) & e) ^ g;
  // t1 = h + s1 + ch + wk. s1 is the last input to be ready, so it is added
  // last: then only one addition separates s1 from the next round's e, the
  // critical path of SHA-2.
  const uint64_t hkc = h + wk + ch;
  const uint64_t t1 = hkc + s1;
  const uint64_t s0 = Rot<28>(a) ^ Rot<34>(a) ^ Rot<39>(a);
  const uint64_t ab = a ^ b;
  const uint64_t maj = (ab & bc) ^ b;
  bc = ab;              // is b ^ c in the next round
  d = (d + hkc) + s1;   // becomes e of the next round
  h = t1 + (s0 + maj);  // becomes a of the next round
}

// Eight rounds with W + K from wk[0..7]. After eight rounds every name is
// back in its role.
HWY_INLINE void EightRounds(uint64_t& a, uint64_t& b, uint64_t& c, uint64_t& d,
                            uint64_t& e, uint64_t& f, uint64_t& g, uint64_t& h,
                            uint64_t& bc, const uint64_t* wk) {
  Round(a, b, d, e, f, g, h, wk[0], bc);
  Round(h, a, c, d, e, f, g, wk[1], bc);
  Round(g, h, b, c, d, e, f, wk[2], bc);
  Round(f, g, a, b, c, d, e, wk[3], bc);
  Round(e, f, h, a, b, c, d, wk[4], bc);
  Round(d, e, g, h, a, b, c, wk[5], bc);
  Round(c, d, f, g, h, a, b, wk[6], bc);
  Round(b, c, e, f, g, h, a, wk[7], bc);
}

}  // namespace

void Sha512BlocksHwy(uint64_t* HWY_RESTRICT state,
                     const uint8_t* HWY_RESTRICT blocks, size_t num_blocks) {
  HWY_ALIGN uint64_t wk[80];
  for (; num_blocks != 0; --num_blocks, blocks += 128) {
    // The 16 message words; each is big-endian in memory.
    Schedule w;
    LoadMessage<0>(w, blocks);
    LoadMessage<1>(w, blocks);
    LoadMessage<2>(w, blocks);
    LoadMessage<3>(w, blocks);
    LoadMessage<4>(w, blocks);
    LoadMessage<5>(w, blocks);
    LoadMessage<6>(w, blocks);
    LoadMessage<7>(w, blocks);
    // W + K for rounds 0..15; the rest is computed during the rounds.
    StoreWK<0>(w, 0, wk);
    StoreWK<1>(w, 1, wk);
    StoreWK<2>(w, 2, wk);
    StoreWK<3>(w, 3, wk);
    StoreWK<4>(w, 4, wk);
    StoreWK<5>(w, 5, wk);
    StoreWK<6>(w, 6, wk);
    StoreWK<7>(w, 7, wk);

    // 6.4.2 steps 2-4. Each iteration runs 16 rounds and, interleaved with
    // them, computes the W + K values needed 16 rounds later. Keeping vector
    // schedule work and scalar rounds close together lets the CPU execute
    // both in parallel; a separate schedule pass is much slower.
    uint64_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint64_t e = state[4], f = state[5], g = state[6], h = state[7];
    uint64_t bc = b ^ c;
    for (size_t t = 0; t < 80; t += 16) {
      const size_t n = t / 2 + 8;  // first pair to schedule
      if (t < 64) ScheduleFourPairs<0>(w, n, wk);
      EightRounds(a, b, c, d, e, f, g, h, bc, wk + t);
      if (t < 64) ScheduleFourPairs<4>(w, n + 4, wk);
      EightRounds(a, b, c, d, e, f, g, h, bc, wk + t + 8);
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
  }
}

}  // namespace HWY_NAMESPACE
}  // namespace detail
}  // namespace hwysha
HWY_AFTER_NAMESPACE();

#if HWY_ONCE
namespace hwysha {
namespace detail {

HWY_EXPORT(Sha512BlocksHwy);

void Sha512BlocksHighway(uint64_t state[8], const uint8_t* blocks,
                         size_t num_blocks) {
  HWY_DYNAMIC_DISPATCH(Sha512BlocksHwy)(state, blocks, num_blocks);
}

bool Sha512HighwayWorthwhile() {
  // The best target compiled into this file that the CPU supports (lower
  // bits are better targets). EMU128 emulates vectors with arrays in memory,
  // e.g. on MSVC for ARM64, and is much slower than the scalar kernel.
  const int64_t targets = hwy::SupportedTargets() & HWY_TARGETS;
  const int64_t best = targets & -targets;
  return best != HWY_EMU128 && best != HWY_SCALAR;
}

}  // namespace detail
}  // namespace hwysha
#endif  // HWY_ONCE
