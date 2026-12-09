// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// SHA-256 compression for CPUs without SHA instructions (e.g. Intel client
// CPUs before Ice Lake), built with Google Highway: the message schedule
// runs on SIMD vectors, four words at a time, the rounds on scalar
// registers. The same split as sha512_hwy.cc, which explains the reasoning;
// this file only describes what differs.
//
// The difference is the schedule. A 128-bit vector holds four 32-bit words,
// but W[t+2] and W[t+3] depend on W[t] and W[t+1] through s1(W[t-2]), so
// the four words of a quad cannot be computed independently. s1 is
// therefore applied in two halves: first to W[t-2], W[t-1] (known), giving
// W[t], W[t+1]; then to those, giving W[t+2], W[t+3]. OpenSSL's SSSE3 and
// AVX code does the same.

#undef HWY_TARGET_INCLUDE
#define HWY_TARGET_INCLUDE "sha256_hwy.cc"
#include "hwy/foreach_target.h"  // IWYU pragma: keep
#include "hwy/highway.h"
#include "internal.h"

#if HWY_COMPILER_MSVC && HWY_ARCH_X86_64 && HWY_TARGET <= HWY_AVX2
#include <immintrin.h>  // _rorx_u32
#endif

HWY_BEFORE_NAMESPACE();
namespace hwysha {
namespace detail {
namespace HWY_NAMESPACE {
namespace {

namespace hn = hwy::HWY_NAMESPACE;

// Four 32-bit lanes: one quad of message words.
using D = hn::FixedTag<uint32_t, 4>;
using V = hn::Vec<D>;

// ---------------------------------------------------------------- schedule

// FIPS 180-4 4.1.2, applied to four words at once.
HWY_INLINE V SmallSigma0(V x) {
  return hn::Xor3(hn::RotateRight<7>(x), hn::RotateRight<18>(x),
                  hn::ShiftRight<3>(x));
}
HWY_INLINE V SmallSigma1(V x) {
  return hn::Xor3(hn::RotateRight<17>(x), hn::RotateRight<19>(x),
                  hn::ShiftRight<10>(x));
}

// The 16 most recent message words as four quads; quad n = W[4n..4n+3]
// lives in slot n % 4. See sha512_hwy.cc for why this is an array on most
// targets and memory on SVE and RVV, and why there is no class.
#if HWY_TARGET_IS_SVE || HWY_TARGET == HWY_RVV
struct Schedule {
  HWY_ALIGN uint32_t words[16];
};
template <int J>
HWY_INLINE V Get(const Schedule& w) {
  return hn::Load(D(), w.words + 4 * J);
}
template <int J>
HWY_INLINE void Set(Schedule& w, V v) {
  hn::Store(v, D(), w.words + 4 * J);
}
#else
using Schedule = V[4];
template <int J>
HWY_INLINE V Get(const Schedule& w) {
  return w[J];
}
template <int J>
HWY_INLINE void Set(Schedule& w, V v) {
  w[J] = v;
}
#endif

// Quad n of the schedule for n >= 4 (6.2.2 step 1):
//   W[t] = s1(W[t-2]) + W[t-7] + s0(W[t-15]) + W[t-16],  t = 4n .. 4n+3
// W[t-16] is a whole quad; W[t-7] and W[t-15] straddle two quads and are
// assembled with CombineShiftRightBytes. The new quad replaces quad n-4 in
// slot J = n % 4.
template <int J>
HWY_INLINE void ScheduleQuad(Schedule& w) {
  const D d;
  const V w7 = hn::CombineShiftRightBytes<4>(d, Get<(J + 3) % 4>(w),
                                             Get<(J + 2) % 4>(w));
  const V w15 =
      hn::CombineShiftRightBytes<4>(d, Get<(J + 1) % 4>(w), Get<J>(w));
  V x = hn::Add(hn::Add(SmallSigma0(w15), w7), Get<J>(w));
  // W[t-2] of the lower half is W[4n-2], W[4n-1]: the upper half of quad
  // n-1, moved down. The zeros shifted in stay zero, as s1(0) = 0.
  x = hn::Add(x, SmallSigma1(hn::ShiftRightLanes<2>(d, Get<(J + 3) % 4>(w))));
  // W[t-2] of the upper half is the lower half just computed, moved up.
  x = hn::Add(x, SmallSigma1(hn::ShiftLeftLanes<2>(d, x)));
  Set<J>(w, x);
}

// Stores W + K of quad n (in slot J) for the scalar rounds.
template <int J>
HWY_INLINE void StoreWK(const Schedule& w, size_t n, uint32_t* wk) {
  const D d;
  hn::Store(hn::Add(Get<J>(w), hn::Load(d, kSha256K + 4 * n)), d, wk + 4 * n);
}

// Loads message words 4J .. 4J+3 (big-endian in memory) into slot J.
template <int J>
HWY_INLINE void LoadMessage(Schedule& w, const uint8_t* block) {
  const hn::Repartition<uint8_t, D> d8;
  Set<J>(w,
         hn::ReverseLaneBytes(hn::BitCast(D(), hn::LoadU(d8, block + 16 * J))));
}

// Quads n, n+1 (n % 4 == J) of the schedule, as W + K.
template <int J>
HWY_INLINE void ScheduleTwoQuads(Schedule& w, size_t n, uint32_t* wk) {
  ScheduleQuad<J + 0>(w);
  StoreWK<J + 0>(w, n + 0, wk);
  ScheduleQuad<J + 1>(w);
  StoreWK<J + 1>(w, n + 1, wk);
}

// ---------------------------------------------------------------- rounds

// Rotate right by the compile-time constant N.
template <int N>
HWY_INLINE uint32_t Rot(uint32_t x) {
#if HWY_COMPILER_MSVC && HWY_ARCH_X86_64 && HWY_TARGET <= HWY_AVX2
  return _rorx_u32(x, N);  // see Rot in sha512_hwy.cc
#else
  return RotR32(x, N);
#endif
}

// One round of 6.2.2 step 3, with W[t] + K[t] precomputed. Rotating names
// instead of values, the Ch and Maj reformulations and the order of the
// additions are those of Round in sha512_hwy.cc.
HWY_INLINE void Round(uint32_t a, uint32_t b, uint32_t& d, uint32_t e,
                      uint32_t f, uint32_t g, uint32_t& h, uint32_t wk,
                      uint32_t& bc) {
  const uint32_t s1 = Rot<6>(e) ^ Rot<11>(e) ^ Rot<25>(e);
  const uint32_t ch = ((f ^ g) & e) ^ g;
  const uint32_t hkc = h + wk + ch;
  const uint32_t t1 = hkc + s1;
  const uint32_t s0 = Rot<2>(a) ^ Rot<13>(a) ^ Rot<22>(a);
  const uint32_t ab = a ^ b;
  const uint32_t maj = (ab & bc) ^ b;
  bc = ab;              // is b ^ c in the next round
  d = (d + hkc) + s1;   // becomes e of the next round
  h = t1 + (s0 + maj);  // becomes a of the next round
}

// Eight rounds with W + K from wk[0..7]; afterwards every name is back in
// its role.
HWY_INLINE void EightRounds(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d,
                            uint32_t& e, uint32_t& f, uint32_t& g, uint32_t& h,
                            uint32_t& bc, const uint32_t* wk) {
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

void Sha256BlocksHwy(uint32_t* HWY_RESTRICT state,
                     const uint8_t* HWY_RESTRICT blocks, size_t num_blocks) {
  HWY_ALIGN uint32_t wk[64];
  for (; num_blocks != 0; --num_blocks, blocks += 64) {
    Schedule w;
    LoadMessage<0>(w, blocks);
    LoadMessage<1>(w, blocks);
    LoadMessage<2>(w, blocks);
    LoadMessage<3>(w, blocks);
    StoreWK<0>(w, 0, wk);
    StoreWK<1>(w, 1, wk);
    StoreWK<2>(w, 2, wk);
    StoreWK<3>(w, 3, wk);

    // Each iteration runs 16 rounds and, interleaved with them, computes
    // the W + K values needed 16 rounds later.
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    uint32_t bc = b ^ c;
    for (size_t t = 0; t < 64; t += 16) {
      const size_t n = t / 4 + 4;  // first quad to schedule
      if (t < 48) ScheduleTwoQuads<0>(w, n, wk);
      EightRounds(a, b, c, d, e, f, g, h, bc, wk + t);
      if (t < 48) ScheduleTwoQuads<2>(w, n + 2, wk);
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

HWY_EXPORT(Sha256BlocksHwy);

void Sha256BlocksHighway(uint32_t state[8], const uint8_t* blocks,
                         size_t num_blocks) {
  HWY_DYNAMIC_DISPATCH(Sha256BlocksHwy)(state, blocks, num_blocks);
}

bool Sha256HighwayWorthwhile() {
  // As for SHA-512: not when Highway only emulates vectors.
  const int64_t targets = hwy::SupportedTargets() & HWY_TARGETS;
  const int64_t best = targets & -targets;
  return best != HWY_EMU128 && best != HWY_SCALAR;
}

}  // namespace detail
}  // namespace hwysha
#endif  // HWY_ONCE
