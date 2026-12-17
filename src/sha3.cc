// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// SHA-3 and SHAKE (FIPS 202): the Keccak sponge and the portable scalar
// Keccak-f[1600] permutation. Section numbers refer to FIPS 202.
//
// State layout: the 5x5 array of 64-bit lanes A[x, y] is stored as
// state[x + 5 * y]. Bytes are mapped to lanes little-endian, so byte i of the
// sponge is bits 8*(i%8) .. 8*(i%8)+7 of lane i/8 (FIPS 202, B.1).

#include <cassert>
#include <cstring>

#include "internal.h"

namespace hwysha {
namespace detail {

namespace {

// 3.2.2 (rho): rotation offset of lane A[x, y], indexed by x + 5 * y
// (Table 2 of FIPS 202, taken mod 64).
constexpr int kRhoOffsets[25] = {
    0,  1,  62, 28, 27,  // y = 0
    36, 44, 6,  55, 20,  // y = 1
    3,  10, 43, 25, 39,  // y = 2
    41, 45, 15, 21, 8,   // y = 3
    18, 2,  61, 56, 14,  // y = 4
};

// Byte i of the sponge state, see the layout note at the top of the file.
inline uint8_t GetStateByte(const uint64_t* state, size_t i) {
  return static_cast<uint8_t>(state[i / 8] >> (8 * (i % 8)));
}
inline void XorStateByte(uint64_t* state, size_t i, uint8_t value) {
  state[i / 8] ^= uint64_t{value} << (8 * (i % 8));
}

}  // namespace

// 3.3 / 3.4: Keccak-p[1600, 24] = Keccak-f[1600]. Each round applies the
// step mappings theta, rho, pi, chi and iota in that order.
void KeccakPermuteScalar(uint64_t a[25]) {
  for (int round = 0; round < 24; ++round) {
    // theta (3.2.1): XOR every lane with the parities of two adjacent
    // columns.
    uint64_t c[5];
    for (int x = 0; x < 5; ++x) {
      c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    }
    for (int x = 0; x < 5; ++x) {
      const uint64_t d = c[(x + 4) % 5] ^ RotL64(c[(x + 1) % 5], 1);
      for (int y = 0; y < 25; y += 5) a[x + y] ^= d;
    }

    // rho (3.2.2) rotates each lane by a fixed offset; pi (3.2.3) moves
    // lane A[x, y] to position B[y, 2x + 3y].
    uint64_t b[25];
    for (int y = 0; y < 5; ++y) {
      for (int x = 0; x < 5; ++x) {
        b[y + 5 * ((2 * x + 3 * y) % 5)] =
            RotL64(a[x + 5 * y], kRhoOffsets[x + 5 * y]);
      }
    }

    // chi (3.2.4): the only non-linear step, applied to each row.
    for (int y = 0; y < 25; y += 5) {
      for (int x = 0; x < 5; ++x) {
        a[x + y] = b[x + y] ^ (~b[(x + 1) % 5 + y] & b[(x + 2) % 5 + y]);
      }
    }

    // iota (3.2.5): break the symmetry between rounds.
    a[0] ^= kKeccakRoundConstants[round];
  }
}

void KeccakSponge::Init(size_t rate_bytes, uint8_t domain) noexcept {
  std::memset(state_, 0, sizeof(state_));
  rate_ = rate_bytes;
  position_ = 0;
  domain_ = domain;
  squeezing_ = false;
  permute_fn_ = ActiveKeccakKernel();
}

// Algorithm 8 (SPONGE), absorbing phase: XOR the input into the first
// `rate_` bytes of the state, applying the permutation after each block.
void KeccakSponge::Absorb(const uint8_t* data, size_t size) noexcept {
  assert(!squeezing_ && "Absorb() after Squeeze() requires Reset()");
  if (size == 0) return;

  // Finish a partially absorbed block byte by byte.
  while (position_ != 0 && size != 0) {
    XorStateByte(state_, position_, *data++);
    --size;
    if (++position_ == rate_) {
      permute_fn_(state_);
      position_ = 0;
    }
  }

  // Whole blocks: XOR complete 64-bit lanes (all rates are multiples of 8).
  while (size >= rate_) {
    for (size_t i = 0; i < rate_ / 8; ++i) state_[i] ^= LoadLE64(data + 8 * i);
    permute_fn_(state_);
    data += rate_;
    size -= rate_;
  }

  // Start the next block with the remaining bytes (position_ is 0 here
  // unless size is 0): whole lanes first, then single bytes.
  for (; size >= 8; size -= 8, data += 8, position_ += 8) {
    state_[position_ / 8] ^= LoadLE64(data);
  }
  for (; size != 0; --size) XorStateByte(state_, position_++, *data++);
}

// 5.1 (pad10*1) combined with the domain suffix (6.1 / 6.2). The suffix bits
// and the first '1' of the padding are pre-combined in `domain_`; the final
// '1' of the padding is the top bit of the last byte of the block. If both
// fall into the same byte, the XORs combine correctly.
void KeccakSponge::Pad() noexcept {
  XorStateByte(state_, position_, domain_);
  XorStateByte(state_, rate_ - 1, 0x80);
  permute_fn_(state_);
  position_ = 0;
  squeezing_ = true;
}

// Algorithm 8 (SPONGE), squeezing phase: read the first `rate_` bytes of the
// state, applying the permutation whenever more output is needed.
void KeccakSponge::Squeeze(uint8_t* out, size_t size) noexcept {
  if (!squeezing_) Pad();
  while (size != 0) {
    if (position_ == rate_) {
      permute_fn_(state_);
      position_ = 0;
    }
    // Whole lanes where possible (the rate is a multiple of 8 bytes, so a
    // lane never straddles a permutation), else one byte.
    if (position_ % 8 == 0 && size >= 8) {
      StoreLE64(state_[position_ / 8], out);
      out += 8;
      size -= 8;
      position_ += 8;
    } else {
      *out++ = GetStateByte(state_, position_++);
      --size;
    }
  }
}

void KeccakSponge::Wipe() noexcept { SecureZero(this, sizeof(*this)); }

void KeccakSponge::UseActiveKernel() noexcept {
  permute_fn_ = ActiveKeccakKernel();
}

void Sha3Engine::Init(size_t digest_size) noexcept {
  // SHA-3 suffix bits '01' plus the first pad bit (FIPS 202, B.2).
  constexpr uint8_t kSha3Domain = 0x06;
  sponge_.Init(BlockSizeFor(digest_size), kSha3Domain);
}

}  // namespace detail
}  // namespace hwysha
