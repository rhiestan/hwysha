// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// SHA-224 and SHA-256 (FIPS 180-4): streaming engine and the portable scalar
// compression function. Section numbers refer to FIPS 180-4.

#include <cstring>

#include "internal.h"

namespace hwysha {
namespace detail {

// 4.2.2: the first 32 bits of the fractional parts of the cube roots of the
// first 64 primes.
alignas(16) const uint32_t kSha256K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

namespace {

// 5.3.3: SHA-256 initial hash value (fractional parts of the square roots of
// the first 8 primes).
constexpr uint32_t kIv256[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
};

// 5.3.2: SHA-224 initial hash value (second 32 bits of the fractional parts
// of the square roots of the 9th through 16th primes).
constexpr uint32_t kIv224[8] = {
    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939,
    0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
};

// 4.1.2: the six logical functions of SHA-224/256.
inline uint32_t Ch(uint32_t x, uint32_t y, uint32_t z) {
  return (x & y) ^ (~x & z);
}
inline uint32_t Maj(uint32_t x, uint32_t y, uint32_t z) {
  return (x & y) ^ (x & z) ^ (y & z);
}
inline uint32_t BigSigma0(uint32_t x) {
  return RotR32(x, 2) ^ RotR32(x, 13) ^ RotR32(x, 22);
}
inline uint32_t BigSigma1(uint32_t x) {
  return RotR32(x, 6) ^ RotR32(x, 11) ^ RotR32(x, 25);
}
inline uint32_t SmallSigma0(uint32_t x) {
  return RotR32(x, 7) ^ RotR32(x, 18) ^ (x >> 3);
}
inline uint32_t SmallSigma1(uint32_t x) {
  return RotR32(x, 17) ^ RotR32(x, 19) ^ (x >> 10);
}

}  // namespace

// 6.2.2: SHA-256 hash computation, one iteration per 64-byte block.
void Sha256BlocksScalar(uint32_t state[8], const uint8_t* blocks,
                        size_t num_blocks) {
  for (; num_blocks != 0; --num_blocks, blocks += 64) {
    // Step 1: prepare the message schedule W[0..63].
    uint32_t w[64];
    for (int t = 0; t < 16; ++t) w[t] = LoadBE32(blocks + 4 * t);
    for (int t = 16; t < 64; ++t) {
      w[t] = SmallSigma1(w[t - 2]) + w[t - 7] + SmallSigma0(w[t - 15]) +
             w[t - 16];
    }

    // Step 2: initialize the working variables with the chaining value.
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    // Step 3: 64 rounds.
    for (int t = 0; t < 64; ++t) {
      const uint32_t t1 =
          h + BigSigma1(e) + Ch(e, f, g) + kSha256K[t] + w[t];
      const uint32_t t2 = BigSigma0(a) + Maj(a, b, c);
      h = g;
      g = f;
      f = e;
      e = d + t1;
      d = c;
      c = b;
      b = a;
      a = t1 + t2;
    }

    // Step 4: compute the intermediate hash value H(i).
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

void Sha256Engine::Init(size_t digest_size) noexcept {
  std::memcpy(state_, digest_size == 28 ? kIv224 : kIv256, sizeof(state_));
  buffered_ = 0;
  total_bytes_ = 0;
  blocks_fn_ = ActiveSha256Kernel();
}

void Sha256Engine::Update(const uint8_t* data, size_t size) noexcept {
  if (size == 0) return;  // also makes data == nullptr safe
  total_bytes_ += size;

  // Top up a partially filled buffer first.
  if (buffered_ != 0) {
    const size_t take =
        size < kBlockSize - buffered_ ? size : kBlockSize - buffered_;
    std::memcpy(buffer_ + buffered_, data, take);
    buffered_ += take;
    data += take;
    size -= take;
    if (buffered_ < kBlockSize) return;
    blocks_fn_(state_, buffer_, 1);
    buffered_ = 0;
  }

  // Process whole blocks directly from the caller's memory (no copy).
  const size_t num_blocks = size / kBlockSize;
  if (num_blocks != 0) {
    blocks_fn_(state_, data, num_blocks);
    data += num_blocks * kBlockSize;
    size -= num_blocks * kBlockSize;
  }

  // Keep the remainder for later.
  if (size != 0) {
    std::memcpy(buffer_, data, size);
    buffered_ = size;
  }
}

// 5.1.1 padding: append bit '1', zeros, and the 64-bit message length in bits
// so that the padded message is a multiple of 512 bits.
void Sha256Engine::Final(uint8_t* out, size_t digest_size) noexcept {
  const uint64_t total_bits = total_bytes_ * 8;

  buffer_[buffered_++] = 0x80;
  if (buffered_ > kBlockSize - 8) {
    // No room for the length: pad this block and use one more.
    std::memset(buffer_ + buffered_, 0, kBlockSize - buffered_);
    blocks_fn_(state_, buffer_, 1);
    buffered_ = 0;
  }
  std::memset(buffer_ + buffered_, 0, kBlockSize - 8 - buffered_);
  StoreBE64(total_bits, buffer_ + kBlockSize - 8);
  blocks_fn_(state_, buffer_, 1);

  // 6.2.2 / 6.3: the digest is H(N) in big-endian order, truncated for
  // SHA-224 to the leftmost 224 bits.
  uint8_t digest[32];
  for (int i = 0; i < 8; ++i) StoreBE32(state_[i], digest + 4 * i);
  std::memcpy(out, digest, digest_size);
  SecureZero(digest, sizeof(digest));
}

void Sha256Engine::Wipe() noexcept { SecureZero(this, sizeof(*this)); }

}  // namespace detail
}  // namespace hwysha
