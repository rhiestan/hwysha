// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// SHA-384, SHA-512, SHA-512/224 and SHA-512/256 (FIPS 180-4): streaming
// engine and the portable scalar compression function. The structure mirrors
// sha256.cc; only word size, constants and rotation amounts differ.

#include <cstring>

#include "internal.h"

namespace hwysha {
namespace detail {

// 4.2.3: the first 64 bits of the fractional parts of the cube roots of the
// first 80 primes.
alignas(16) const uint64_t kSha512K[80] = {
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc, 0x3956c25bf348b538, 0x59f111f1b605d019,
    0x923f82a4af194f9b, 0xab1c5ed5da6d8118, 0xd807aa98a3030242,
    0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235,
    0xc19bf174cf692694, 0xe49b69c19ef14ad2, 0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65, 0x2de92c6f592b0275,
    0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f,
    0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725,
    0x06ca6351e003826f, 0x142929670a0e6e70, 0x27b70a8546d22ffc,
    0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6,
    0x92722c851482353b, 0xa2bfe8a14cf10364, 0xa81a664bbc423001,
    0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218,
    0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3, 0x748f82ee5defb2fc,
    0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915,
    0xc67178f2e372532b, 0xca273eceea26619c, 0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba,
    0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
};

namespace {

// 5.3.5: SHA-512 initial hash value (square roots of the first 8 primes).
constexpr uint64_t kIv512[8] = {
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
};

// 5.3.4: SHA-384 initial hash value (square roots of the 9th-16th primes).
constexpr uint64_t kIv384[8] = {
    0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17,
    0x152fecd8f70e5939, 0x67332667ffc00b31, 0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
};

// 5.3.6.1: SHA-512/224 initial hash value, produced by the SHA-512/t IV
// generation function for t = 224.
constexpr uint64_t kIv512_224[8] = {
    0x8c3d37c819544da2, 0x73e1996689dcd4d6, 0x1dfab7ae32ff9c82,
    0x679dd514582f9fcf, 0x0f6d2b697bd44da8, 0x77e36f7304c48942,
    0x3f9d85a86a1d36c8, 0x1112e6ad91d692a1,
};

// 5.3.6.2: SHA-512/256 initial hash value (t = 256).
constexpr uint64_t kIv512_256[8] = {
    0x22312194fc2bf72c, 0x9f555fa3c84c64c2, 0x2393b86b6f53b151,
    0x963877195940eabd, 0x96283ee2a88effe3, 0xbe5e1e2553863992,
    0x2b0199fc2c85b8aa, 0x0eb72ddc81c52ca2,
};

// 4.1.3: the six logical functions of SHA-384/512.
inline uint64_t Ch(uint64_t x, uint64_t y, uint64_t z) {
  return (x & y) ^ (~x & z);
}
inline uint64_t Maj(uint64_t x, uint64_t y, uint64_t z) {
  return (x & y) ^ (x & z) ^ (y & z);
}
inline uint64_t BigSigma0(uint64_t x) {
  return RotR64(x, 28) ^ RotR64(x, 34) ^ RotR64(x, 39);
}
inline uint64_t BigSigma1(uint64_t x) {
  return RotR64(x, 14) ^ RotR64(x, 18) ^ RotR64(x, 41);
}
inline uint64_t SmallSigma0(uint64_t x) {
  return RotR64(x, 1) ^ RotR64(x, 8) ^ (x >> 7);
}
inline uint64_t SmallSigma1(uint64_t x) {
  return RotR64(x, 19) ^ RotR64(x, 61) ^ (x >> 6);
}

const uint64_t* InitialValue(size_t digest_size) {
  switch (digest_size) {
    case 28:
      return kIv512_224;
    case 32:
      return kIv512_256;
    case 48:
      return kIv384;
    default:
      return kIv512;
  }
}

}  // namespace

// 6.4.2: SHA-512 hash computation, one iteration per 128-byte block.
void Sha512BlocksScalar(uint64_t state[8], const uint8_t* blocks,
                        size_t num_blocks) {
  for (; num_blocks != 0; --num_blocks, blocks += 128) {
    // Step 1: prepare the message schedule W[0..79].
    uint64_t w[80];
    for (int t = 0; t < 16; ++t) w[t] = LoadBE64(blocks + 8 * t);
    for (int t = 16; t < 80; ++t) {
      w[t] = SmallSigma1(w[t - 2]) + w[t - 7] + SmallSigma0(w[t - 15]) +
             w[t - 16];
    }

    // Step 2: initialize the working variables.
    uint64_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint64_t e = state[4], f = state[5], g = state[6], h = state[7];

    // Step 3: 80 rounds.
    for (int t = 0; t < 80; ++t) {
      const uint64_t t1 =
          h + BigSigma1(e) + Ch(e, f, g) + kSha512K[t] + w[t];
      const uint64_t t2 = BigSigma0(a) + Maj(a, b, c);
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

void Sha512Engine::Init(size_t digest_size) noexcept {
  std::memcpy(state_, InitialValue(digest_size), sizeof(state_));
  buffered_ = 0;
  total_bytes_ = 0;
  blocks_fn_ = ActiveSha512Kernel();
}

void Sha512Engine::Update(const uint8_t* data, size_t size) noexcept {
  if (size == 0) return;  // also makes data == nullptr safe
  total_bytes_ += size;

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

  const size_t num_blocks = size / kBlockSize;
  if (num_blocks != 0) {
    blocks_fn_(state_, data, num_blocks);
    data += num_blocks * kBlockSize;
    size -= num_blocks * kBlockSize;
  }

  if (size != 0) {
    std::memcpy(buffer_, data, size);
    buffered_ = size;
  }
}

// 5.1.2 padding: append bit '1', zeros, and the 128-bit message length in
// bits so that the padded message is a multiple of 1024 bits.
void Sha512Engine::Final(uint8_t* out, size_t digest_size) noexcept {
  // The length in bits is total_bytes_ * 8, which needs up to 67 bits.
  const uint64_t bits_high = total_bytes_ >> 61;
  const uint64_t bits_low = total_bytes_ << 3;

  buffer_[buffered_++] = 0x80;
  if (buffered_ > kBlockSize - 16) {
    std::memset(buffer_ + buffered_, 0, kBlockSize - buffered_);
    blocks_fn_(state_, buffer_, 1);
    buffered_ = 0;
  }
  std::memset(buffer_ + buffered_, 0, kBlockSize - 16 - buffered_);
  StoreBE64(bits_high, buffer_ + kBlockSize - 16);
  StoreBE64(bits_low, buffer_ + kBlockSize - 8);
  blocks_fn_(state_, buffer_, 1);

  // 6.4.2 / 6.5-6.7: output the leftmost digest_size bytes of H(N).
  uint8_t digest[64];
  for (int i = 0; i < 8; ++i) StoreBE64(state_[i], digest + 8 * i);
  std::memcpy(out, digest, digest_size);
  SecureZero(digest, sizeof(digest));
}

void Sha512Engine::Wipe() noexcept { SecureZero(this, sizeof(*this)); }

}  // namespace detail
}  // namespace hwysha
