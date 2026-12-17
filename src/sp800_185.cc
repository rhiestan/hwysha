// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// cSHAKE, KMAC and TupleHash (NIST SP 800-185) on the Keccak sponge of
// sha3.cc. Section numbers refer to SP 800-185.
//
// All strings here are byte strings, so every bit length is a multiple of 8
// and the encodings below are whole bytes.

#include <cassert>
#include <cstring>

#include "hwysha/sp800_185.h"
#include "internal.h"

namespace hwysha {
namespace detail {

namespace {

// Domain bits for cSHAKE: the suffix '00' plus the first pad bit (3.3).
constexpr uint8_t kCShakeDomain = 0x04;
// SHAKE: suffix '1111' plus the first pad bit (FIPS 202, B.2).
constexpr uint8_t kShakeDomain = 0x1F;

// The longest encoding of a 64-bit value: one length byte and 8 bytes.
constexpr size_t kMaxEncodedSize = 9;

// Number of bytes needed for `value` in big-endian, at least one (2.3.1:
// "Let n be the smallest positive integer for which 2^(8n) > x").
size_t ByteLength(uint64_t value) {
  size_t n = 1;
  while (n < 8 && (value >> (8 * n)) != 0) ++n;
  return n;
}

// 2.3.1 left_encode(x): the byte length n, then x big-endian in n bytes.
size_t LeftEncode(uint64_t value, uint8_t* out) {
  const size_t n = ByteLength(value);
  out[0] = static_cast<uint8_t>(n);
  for (size_t i = 0; i < n; ++i) {
    out[1 + i] = static_cast<uint8_t>(value >> (8 * (n - 1 - i)));
  }
  return n + 1;
}

// 2.3.1 right_encode(x): x big-endian in n bytes, then n.
size_t RightEncode(uint64_t value, uint8_t* out) {
  const size_t n = ByteLength(value);
  for (size_t i = 0; i < n; ++i) {
    out[i] = static_cast<uint8_t>(value >> (8 * (n - 1 - i)));
  }
  out[n] = static_cast<uint8_t>(n);
  return n + 1;
}

// Length of a byte string in bits, as encoded by encode_string (2.3.2).
uint64_t BitLength(size_t size) {
  assert(size < (size_t{1} << (sizeof(size_t) * 8 - 3)) &&
         "string too long for a 64-bit bit length");
  return uint64_t{size} * 8;
}

// Length of encode_string(S) for a string of `size` bytes.
size_t EncodedStringSize(size_t size) {
  return 1 + ByteLength(BitLength(size)) + size;
}

}  // namespace

void Sp800185Sponge::Init(size_t rate_bytes, const uint8_t* n, size_t n_size,
                          const uint8_t* s, size_t s_size) noexcept {
  rate_ = rate_bytes;
  xof_started_ = false;
  // 3.3: "If N = "" and S = "": return SHAKE[...](X, L)".
  if (n_size == 0 && s_size == 0) {
    sponge_.Init(rate_bytes, kShakeDomain);
    return;
  }
  // KECCAK[c](bytepad(encode_string(N) || encode_string(S), rate) || X || 00)
  sponge_.Init(rate_bytes, kCShakeDomain);
  uint8_t encoded[kMaxEncodedSize];
  const size_t w = LeftEncode(rate_bytes, encoded);  // bytepad's left_encode(w)
  sponge_.Absorb(encoded, w);
  AbsorbEncodedString(n, n_size);
  AbsorbEncodedString(s, s_size);
  PadToBlock(w + EncodedStringSize(n_size) + EncodedStringSize(s_size));
}

// 4.3: bytepad(encode_string(K), rate), the first part of KMAC's input.
void Sp800185Sponge::AbsorbKey(const uint8_t* key, size_t size) noexcept {
  uint8_t encoded[kMaxEncodedSize];
  const size_t w = LeftEncode(rate_, encoded);
  sponge_.Absorb(encoded, w);
  AbsorbEncodedString(key, size);
  PadToBlock(w + EncodedStringSize(size));
}

void Sp800185Sponge::MarkStart() noexcept { start_ = sponge_; }

void Sp800185Sponge::Restart() noexcept {
  sponge_ = start_;
  sponge_.UseActiveKernel();
  xof_started_ = false;
}

// 2.3.2 encode_string(S) = left_encode(len(S)) || S.
void Sp800185Sponge::AbsorbEncodedString(const uint8_t* data,
                                         size_t size) noexcept {
  uint8_t encoded[kMaxEncodedSize];
  sponge_.Absorb(encoded, LeftEncode(BitLength(size), encoded));
  sponge_.Absorb(data, size);
}

void Sp800185Sponge::AbsorbRightEncode(uint64_t value) noexcept {
  uint8_t encoded[kMaxEncodedSize];
  sponge_.Absorb(encoded, RightEncode(value, encoded));
}

// 2.3.3 bytepad: zeros up to a multiple of the rate. `absorbed` counts the
// bytes since the last block boundary (Init() starts on one).
void Sp800185Sponge::PadToBlock(size_t absorbed) noexcept {
  static constexpr uint8_t kZeros[KeccakSponge::kStateBytes] = {};
  const size_t pad = (rate_ - absorbed % rate_) % rate_;
  sponge_.Absorb(kZeros, pad);
}

// 4.3 / 5.3: newX = ... || right_encode(L), then L bits of output.
void Sp800185Sponge::FinalWithLength(uint8_t* out, size_t size) noexcept {
  assert(!xof_started_ && "Final() after Squeeze() requires Reset()");
  AbsorbRightEncode(BitLength(size));
  sponge_.Squeeze(out, size);
  Restart();
}

bool Sp800185Sponge::VerifyWithLength(const uint8_t* expected,
                                      size_t size) noexcept {
  assert(!xof_started_ && "Verify() after Squeeze() requires Reset()");
  if (size < 4) {
    Restart();
    return false;
  }
  AbsorbRightEncode(BitLength(size));
  // Compare in pieces: no allocation, and every byte is looked at whatever
  // the earlier ones were.
  uint8_t buffer[64];
  uint8_t difference = 0;
  for (size_t pos = 0; pos < size; pos += sizeof(buffer)) {
    const size_t n = size - pos < sizeof(buffer) ? size - pos : sizeof(buffer);
    sponge_.Squeeze(buffer, n);
    for (size_t i = 0; i < n; ++i) {
      difference |= static_cast<uint8_t>(buffer[i] ^ expected[pos + i]);
    }
  }
  SecureZero(buffer, sizeof(buffer));
  Restart();
  return difference == 0;
}

// 4.3.1 / 5.3.1: the XOF variants use right_encode(0) in place of
// right_encode(L).
void Sp800185Sponge::SqueezeXof(uint8_t* out, size_t size) noexcept {
  if (!xof_started_) {
    AbsorbRightEncode(0);
    xof_started_ = true;
  }
  sponge_.Squeeze(out, size);
}

void Sp800185Sponge::Wipe() noexcept { SecureZero(this, sizeof(*this)); }

}  // namespace detail
}  // namespace hwysha
