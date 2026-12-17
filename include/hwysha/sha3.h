// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

/// @file
/// The SHA-3 family as specified in FIPS 202, "SHA-3 Standard:
/// Permutation-Based Hash and Extendable-Output Functions".
///
/// | Type        | Output   | Rate (block) | Capacity |
/// |-------------|----------|--------------|----------|
/// | `Sha3_224`  | 28 B     | 144 B        | 56 B     |
/// | `Sha3_256`  | 32 B     | 136 B        | 64 B     |
/// | `Sha3_384`  | 48 B     | 104 B        | 96 B     |
/// | `Sha3_512`  | 64 B     | 72 B         | 128 B    |
/// | `Shake128`  | any      | 168 B        | 32 B     |
/// | `Shake256`  | any      | 136 B        | 64 B     |
///
/// All of them are instances of the Keccak sponge construction on the
/// 1600-bit Keccak-f permutation; they differ only in rate and in the
/// domain-separation bits appended before padding.

#ifndef HWYSHA_SHA3_H_
#define HWYSHA_SHA3_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include "hwysha/export.h"
#include "hwysha/hasher.h"

namespace hwysha {
namespace detail {

/// Signature of a Keccak-f[1600] permutation kernel (24 rounds, in place).
/// Lane `x + 5*y` of the state is `state[x + 5*y]`.
using KeccakPermuteFn = void (*)(uint64_t state[25]);

/// The Keccak sponge (FIPS 202, section 4) with byte-granular absorb and
/// squeeze.
///
/// The sponge has two phases. Absorb() XORs input into the first `rate`
/// bytes of the state, permuting whenever they are full. The first call to
/// Squeeze() appends the domain suffix and pad10*1, then output is read from
/// the state, permuting whenever `rate` bytes have been read. Absorbing after
/// squeezing has started is a programming error.
class HWYSHA_API KeccakSponge {
 public:
  /// Width of the Keccak-f[1600] state in bytes.
  static constexpr size_t kStateBytes = 200;

  /// Starts a new message.
  /// @param rate_bytes  Rate r/8; the capacity is 200 - rate_bytes.
  /// @param domain      Domain-separation bits followed by the first padding
  ///                    bit, LSB first: 0x06 for SHA-3, 0x1F for SHAKE.
  void Init(size_t rate_bytes, uint8_t domain) noexcept;
  void Absorb(const uint8_t* data, size_t size) noexcept;
  void Squeeze(uint8_t* out, size_t size) noexcept;
  void Wipe() noexcept;
  /// Uses the active Keccak kernel from now on, as Init() does; for state
  /// restored from a copy made earlier.
  void UseActiveKernel() noexcept;

 private:
  void Pad() noexcept;

  uint64_t state_[25];
  size_t rate_;      // bytes
  size_t position_;  // byte offset within the current rate block
  uint8_t domain_;
  bool squeezing_;
  KeccakPermuteFn permute_fn_;
};

/// Adapts the sponge to the `FixedHasher` engine interface for SHA3-*.
class HWYSHA_API Sha3Engine {
 public:
  /// FIPS 202, 6.1: capacity is twice the digest size.
  static constexpr size_t BlockSizeFor(size_t digest_size) {
    return KeccakSponge::kStateBytes - 2 * digest_size;
  }

  void Init(size_t digest_size) noexcept;
  void Update(const uint8_t* data, size_t size) noexcept {
    sponge_.Absorb(data, size);
  }
  void Final(uint8_t* out, size_t digest_size) noexcept {
    sponge_.Squeeze(out, digest_size);
  }
  void Wipe() noexcept { sponge_.Wipe(); }

 private:
  KeccakSponge sponge_;
};

}  // namespace detail

/// SHA3-224.
using Sha3_224 = FixedHasher<detail::Sha3Engine, 28>;
/// SHA3-256.
using Sha3_256 = FixedHasher<detail::Sha3Engine, 32>;
/// SHA3-384.
using Sha3_384 = FixedHasher<detail::Sha3Engine, 48>;
/// SHA3-512.
using Sha3_512 = FixedHasher<detail::Sha3Engine, 64>;

/// Extendable-output function (XOF) SHAKE128 or SHAKE256 (FIPS 202, 6.2).
///
/// Unlike a hash function, an XOF produces output of any length. Output can
/// be read incrementally: two calls `Squeeze(a, 10); Squeeze(b, 20);` yield
/// the same 30 bytes as a single `Squeeze(ab, 30)`.
///
/// @code
///   hwysha::Shake256 xof;
///   xof.Update(seed, seed_len);
///   xof.Squeeze(key, 32);
///   xof.Squeeze(nonce, 12);   // continues the same output stream
/// @endcode
///
/// @tparam kSecurityBits 128 or 256.
template <size_t kSecurityBits>
class Shake {
  static_assert(kSecurityBits == 128 || kSecurityBits == 256,
                "SHAKE is defined for 128 and 256 bit security only");

 public:
  /// Rate in bytes: 200 - 2 * security / 8.
  static constexpr size_t kBlockSize =
      detail::KeccakSponge::kStateBytes - 2 * (kSecurityBits / 8);

  /// Creates an XOF ready for a new message.
  Shake() noexcept { Reset(); }
  /// Overwrites the internal state with zeros.
  ~Shake() { sponge_.Wipe(); }
  /// Copies the complete state, including the output position.
  Shake(const Shake&) = default;
  /// Copies the complete state, including the output position.
  Shake& operator=(const Shake&) = default;

  /// Discards all input and output and starts a new message.
  void Reset() noexcept { sponge_.Init(kBlockSize, kShakeDomain); }

  /// Absorbs input. Must not be called after the first Squeeze() unless
  /// Reset() is called in between.
  Shake& Update(const void* data, size_t size) noexcept {
    sponge_.Absorb(static_cast<const uint8_t*>(data), size);
    return *this;
  }
  /// Absorbs the bytes of a string (without any terminator).
  Shake& Update(std::string_view bytes) noexcept {
    return Update(bytes.data(), bytes.size());
  }

  /// Writes the next `size` bytes of output to `out`.
  void Squeeze(uint8_t* out, size_t size) noexcept {
    sponge_.Squeeze(out, size);
  }

  /// One-shot: hashes `data` and writes `out_size` bytes of output.
  static void Hash(const void* data, size_t size, uint8_t* out,
                   size_t out_size) noexcept {
    Shake xof;
    xof.Update(data, size);
    xof.Squeeze(out, out_size);
  }

  /// One-shot returning a fixed-size array, e.g. `Shake128::Hash<32>("abc")`.
  template <size_t kOutBytes>
  static std::array<uint8_t, kOutBytes> Hash(std::string_view bytes) noexcept {
    std::array<uint8_t, kOutBytes> out;
    Hash(bytes.data(), bytes.size(), out.data(), out.size());
    return out;
  }

 private:
  // SHAKE suffix bits '1111' plus the first pad bit (FIPS 202, B.2).
  static constexpr uint8_t kShakeDomain = 0x1F;
  detail::KeccakSponge sponge_;
};

/// SHAKE128 (rate 168 bytes).
using Shake128 = Shake<128>;
/// SHAKE256 (rate 136 bytes).
using Shake256 = Shake<256>;

}  // namespace hwysha

#endif  // HWYSHA_SHA3_H_
