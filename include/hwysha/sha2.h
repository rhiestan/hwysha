// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

/// @file
/// The SHA-2 family as specified in FIPS 180-4, "Secure Hash Standard".
///
/// | Type          | Digest | Block | Engine         |
/// |---------------|--------|-------|----------------|
/// | `Sha224`      | 28 B   | 64 B  | `Sha256Engine` |
/// | `Sha256`      | 32 B   | 64 B  | `Sha256Engine` |
/// | `Sha384`      | 48 B   | 128 B | `Sha512Engine` |
/// | `Sha512`      | 64 B   | 128 B | `Sha512Engine` |
/// | `Sha512_224`  | 28 B   | 128 B | `Sha512Engine` |
/// | `Sha512_256`  | 32 B   | 128 B | `Sha512Engine` |
///
/// The variants that share an engine differ only in their initial hash value
/// and in how many bytes of the final state are output.

#ifndef HWYSHA_SHA2_H_
#define HWYSHA_SHA2_H_

#include <cstddef>
#include <cstdint>

#include "hwysha/export.h"
#include "hwysha/hasher.h"

namespace hwysha {
namespace detail {

/// Signature of a SHA-256 compression kernel: processes `num_blocks`
/// consecutive 64-byte blocks and updates the eight-word chaining value.
using Sha256BlocksFn = void (*)(uint32_t state[8], const uint8_t* blocks,
                                size_t num_blocks);

/// Signature of a SHA-512 compression kernel (128-byte blocks).
using Sha512BlocksFn = void (*)(uint64_t state[8], const uint8_t* blocks,
                                size_t num_blocks);

/// Streaming state machine for SHA-224 and SHA-256 (FIPS 180-4, 6.2/6.3).
///
/// Buffers partial blocks and forwards whole blocks to the fastest
/// compression kernel available on the running CPU.
class HWYSHA_API Sha256Engine {
 public:
  static constexpr size_t kBlockSize = 64;
  static constexpr size_t BlockSizeFor(size_t /*digest_size*/) {
    return kBlockSize;
  }

  /// Starts a new message. `digest_size` must be 28 (SHA-224) or 32.
  void Init(size_t digest_size) noexcept;
  void Update(const uint8_t* data, size_t size) noexcept;
  /// Pads, processes the last block(s) and writes `digest_size` bytes.
  void Final(uint8_t* out, size_t digest_size) noexcept;
  /// Overwrites all state (including buffered input) with zeros.
  void Wipe() noexcept;

 private:
  uint32_t state_[8];           // chaining value H(i)
  uint8_t buffer_[kBlockSize];  // pending input that does not fill a block
  size_t buffered_;             // number of valid bytes in buffer_
  uint64_t total_bytes_;        // message length so far (bytes)
  Sha256BlocksFn blocks_fn_;    // compression kernel selected at Init()
};

/// Streaming state machine for SHA-384, SHA-512, SHA-512/224 and
/// SHA-512/256 (FIPS 180-4, 6.4-6.7).
class HWYSHA_API Sha512Engine {
 public:
  static constexpr size_t kBlockSize = 128;
  static constexpr size_t BlockSizeFor(size_t /*digest_size*/) {
    return kBlockSize;
  }

  /// Starts a new message. `digest_size` selects the variant:
  /// 28 = SHA-512/224, 32 = SHA-512/256, 48 = SHA-384, 64 = SHA-512.
  void Init(size_t digest_size) noexcept;
  void Update(const uint8_t* data, size_t size) noexcept;
  void Final(uint8_t* out, size_t digest_size) noexcept;
  void Wipe() noexcept;

 private:
  uint64_t state_[8];
  uint8_t buffer_[kBlockSize];
  size_t buffered_;
  // FIPS 180-4 allows messages up to 2^128 bits; we count bytes in 64 bits
  // (16 EiB), which is the practical limit of any address space.
  uint64_t total_bytes_;
  Sha512BlocksFn blocks_fn_;
};

}  // namespace detail

/// SHA-224: 224-bit digest, truncated SHA-256 with a different IV.
using Sha224 = FixedHasher<detail::Sha256Engine, 28>;
/// SHA-256: 256-bit digest.
using Sha256 = FixedHasher<detail::Sha256Engine, 32>;
/// SHA-384: 384-bit digest, truncated SHA-512 with a different IV.
using Sha384 = FixedHasher<detail::Sha512Engine, 48>;
/// SHA-512: 512-bit digest.
using Sha512 = FixedHasher<detail::Sha512Engine, 64>;
/// SHA-512/224: 224-bit digest computed with the SHA-512 compression function.
using Sha512_224 = FixedHasher<detail::Sha512Engine, 28>;
/// SHA-512/256: 256-bit digest computed with the SHA-512 compression function.
using Sha512_256 = FixedHasher<detail::Sha512Engine, 32>;

}  // namespace hwysha

#endif  // HWYSHA_SHA2_H_
