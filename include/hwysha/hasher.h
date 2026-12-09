// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

/// @file
/// `FixedHasher`, the generic streaming front end shared by all hash functions
/// with a fixed-size digest (SHA-224 ... SHA-512, SHA3-224 ... SHA3-512).
///
/// Users normally do not name this template directly but one of the aliases
/// in `sha2.h` / `sha3.h`, e.g. `hwysha::Sha256`.

#ifndef HWYSHA_HASHER_H_
#define HWYSHA_HASHER_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace hwysha {

/// Streaming hasher with a fixed digest size.
///
/// @tparam Engine        Algorithm state machine (e.g. `detail::Sha256Engine`).
///                       It must provide `Init(digest_size)`,
///                       `Update(data, size)`, `Final(out, digest_size)`,
///                       `Wipe()` and `static constexpr BlockSizeFor(size_t)`.
/// @tparam kDigestBytes  Digest length in bytes; together with `Engine` this
///                       selects the concrete algorithm (e.g. SHA-224 vs.
///                       SHA-256 share the engine but differ in IV and size).
///
/// Typical use:
/// @code
///   hwysha::Sha256 h;
///   h.Update(part1, len1).Update(part2, len2);
///   hwysha::Sha256::Digest d = h.Final();     // h is reset afterwards
///
///   auto d2 = hwysha::Sha256::Hash("abc");    // one-shot
/// @endcode
///
/// Objects are cheap to copy; copying a hasher that has absorbed a common
/// prefix is a valid way to hash several messages sharing that prefix.
/// The internal state is wiped when the object is destroyed.
template <class Engine, size_t kDigestBytes>
class FixedHasher {
 public:
  /// Digest length in bytes.
  static constexpr size_t kDigestSize = kDigestBytes;
  /// Internal block size in bytes (the "rate" for SHA-3).
  static constexpr size_t kBlockSize = Engine::BlockSizeFor(kDigestBytes);

  /// The result of hashing.
  using Digest = std::array<uint8_t, kDigestBytes>;

  /// Creates a hasher ready for a new message.
  FixedHasher() noexcept { Reset(); }
  /// Overwrites the internal state, including buffered input, with zeros.
  ~FixedHasher() { engine_.Wipe(); }

  /// Copies the complete state, including input absorbed so far.
  FixedHasher(const FixedHasher&) = default;
  /// Copies the complete state, including input absorbed so far.
  FixedHasher& operator=(const FixedHasher&) = default;

  /// Discards all absorbed input and starts a new message.
  void Reset() noexcept { engine_.Init(kDigestBytes); }

  /// Absorbs `size` bytes starting at `data`. May be called any number of
  /// times; `data` may be null if `size` is zero.
  FixedHasher& Update(const void* data, size_t size) noexcept {
    engine_.Update(static_cast<const uint8_t*>(data), size);
    return *this;
  }

  /// Absorbs the bytes of a string (without any terminator).
  FixedHasher& Update(std::string_view bytes) noexcept {
    return Update(bytes.data(), bytes.size());
  }

  /// Writes the digest to `out` (exactly `kDigestSize` bytes) and resets the
  /// hasher so it can be reused for a new message.
  void Final(uint8_t* out) noexcept {
    engine_.Final(out, kDigestBytes);
    Reset();
  }

  /// Returns the digest and resets the hasher.
  Digest Final() noexcept {
    Digest digest;
    Final(digest.data());
    return digest;
  }

  /// One-shot convenience: hashes a complete message.
  static Digest Hash(const void* data, size_t size) noexcept {
    FixedHasher hasher;
    hasher.Update(data, size);
    // Not Final(): its Reset() is wasted work, the destructor wipes the
    // state anyway. Matters for short messages.
    Digest digest;
    hasher.engine_.Final(digest.data(), kDigestBytes);
    return digest;
  }

  /// One-shot convenience for string data.
  static Digest Hash(std::string_view bytes) noexcept {
    return Hash(bytes.data(), bytes.size());
  }

 private:
  Engine engine_;
};

}  // namespace hwysha

#endif  // HWYSHA_HASHER_H_
