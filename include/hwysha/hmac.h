// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

/// @file
/// HMAC (FIPS 198-1, RFC 2104) and HKDF (RFC 5869) on any hash function of
/// `sha2.h` and `sha3.h`.
///
/// | Type              | Tag / PRK | Block |
/// |-------------------|-----------|-------|
/// | `HmacSha224`      | 28 B      | 64 B  |
/// | `HmacSha256`      | 32 B      | 64 B  |
/// | `HmacSha384`      | 48 B      | 128 B |
/// | `HmacSha512`      | 64 B      | 128 B |
/// | `HmacSha512_224`  | 28 B      | 128 B |
/// | `HmacSha512_256`  | 32 B      | 128 B |
/// | `HmacSha3_224`    | 28 B      | 144 B |
/// | `HmacSha3_256`    | 32 B      | 136 B |
/// | `HmacSha3_384`    | 48 B      | 104 B |
/// | `HmacSha3_512`    | 64 B      | 72 B  |
///
/// `Hkdf<Hash>` exists for the same hash functions, with aliases such as
/// `HkdfSha256`. For SHA-3, the HMAC block size is the rate of the sponge,
/// as NIST specifies for HMAC with SHA-3.
///
/// Both are header-only templates on top of the streaming hashers, so they
/// use the same accelerated kernels.

#ifndef HWYSHA_HMAC_H_
#define HWYSHA_HMAC_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>

#include "hwysha/export.h"
#include "hwysha/sha2.h"
#include "hwysha/sha3.h"

namespace hwysha {
namespace detail {

/// Overwrites `size` bytes at `ptr` with zeros; not optimized away.
HWYSHA_API void WipeBytes(void* ptr, size_t size) noexcept;

/// Whether the `size` bytes at `a` and `b` are equal, in time that depends
/// on `size` only.
HWYSHA_API bool ConstantTimeEqual(const uint8_t* a, const uint8_t* b,
                                  size_t size) noexcept;

}  // namespace detail

/// HMAC (FIPS 198-1, RFC 2104): a message authentication code built from a
/// hash function, `H((K0 ^ opad) || H((K0 ^ ipad) || message))`.
///
/// @code
///   hwysha::HmacSha256 mac(key, key_len);
///   mac.Update(header, header_len).Update(body, body_len);
///   hwysha::HmacSha256::Tag tag = mac.Final();   // mac is reset afterwards
///
///   hwysha::HmacSha256 check(key, key_len);
///   check.Update(message, message_len);
///   bool ok = check.Verify(tag.data(), tag.size());  // constant time
///
///   auto tag2 = hwysha::HmacSha256::Mac(key, key_len, message, message_len);
/// @endcode
///
/// The object keeps the hash states after absorbing the padded key, so
/// Final(), Verify() and Reset() do not process the key again, and copies
/// carry the key. The destructor wipes them.
///
/// The key should have at least as many bits as the security strength
/// wanted, e.g. 32 bytes for HMAC-SHA-256 at 256 bits (SP 800-107).
/// Keys longer than the block size are hashed first, as the standard
/// requires.
///
/// @tparam Hasher  A hasher with a fixed digest, e.g. `hwysha::Sha256` or
///                 `hwysha::Sha3_256`.
template <class Hasher>
class Hmac {
 public:
  /// Length of a complete tag in bytes, the digest size of `Hasher`.
  static constexpr size_t kTagSize = Hasher::kDigestSize;
  /// Block size B of `Hasher` in bytes; longer keys are hashed first.
  static constexpr size_t kBlockSize = Hasher::kBlockSize;
  /// Shortest tag that Verify() accepts: 32 bits (SP 800-107).
  static constexpr size_t kMinTagSize = 4;

  static_assert(kTagSize <= kBlockSize,
                "HMAC needs a digest no longer than the block");

  /// A complete tag.
  using Tag = std::array<uint8_t, kTagSize>;

  /// @param key       The key K.
  /// @param key_size  Size of the key in bytes; may be 0.
  Hmac(const void* key, size_t key_size) noexcept {
    // FIPS 198-1, 4, steps 1-3: K0 is the key, hashed if longer than B,
    // padded with zeros to B bytes.
    uint8_t block[kBlockSize] = {};
    if (key_size > kBlockSize) {
      Hasher h;
      h.Update(key, key_size);
      h.Final(block);
    } else if (key_size != 0) {
      std::memcpy(block, key, key_size);
    }
    // Steps 4 and 7: K0 ^ ipad and K0 ^ opad start the two hashes.
    for (uint8_t& b : block) b ^= kIpad;
    inner_start_.Update(block, kBlockSize);
    for (uint8_t& b : block) b ^= kIpad ^ kOpad;
    outer_start_.Update(block, kBlockSize);
    detail::WipeBytes(block, sizeof(block));
    inner_ = inner_start_;
  }
  /// The key as a string of bytes.
  explicit Hmac(std::string_view key) noexcept
      : Hmac(key.data(), key.size()) {}

  /// Copies the complete state, including the key.
  Hmac(const Hmac&) = default;
  /// Copies the complete state, including the key.
  Hmac& operator=(const Hmac&) = default;
  /// The hashers wipe their states, including the key, when destroyed.
  ~Hmac() = default;

  /// Starts a new message with the same key.
  void Reset() noexcept { inner_ = inner_start_; }

  /// Absorbs `size` bytes of the message; `data` may be null if `size` is
  /// zero.
  Hmac& Update(const void* data, size_t size) noexcept {
    inner_.Update(data, size);
    return *this;
  }
  /// Absorbs the bytes of a string (without any terminator).
  Hmac& Update(std::string_view bytes) noexcept {
    return Update(bytes.data(), bytes.size());
  }

  /// Writes the tag (exactly `kTagSize` bytes) to `out` and resets, ready
  /// for the next message with the same key.
  void Final(uint8_t* out) noexcept {
    uint8_t inner_hash[kTagSize];
    inner_.Final(inner_hash);
    Hasher outer = outer_start_;
    outer.Update(inner_hash, kTagSize);
    outer.Final(out);
    detail::WipeBytes(inner_hash, sizeof(inner_hash));
    Reset();
  }
  /// Returns the tag and resets.
  Tag Final() noexcept {
    Tag tag;
    Final(tag.data());
    return tag;
  }

  /// Computes the tag and compares its first `tag_size` bytes with `tag` in
  /// constant time, then resets. A tag shorter than the full one is a
  /// truncated tag (FIPS 198-1, 5).
  ///
  /// Returns false if `tag_size` is below `kMinTagSize` or above `kTagSize`.
  /// The tag length must be fixed by the protocol, never taken from the
  /// message: a forger who may choose it picks the shortest.
  bool Verify(const uint8_t* tag, size_t tag_size) noexcept {
    if (tag_size < kMinTagSize || tag_size > kTagSize) {
      Reset();
      return false;
    }
    uint8_t computed[kTagSize];
    Final(computed);
    const bool equal = detail::ConstantTimeEqual(computed, tag, tag_size);
    detail::WipeBytes(computed, sizeof(computed));
    return equal;
  }
  /// Compares with a complete tag.
  bool Verify(const Tag& tag) noexcept { return Verify(tag.data(), kTagSize); }

  /// One-shot: the tag of `data` under `key`.
  static Tag Mac(const void* key, size_t key_size, const void* data,
                 size_t size) noexcept {
    Hmac mac(key, key_size);
    mac.Update(data, size);
    return mac.Final();
  }
  /// One-shot for keys and messages held in strings.
  static Tag Mac(std::string_view key, std::string_view data) noexcept {
    return Mac(key.data(), key.size(), data.data(), data.size());
  }

 private:
  static constexpr uint8_t kIpad = 0x36;
  static constexpr uint8_t kOpad = 0x5C;

  Hasher inner_start_;  // after absorbing K0 ^ ipad
  Hasher outer_start_;  // after absorbing K0 ^ opad
  Hasher inner_;        // inner_start_ plus the message so far
};

/// HKDF (RFC 5869; an instance of the two-step key derivation of SP
/// 800-56C): derives
/// keys from input keying material such as a Diffie-Hellman shared secret.
///
/// @code
///   uint8_t key[32];
///   bool ok = hwysha::HkdfSha256::DeriveKey(salt, salt_len, secret,
///                                           secret_len, info, info_len,
///                                           key, sizeof(key));
///
///   // Or in two steps, to derive several keys from one PRK:
///   auto prk = hwysha::HkdfSha256::Extract(salt, salt_len, secret, len);
///   hwysha::HkdfSha256::Expand(prk, "client key", client_key, 32);
///   hwysha::HkdfSha256::Expand(prk, "server key", server_key, 32);
/// @endcode
///
/// The functions that produce output return false, and write nothing, if
/// more than `kMaxOutputSize` bytes are requested.
///
/// @tparam Hasher  A hasher with a fixed digest, e.g. `hwysha::Sha256`.
template <class Hasher>
class Hkdf {
 public:
  /// HashLen: size of the PRK and of each block of output.
  static constexpr size_t kHashSize = Hasher::kDigestSize;
  /// Longest output of Expand(): 255 * HashLen (RFC 5869, 2.3).
  static constexpr size_t kMaxOutputSize = 255 * kHashSize;

  /// The pseudorandom key that Extract() returns.
  using Prk = std::array<uint8_t, kHashSize>;
  /// The HMAC that HKDF is built on.
  using Mac = Hmac<Hasher>;

  Hkdf() = delete;

  /// HKDF-Extract (RFC 5869, 2.2): PRK = HMAC(salt, IKM).
  ///
  /// @param salt       Optional salt; empty means HashLen zero bytes, which
  ///                   gives the same HMAC key.
  /// @param salt_size  Size of the salt in bytes.
  /// @param ikm        Input keying material.
  /// @param ikm_size   Size of the input keying material in bytes.
  static Prk Extract(const void* salt, size_t salt_size, const void* ikm,
                     size_t ikm_size) noexcept {
    return Hmac<Hasher>::Mac(salt, salt_size, ikm, ikm_size);
  }
  /// HKDF-Extract with salt and IKM held in strings.
  static Prk Extract(std::string_view salt, std::string_view ikm) noexcept {
    return Extract(salt.data(), salt.size(), ikm.data(), ikm.size());
  }

  /// HKDF-Expand (RFC 5869, 2.3): writes `out_size` bytes of output keying
  /// material derived from `prk` and the context `info`.
  ///
  /// @param prk        Pseudorandom key, normally from Extract(); RFC 5869
  ///                   asks for at least HashLen bytes.
  /// @param prk_size   Size of the PRK in bytes.
  /// @param info       Context and application specific information; may
  ///                   be empty.
  /// @param info_size  Size of `info` in bytes.
  /// @param out        Receives the output keying material.
  /// @param out_size   Bytes to write, at most `kMaxOutputSize`.
  /// @return false, with nothing written, if `out_size` is too large.
  static bool Expand(const void* prk, size_t prk_size, const void* info,
                     size_t info_size, uint8_t* out,
                     size_t out_size) noexcept {
    if (out_size > kMaxOutputSize) return false;
    Hmac<Hasher> mac(prk, prk_size);
    // T(i) = HMAC(PRK, T(i-1) || info || i), with T(0) empty.
    uint8_t t[kHashSize];
    uint8_t counter = 1;
    for (size_t pos = 0; pos < out_size; pos += kHashSize, ++counter) {
      if (pos != 0) mac.Update(t, kHashSize);
      mac.Update(info, info_size);
      mac.Update(&counter, 1);
      mac.Final(t);
      const size_t n = out_size - pos < kHashSize ? out_size - pos : kHashSize;
      std::memcpy(out + pos, t, n);
    }
    detail::WipeBytes(t, sizeof(t));
    return true;
  }
  /// HKDF-Expand with a PRK from Extract() and `info` held in a string.
  static bool Expand(const Prk& prk, std::string_view info, uint8_t* out,
                     size_t out_size) noexcept {
    return Expand(prk.data(), prk.size(), info.data(), info.size(), out,
                  out_size);
  }

  /// HKDF (RFC 5869, 2): Extract, then Expand. The PRK is wiped afterwards.
  /// @return false, with nothing written, if `out_size` is too large.
  static bool DeriveKey(const void* salt, size_t salt_size, const void* ikm,
                        size_t ikm_size, const void* info, size_t info_size,
                        uint8_t* out, size_t out_size) noexcept {
    if (out_size > kMaxOutputSize) return false;
    Prk prk = Extract(salt, salt_size, ikm, ikm_size);
    Expand(prk.data(), prk.size(), info, info_size, out, out_size);
    detail::WipeBytes(prk.data(), prk.size());
    return true;
  }
  /// HKDF with salt, IKM and info held in strings.
  static bool DeriveKey(std::string_view salt, std::string_view ikm,
                        std::string_view info, uint8_t* out,
                        size_t out_size) noexcept {
    return DeriveKey(salt.data(), salt.size(), ikm.data(), ikm.size(),
                     info.data(), info.size(), out, out_size);
  }
};

/// HMAC-SHA-224.
using HmacSha224 = Hmac<Sha224>;
/// HMAC-SHA-256.
using HmacSha256 = Hmac<Sha256>;
/// HMAC-SHA-384.
using HmacSha384 = Hmac<Sha384>;
/// HMAC-SHA-512.
using HmacSha512 = Hmac<Sha512>;
/// HMAC-SHA-512/224.
using HmacSha512_224 = Hmac<Sha512_224>;
/// HMAC-SHA-512/256.
using HmacSha512_256 = Hmac<Sha512_256>;
/// HMAC-SHA3-224.
using HmacSha3_224 = Hmac<Sha3_224>;
/// HMAC-SHA3-256.
using HmacSha3_256 = Hmac<Sha3_256>;
/// HMAC-SHA3-384.
using HmacSha3_384 = Hmac<Sha3_384>;
/// HMAC-SHA3-512.
using HmacSha3_512 = Hmac<Sha3_512>;

/// HKDF with SHA-224.
using HkdfSha224 = Hkdf<Sha224>;
/// HKDF with SHA-256.
using HkdfSha256 = Hkdf<Sha256>;
/// HKDF with SHA-384.
using HkdfSha384 = Hkdf<Sha384>;
/// HKDF with SHA-512.
using HkdfSha512 = Hkdf<Sha512>;
/// HKDF with SHA-512/224.
using HkdfSha512_224 = Hkdf<Sha512_224>;
/// HKDF with SHA-512/256.
using HkdfSha512_256 = Hkdf<Sha512_256>;
/// HKDF with SHA3-224.
using HkdfSha3_224 = Hkdf<Sha3_224>;
/// HKDF with SHA3-256.
using HkdfSha3_256 = Hkdf<Sha3_256>;
/// HKDF with SHA3-384.
using HkdfSha3_384 = Hkdf<Sha3_384>;
/// HKDF with SHA3-512.
using HkdfSha3_512 = Hkdf<Sha3_512>;

}  // namespace hwysha

#endif  // HWYSHA_HMAC_H_
