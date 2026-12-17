// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

/// @file
/// SHA-3 derived functions from NIST SP 800-185: cSHAKE, KMAC and
/// TupleHash, each with 128 and 256 bit security.
///
/// | Type           | What it is                                | Rate  |
/// |----------------|-------------------------------------------|-------|
/// | `CShake128`    | SHAKE128 with a customization string      | 168 B |
/// | `CShake256`    | SHAKE256 with a customization string      | 136 B |
/// | `Kmac128`      | KMAC128 (MAC, keyed PRF) and KMACXOF128   | 168 B |
/// | `Kmac256`      | KMAC256 (MAC, keyed PRF) and KMACXOF256   | 136 B |
/// | `TupleHash128` | TupleHash128 and TupleHashXOF128          | 168 B |
/// | `TupleHash256` | TupleHash256 and TupleHashXOF256          | 136 B |
///
/// All of them run on the Keccak sponge of `sha3.h` and use the same
/// Keccak-f[1600] kernels.
///
/// The *customization string* S separates uses: the same input with a
/// different S gives unrelated output. It is a byte string here, as in
/// most implementations (SP 800-185 allows bit strings).
///
/// KMAC and TupleHash have two output modes. `Final(out, size)` gives the
/// function with output length L = 8 * size bits: the length is part of
/// the input, so outputs of different lengths are unrelated. `Squeeze()`
/// gives the XOF variant (KMACXOF, TupleHashXOF): output of any length,
/// read incrementally, where shorter output is a prefix of longer output.

#ifndef HWYSHA_SP800_185_H_
#define HWYSHA_SP800_185_H_

#include <array>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <string_view>

#include "hwysha/export.h"
#include "hwysha/sha3.h"

namespace hwysha {
namespace detail {

/// The cSHAKE sponge with the encodings of SP 800-185, section 2.3, and a
/// saved start state for cheap restarts with the same key and strings.
class HWYSHA_API Sp800185Sponge {
 public:
  /// Starts cSHAKE with function name N and customization string S
  /// (SP 800-185, 3.3): absorbs bytepad(encode_string(N) ||
  /// encode_string(S), rate). If both are empty, this is SHAKE (FIPS 202),
  /// as the standard requires.
  void Init(size_t rate_bytes, const uint8_t* n, size_t n_size,
            const uint8_t* s, size_t s_size) noexcept;
  /// Absorbs bytepad(encode_string(key), rate), the key block of KMAC.
  void AbsorbKey(const uint8_t* key, size_t size) noexcept;
  /// Saves the current state as the one Restart() returns to.
  void MarkStart() noexcept;
  /// Returns to the state saved by MarkStart(), with the active kernel.
  void Restart() noexcept;

  void Absorb(const uint8_t* data, size_t size) noexcept {
    sponge_.Absorb(data, size);
  }
  /// Absorbs encode_string(data): its length in bits, then the bytes.
  void AbsorbEncodedString(const uint8_t* data, size_t size) noexcept;
  /// Plain squeeze, for cSHAKE.
  void Squeeze(uint8_t* out, size_t size) noexcept {
    sponge_.Squeeze(out, size);
  }
  /// KMAC / TupleHash with L = 8 * size: absorbs right_encode(L), writes
  /// `size` bytes, then restarts.
  void FinalWithLength(uint8_t* out, size_t size) noexcept;
  /// Like FinalWithLength(), but compares the output with `expected` in
  /// constant time instead of writing it. False if `size` < 4 (SP 800-185,
  /// 8.4.2: a MAC must have at least 32 bits).
  bool VerifyWithLength(const uint8_t* expected, size_t size) noexcept;
  /// KMACXOF / TupleHashXOF: the first call absorbs right_encode(0).
  void SqueezeXof(uint8_t* out, size_t size) noexcept;
  /// Overwrites the state, including the saved start state, with zeros.
  void Wipe() noexcept;

 private:
  void AbsorbRightEncode(uint64_t value) noexcept;
  /// Absorbs zeros up to the next multiple of the rate (bytepad).
  void PadToBlock(size_t absorbed) noexcept;

  KeccakSponge sponge_;
  KeccakSponge start_;
  size_t rate_;
  bool xof_started_;
};

// Shared rate: 200 - 2 * security / 8 bytes.
constexpr size_t Sp800185Rate(size_t security_bits) {
  return KeccakSponge::kStateBytes - 2 * (security_bits / 8);
}

inline const uint8_t* AsBytes(const void* p) {
  return static_cast<const uint8_t*>(p);
}
inline const uint8_t* AsBytes(std::string_view s) {
  return reinterpret_cast<const uint8_t*>(s.data());
}

}  // namespace detail

/// cSHAKE128 or cSHAKE256 (SP 800-185, section 3): SHAKE with a
/// customization string. Used like `Shake128`:
///
/// @code
///   hwysha::CShake128 xof("my protocol v1: key derivation");
///   xof.Update(secret, secret_len);
///   xof.Squeeze(key, 32);
/// @endcode
///
/// With an empty customization string and function name it is exactly
/// SHAKE128 / SHAKE256.
///
/// @tparam kSecurityBits 128 or 256.
template <size_t kSecurityBits>
class CShake {
  static_assert(kSecurityBits == 128 || kSecurityBits == 256,
                "cSHAKE is defined for 128 and 256 bit security only");

 public:
  /// Rate in bytes: 168 for cSHAKE128, 136 for cSHAKE256.
  static constexpr size_t kBlockSize = detail::Sp800185Rate(kSecurityBits);

  /// @param customization  The customization string S; may be empty.
  /// @param function_name  The function name N. Reserved for functions
  ///                       NIST defines on top of cSHAKE; leave it empty
  ///                       otherwise (SP 800-185, 3.2).
  explicit CShake(std::string_view customization = {},
                  std::string_view function_name = {}) noexcept {
    core_.Init(kBlockSize, detail::AsBytes(function_name),
               function_name.size(), detail::AsBytes(customization),
               customization.size());
    core_.MarkStart();
  }
  /// Overwrites the internal state with zeros.
  ~CShake() { core_.Wipe(); }
  /// Copies the complete state, including the output position.
  CShake(const CShake&) = default;
  /// Copies the complete state, including the output position.
  CShake& operator=(const CShake&) = default;

  /// Starts a new message with the same customization string.
  void Reset() noexcept { core_.Restart(); }

  /// Absorbs input. Must not be called after the first Squeeze() unless
  /// Reset() is called in between.
  CShake& Update(const void* data, size_t size) noexcept {
    core_.Absorb(detail::AsBytes(data), size);
    return *this;
  }
  /// Absorbs the bytes of a string (without any terminator).
  CShake& Update(std::string_view bytes) noexcept {
    return Update(bytes.data(), bytes.size());
  }

  /// Writes the next `size` bytes of output to `out`.
  void Squeeze(uint8_t* out, size_t size) noexcept { core_.Squeeze(out, size); }

  /// One-shot: hashes `data` and writes `out_size` bytes of output.
  static void Hash(const void* data, size_t size, uint8_t* out,
                   size_t out_size, std::string_view customization = {},
                   std::string_view function_name = {}) noexcept {
    CShake xof(customization, function_name);
    xof.Update(data, size);
    xof.Squeeze(out, out_size);
  }

 private:
  detail::Sp800185Sponge core_;
};

/// KMAC128 or KMAC256 (SP 800-185, section 4): a keyed hash on cSHAKE,
/// for message authentication codes and pseudorandom functions.
///
/// @code
///   hwysha::Kmac256 mac(key, key_len, "my protocol v1");
///   mac.Update(message, message_len);
///   auto tag = mac.Final<32>();         // KMAC256 with L = 256
///
///   hwysha::Kmac256 check(key, key_len, "my protocol v1");
///   check.Update(message, message_len);
///   bool ok = check.Verify(tag.data(), tag.size());  // constant time
/// @endcode
///
/// The key should have at least as many bits as the security strength:
/// 16 bytes for KMAC128, 32 bytes for KMAC256 (SP 800-185, 8.4.1).
///
/// The object keeps the absorbed key, so Final(), Verify() and Reset() are
/// cheap; the destructor wipes it.
///
/// @tparam kSecurityBits 128 or 256.
template <size_t kSecurityBits>
class Kmac {
  static_assert(kSecurityBits == 128 || kSecurityBits == 256,
                "KMAC is defined for 128 and 256 bit security only");

 public:
  /// Rate in bytes: 168 for KMAC128, 136 for KMAC256.
  static constexpr size_t kBlockSize = detail::Sp800185Rate(kSecurityBits);

  /// @param key            The key K.
  /// @param key_size       Size of the key in bytes; may be 0.
  /// @param customization  The customization string S; may be empty.
  Kmac(const void* key, size_t key_size,
       std::string_view customization = {}) noexcept {
    static constexpr char kName[] = "KMAC";
    core_.Init(kBlockSize, detail::AsBytes(kName), 4,
               detail::AsBytes(customization), customization.size());
    core_.AbsorbKey(detail::AsBytes(key), key_size);
    core_.MarkStart();
  }
  /// The key as a string of bytes.
  explicit Kmac(std::string_view key,
                std::string_view customization = {}) noexcept
      : Kmac(key.data(), key.size(), customization) {}
  /// Overwrites the internal state, including the absorbed key, with zeros.
  ~Kmac() { core_.Wipe(); }
  /// Copies the complete state, including the key.
  Kmac(const Kmac&) = default;
  /// Copies the complete state, including the key.
  Kmac& operator=(const Kmac&) = default;

  /// Starts a new message with the same key and customization string.
  void Reset() noexcept { core_.Restart(); }

  /// Absorbs message bytes. Must not be called after the first Squeeze()
  /// unless Reset() is called in between.
  Kmac& Update(const void* data, size_t size) noexcept {
    core_.Absorb(detail::AsBytes(data), size);
    return *this;
  }
  /// Absorbs the bytes of a string (without any terminator).
  Kmac& Update(std::string_view bytes) noexcept {
    return Update(bytes.data(), bytes.size());
  }

  /// KMAC with output length L = 8 * `size` bits: writes the output to
  /// `out` and resets, ready for the next message with the same key.
  void Final(uint8_t* out, size_t size) noexcept {
    core_.FinalWithLength(out, size);
  }
  /// KMAC returning `kOutBytes` bytes, e.g. `mac.Final<32>()`.
  template <size_t kOutBytes>
  std::array<uint8_t, kOutBytes> Final() noexcept {
    std::array<uint8_t, kOutBytes> out;
    Final(out.data(), out.size());
    return out;
  }

  /// Computes KMAC with L = 8 * `tag_size` and compares it with `tag` in
  /// constant time, then resets. Returns false for tags shorter than 4
  /// bytes, which SP 800-185 does not allow for MACs (8.4.2).
  bool Verify(const uint8_t* tag, size_t tag_size) noexcept {
    return core_.VerifyWithLength(tag, tag_size);
  }

  /// KMACXOF: writes the next `size` bytes of output, of a stream of any
  /// length. Not interchangeable with Final(): KMACXOF output is unrelated
  /// to KMAC output.
  void Squeeze(uint8_t* out, size_t size) noexcept {
    core_.SqueezeXof(out, size);
  }

  /// One-shot KMAC: writes `out_size` bytes (L = 8 * out_size).
  static void Mac(const void* key, size_t key_size, const void* data,
                  size_t size, uint8_t* out, size_t out_size,
                  std::string_view customization = {}) noexcept {
    Kmac mac(key, key_size, customization);
    mac.Update(data, size);
    mac.Final(out, out_size);
  }

 private:
  detail::Sp800185Sponge core_;
};

/// TupleHash128 or TupleHash256 (SP 800-185, section 5): hashes a sequence
/// of byte strings such that the boundaries count. ("ab", "c") and
/// ("a", "bc") give different results, while concatenating the strings
/// would make them equal.
///
/// @code
///   hwysha::TupleHash256 h("my protocol v1: transcript");
///   h.Add(client_nonce).Add(server_nonce).Add(public_key);
///   auto digest = h.Final<32>();
/// @endcode
///
/// Each Add() adds one complete element; its length is absorbed first.
///
/// @tparam kSecurityBits 128 or 256.
template <size_t kSecurityBits>
class TupleHash {
  static_assert(kSecurityBits == 128 || kSecurityBits == 256,
                "TupleHash is defined for 128 and 256 bit security only");

 public:
  /// Rate in bytes: 168 for TupleHash128, 136 for TupleHash256.
  static constexpr size_t kBlockSize = detail::Sp800185Rate(kSecurityBits);

  /// @param customization  The customization string S; may be empty.
  explicit TupleHash(std::string_view customization = {}) noexcept {
    static constexpr char kName[] = "TupleHash";
    core_.Init(kBlockSize, detail::AsBytes(kName), 9,
               detail::AsBytes(customization), customization.size());
    core_.MarkStart();
  }
  /// Overwrites the internal state with zeros.
  ~TupleHash() { core_.Wipe(); }
  /// Copies the complete state.
  TupleHash(const TupleHash&) = default;
  /// Copies the complete state.
  TupleHash& operator=(const TupleHash&) = default;

  /// Starts a new, empty tuple with the same customization string.
  void Reset() noexcept { core_.Restart(); }

  /// Appends one element of `size` bytes to the tuple. Must not be called
  /// after the first Squeeze() unless Reset() is called in between.
  TupleHash& Add(const void* data, size_t size) noexcept {
    core_.AbsorbEncodedString(detail::AsBytes(data), size);
    return *this;
  }
  /// Appends one element, the bytes of a string (without any terminator).
  TupleHash& Add(std::string_view element) noexcept {
    return Add(element.data(), element.size());
  }

  /// TupleHash with output length L = 8 * `size` bits: writes the output
  /// to `out` and resets.
  void Final(uint8_t* out, size_t size) noexcept {
    core_.FinalWithLength(out, size);
  }
  /// TupleHash returning `kOutBytes` bytes, e.g. `h.Final<32>()`.
  template <size_t kOutBytes>
  std::array<uint8_t, kOutBytes> Final() noexcept {
    std::array<uint8_t, kOutBytes> out;
    Final(out.data(), out.size());
    return out;
  }

  /// TupleHashXOF: writes the next `size` bytes of output, of a stream of
  /// any length. Unrelated to the output of Final().
  void Squeeze(uint8_t* out, size_t size) noexcept {
    core_.SqueezeXof(out, size);
  }

  /// One-shot TupleHash of `elements`: writes `out_size` bytes
  /// (L = 8 * out_size).
  static void Hash(std::initializer_list<std::string_view> elements,
                   uint8_t* out, size_t out_size,
                   std::string_view customization = {}) noexcept {
    TupleHash h(customization);
    for (std::string_view e : elements) h.Add(e);
    h.Final(out, out_size);
  }

 private:
  detail::Sp800185Sponge core_;
};

/// cSHAKE128 (rate 168 bytes).
using CShake128 = CShake<128>;
/// cSHAKE256 (rate 136 bytes).
using CShake256 = CShake<256>;
/// KMAC128 and KMACXOF128.
using Kmac128 = Kmac<128>;
/// KMAC256 and KMACXOF256.
using Kmac256 = Kmac<256>;
/// TupleHash128 and TupleHashXOF128.
using TupleHash128 = TupleHash<128>;
/// TupleHash256 and TupleHashXOF256.
using TupleHash256 = TupleHash<256>;

}  // namespace hwysha

#endif  // HWYSHA_SP800_185_H_
