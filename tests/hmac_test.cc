// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// HMAC and HKDF: the NIST CAVP HMAC vectors, the RFC 4231 and RFC 5869 test
// cases and further vectors from an independent implementation
// (hmac_vectors.inc), with every kernel, plus the behaviour of the API.

#include <algorithm>
#include <array>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include "doctest.h"
#include "hwysha/hwysha.h"
#include "kernel_util.h"
#include "test_util.h"

namespace hwysha_test {
namespace {

struct HmacVector {
  const char* comment;
  const char* hash;
  const char* key;
  const char* msg;
  const char* tag;
};

struct HkdfVector {
  const char* comment;
  const char* hash;
  const char* ikm;
  const char* salt;
  const char* info;
  size_t length;
  const char* prk;
  const char* okm;
};

#include "hmac_vectors.inc"

// Calls `f(Hasher{})` with the hasher named `name` ("SHA-256", "SHA3-512",
// ...) and returns the kernel family it runs on.
template <class F>
hwysha::Kernel WithHasher(const std::string& name, const F& f) {
  using hwysha::Kernel;
  if (name == "SHA-224") return f(hwysha::Sha224{}), Kernel::kSha256;
  if (name == "SHA-256") return f(hwysha::Sha256{}), Kernel::kSha256;
  if (name == "SHA-384") return f(hwysha::Sha384{}), Kernel::kSha512;
  if (name == "SHA-512") return f(hwysha::Sha512{}), Kernel::kSha512;
  if (name == "SHA-512/224") return f(hwysha::Sha512_224{}), Kernel::kSha512;
  if (name == "SHA-512/256") return f(hwysha::Sha512_256{}), Kernel::kSha512;
  if (name == "SHA3-224") return f(hwysha::Sha3_224{}), Kernel::kKeccak;
  if (name == "SHA3-256") return f(hwysha::Sha3_256{}), Kernel::kKeccak;
  if (name == "SHA3-384") return f(hwysha::Sha3_384{}), Kernel::kKeccak;
  if (name == "SHA3-512") return f(hwysha::Sha3_512{}), Kernel::kKeccak;
  FAIL("unknown hash " << name);
  return Kernel::kSha256;
}

// The kernel family of the hash `name`.
hwysha::Kernel FamilyOf(const std::string& name) {
  return WithHasher(name, [](auto) {});
}

// Checks one tag with the one-shot function, with streaming input in
// chunks of 7 bytes and a copy halfway, and with Verify().
template <class Hasher>
void CheckTag(const Bytes& key, const Bytes& msg, const std::string& tag) {
  using Mac = hwysha::Hmac<Hasher>;
  const Bytes expected = FromHex(tag);
  REQUIRE(expected.size() <= Mac::kTagSize);

  const auto one_shot = Mac::Mac(key.data(), key.size(), msg.data(),
                                 msg.size());
  CHECK(ToHex(one_shot.data(), expected.size()) == tag);

  Mac mac(key.data(), key.size());
  for (size_t pos = 0; pos < msg.size(); pos += 7) {
    if (pos == msg.size() / 2 / 7 * 7) {
      Mac copy = mac;
      mac.Reset();  // must not affect the copy
      mac = copy;
    }
    mac.Update(msg.data() + pos, msg.size() - pos < 7 ? msg.size() - pos : 7);
  }
  CHECK(ToHex(mac.Final().data(), expected.size()) == tag);

  // Final() returned to the keyed state.
  mac.Update(msg.data(), msg.size());
  CHECK(mac.Verify(expected.data(), expected.size()));
  Bytes wrong = expected;
  wrong[wrong.size() / 2] ^= 0x10;
  mac.Update(msg.data(), msg.size());
  CHECK_FALSE(mac.Verify(wrong.data(), wrong.size()));
}

// ---------------------------------------------------------------- vectors

TEST_CASE("HMAC: NIST CAVP vectors") {
  const std::vector<RspRecord> records = ReadRspFile("hmac/HMAC.rsp");
  REQUIRE(records.size() == 1275);
  // Records per hash: [L=28] 375, [L=32] 225, [L=48] 300, [L=64] 375.
  const std::pair<std::string, size_t> kHashes[] = {
      {"SHA-224", 375}, {"SHA-256", 225}, {"SHA-384", 300}, {"SHA-512", 375}};
  for (const auto& hash : kHashes) {
    // Not a structured binding: C++17 lambdas cannot capture those.
    const std::string& name = hash.first;
    const size_t count = hash.second;
    CAPTURE(name);
    ForEachKernel(FamilyOf(name), [&] {
      size_t checked = 0;
      WithHasher(name, [&](auto hasher) {
        using Hasher = decltype(hasher);
        for (const RspRecord& r : records) {
          // [L=n]: the digest size in bytes selects the hash.
          if (std::stoul(r.section.at("L")) != Hasher::kDigestSize) continue;
          CAPTURE(r.Field("Count"));
          const Bytes key = FromHex(r.Field("Key"));
          const Bytes msg = FromHex(r.Field("Msg"));
          REQUIRE(key.size() == std::stoul(r.Field("Klen")));
          REQUIRE(r.Field("Mac").size() == 2 * std::stoul(r.Field("Tlen")));
          CheckTag<Hasher>(key, msg, r.Field("Mac"));
          ++checked;
        }
      });
      CHECK(checked == count);
    });
  }
}

TEST_CASE("HMAC: RFC 4231 test cases and further vectors") {
  for (const HmacVector& v : kHmacVectors) {
    CAPTURE(v.comment);
    CAPTURE(v.hash);
    ForEachKernel(FamilyOf(v.hash), [&] {
      WithHasher(v.hash, [&](auto hasher) {
        CheckTag<decltype(hasher)>(FromHex(v.key), FromHex(v.msg), v.tag);
      });
    });
  }
}

TEST_CASE("HKDF: RFC 5869 test cases and further vectors") {
  for (const HkdfVector& v : kHkdfVectors) {
    CAPTURE(v.comment);
    CAPTURE(v.hash);
    ForEachKernel(FamilyOf(v.hash), [&] {
      WithHasher(v.hash, [&](auto hasher) {
        using Kdf = hwysha::Hkdf<decltype(hasher)>;
        const Bytes ikm = FromHex(v.ikm), salt = FromHex(v.salt),
                    info = FromHex(v.info);
        const auto prk =
            Kdf::Extract(salt.data(), salt.size(), ikm.data(), ikm.size());
        CHECK(ToHex(prk) == v.prk);

        Bytes okm(v.length);
        REQUIRE(Kdf::Expand(prk.data(), prk.size(), info.data(), info.size(),
                            okm.data(), okm.size()));
        CHECK(ToHex(okm) == v.okm);

        Bytes derived(v.length);
        REQUIRE(Kdf::DeriveKey(salt.data(), salt.size(), ikm.data(),
                               ikm.size(), info.data(), info.size(),
                               derived.data(), derived.size()));
        CHECK(ToHex(derived) == v.okm);
      });
    });
  }
}

// ---------------------------------------------------------------- the API

std::string_view AsView(const Bytes& b) {
  return {reinterpret_cast<const char*>(b.data()), b.size()};
}

#define HWYSHA_HMAC_TYPES                                                    \
  hwysha::HmacSha224, hwysha::HmacSha256, hwysha::HmacSha512,                \
      hwysha::HmacSha512_256, hwysha::HmacSha3_224, hwysha::HmacSha3_512

TEST_CASE_TEMPLATE("HMAC: Final(), Verify() and Reset() keep the key", Mac,
                   HWYSHA_HMAC_TYPES) {
  const Bytes key = PseudoRandomBytes(20, 1), msg = PseudoRandomBytes(300, 2);
  const auto expected = Mac::Mac(key.data(), key.size(), msg.data(),
                                 msg.size());

  Mac mac(key.data(), key.size());
  mac.Update(msg.data(), msg.size());
  CHECK(mac.Final() == expected);
  mac.Update(msg.data(), msg.size());
  CHECK(mac.Verify(expected));
  mac.Update(msg.data(), msg.size());
  CHECK(mac.Final() == expected);

  // Reset() discards the message, not the key.
  mac.Update("something else");
  mac.Reset();
  mac.Update(msg.data(), msg.size());
  CHECK(mac.Final() == expected);

  // Copies carry the key and are independent.
  Mac copy = mac;
  copy.Update(msg.data(), msg.size());
  mac.Update("abc");
  CHECK(copy.Final() == expected);
  CHECK(mac.Final() != expected);

  // The string overloads.
  CHECK(Mac::Mac(AsView(key), AsView(msg)) == expected);
  Mac from_view{AsView(key)};
  from_view.Update(AsView(msg));
  CHECK(from_view.Final() == expected);
}

TEST_CASE_TEMPLATE("HMAC: Verify() checks every byte and the length", Mac,
                   HWYSHA_HMAC_TYPES) {
  const Bytes key = PseudoRandomBytes(32, 3), msg = PseudoRandomBytes(50, 4);
  const auto tag = Mac::Mac(key.data(), key.size(), msg.data(), msg.size());
  Mac mac(key.data(), key.size());

  for (size_t i = 0; i < Mac::kTagSize; ++i) {
    for (int bit = 0; bit < 8; ++bit) {
      auto wrong = tag;
      wrong[i] ^= static_cast<uint8_t>(1 << bit);
      mac.Update(msg.data(), msg.size());
      CHECK_FALSE(mac.Verify(wrong));
    }
  }

  // Truncated tags of 4 bytes and more; the comparison covers the prefix.
  for (size_t size = Mac::kMinTagSize; size <= Mac::kTagSize; ++size) {
    CAPTURE(size);
    mac.Update(msg.data(), msg.size());
    CHECK(mac.Verify(tag.data(), size));
  }
  // Too short or too long: rejected, and the message is discarded.
  for (size_t size : {size_t{0}, size_t{1}, Mac::kMinTagSize - 1}) {
    CAPTURE(size);
    mac.Update(msg.data(), msg.size());
    CHECK_FALSE(mac.Verify(tag.data(), size));
  }
  std::array<uint8_t, Mac::kTagSize + 1> longer{};
  std::memcpy(longer.data(), tag.data(), tag.size());
  mac.Update(msg.data(), msg.size());
  CHECK_FALSE(mac.Verify(longer.data(), longer.size()));
  mac.Update(msg.data(), msg.size());
  CHECK(mac.Verify(tag));
}

TEST_CASE_TEMPLATE("HMAC: how keys are padded and hashed", Mac,
                   HWYSHA_HMAC_TYPES) {
  const Bytes msg = PseudoRandomBytes(100, 5);
  auto tag = [&](const Bytes& key) {
    return Mac::Mac(key.data(), key.size(), msg.data(), msg.size());
  };
  // K0 is the key padded with zeros: trailing zero bytes do not count, up
  // to the block size.
  CHECK(tag(Bytes{}) == tag(Bytes(Mac::kBlockSize, 0)));
  Bytes key = PseudoRandomBytes(10, 6), padded = key;
  padded.resize(Mac::kBlockSize, 0);
  CHECK(tag(key) == tag(padded));
  // Above the block size, the key is hashed, so every byte counts again.
  const Bytes long_key = PseudoRandomBytes(Mac::kBlockSize + 1, 7);
  Bytes changed = long_key;
  changed.back() ^= 1;
  CHECK(tag(long_key) != tag(changed));
}

TEST_CASE("HMAC: a key longer than the block is replaced by its hash") {
  const Bytes msg = PseudoRandomBytes(100, 8);
  const Bytes key = PseudoRandomBytes(hwysha::Sha256::kBlockSize + 1, 9);
  const auto hashed = hwysha::Sha256::Hash(key.data(), key.size());
  CHECK(hwysha::HmacSha256::Mac(key.data(), key.size(), msg.data(),
                                msg.size()) ==
        hwysha::HmacSha256::Mac(hashed.data(), hashed.size(), msg.data(),
                                msg.size()));

  const Bytes key3 = PseudoRandomBytes(hwysha::Sha3_512::kBlockSize + 1, 10);
  const auto hashed3 = hwysha::Sha3_512::Hash(key3.data(), key3.size());
  CHECK(hwysha::HmacSha3_512::Mac(key3.data(), key3.size(), msg.data(),
                                  msg.size()) ==
        hwysha::HmacSha3_512::Mac(hashed3.data(), hashed3.size(), msg.data(),
                                  msg.size()));
}

#define HWYSHA_HKDF_TYPES                                                    \
  hwysha::HkdfSha224, hwysha::HkdfSha256, hwysha::HkdfSha512,                \
      hwysha::HkdfSha3_256, hwysha::HkdfSha3_512

TEST_CASE_TEMPLATE("HKDF: output lengths up to 255 blocks", Kdf,
                   HWYSHA_HKDF_TYPES) {
  const auto prk = Kdf::Extract("salt", "input keying material");
  const std::string info = "context";

  Bytes full(Kdf::kMaxOutputSize);
  REQUIRE(Kdf::Expand(prk, info, full.data(), full.size()));

  // Shorter output is a prefix of longer output.
  for (size_t size : {size_t{0}, size_t{1}, Kdf::kHashSize - 1, Kdf::kHashSize,
                      Kdf::kHashSize + 1, 3 * Kdf::kHashSize + 5}) {
    CAPTURE(size);
    Bytes out(size);
    REQUIRE(Kdf::Expand(prk, info, out.data(), out.size()));
    CHECK(std::equal(out.begin(), out.end(), full.begin()));
  }

  // The last block is T(255) = HMAC(PRK, T(254) || info || 0xff), computed
  // here from the block before it.
  const size_t h = Kdf::kHashSize;
  typename Kdf::Mac mac(prk.data(), prk.size());
  mac.Update(full.data() + 253 * h, h).Update(info).Update("\xff", 1);
  const auto last = mac.Final();
  CHECK(std::equal(last.begin(), last.end(), full.begin() + 254 * h));

  // One byte more is refused, and nothing is written.
  Bytes too_long(Kdf::kMaxOutputSize + 1, 0xA5);
  CHECK_FALSE(Kdf::Expand(prk, info, too_long.data(), too_long.size()));
  CHECK_FALSE(Kdf::DeriveKey("salt", "input keying material", info,
                             too_long.data(), too_long.size()));
  CHECK(std::all_of(too_long.begin(), too_long.end(),
                    [](uint8_t b) { return b == 0xA5; }));

  // DeriveKey() is Extract() then Expand().
  Bytes derived(Kdf::kMaxOutputSize);
  REQUIRE(Kdf::DeriveKey("salt", "input keying material", info,
                         derived.data(), derived.size()));
  CHECK(derived == full);
}

TEST_CASE_TEMPLATE("HKDF: an empty salt is HashLen zero bytes", Kdf,
                   HWYSHA_HKDF_TYPES) {
  const Bytes zeros(Kdf::kHashSize, 0);
  CHECK(Kdf::Extract("", "ikm") == Kdf::Extract(AsView(zeros), "ikm"));
}

}  // namespace
}  // namespace hwysha_test
