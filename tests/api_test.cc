// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// Tests of the public API beyond correctness of single digests: streaming in
// arbitrary chunks, reuse after Final(), copying, incremental squeezing.

#include <cstring>
#include <string>

#include "doctest.h"
#include "hwysha/hwysha.h"
#include "test_util.h"

namespace hwysha_test {
namespace {

// Long enough to cover several blocks of every algorithm (max block 168 B)
// plus all possible partial-block tails.
constexpr size_t kMessageSize = 3 * 168 + 77;

#define HWYSHA_FIXED_HASHERS                                               \
  hwysha::Sha224, hwysha::Sha256, hwysha::Sha384, hwysha::Sha512,          \
      hwysha::Sha512_224, hwysha::Sha512_256, hwysha::Sha3_224,            \
      hwysha::Sha3_256, hwysha::Sha3_384, hwysha::Sha3_512

TEST_CASE_TEMPLATE("Splitting the input at any position gives the same digest",
                   Hasher, HWYSHA_FIXED_HASHERS) {
  const Bytes msg = PseudoRandomBytes(kMessageSize, 1);
  const auto expected = Hasher::Hash(msg.data(), msg.size());

  for (size_t split = 0; split <= msg.size(); ++split) {
    Hasher h;
    h.Update(msg.data(), split);
    h.Update(msg.data() + split, msg.size() - split);
    CAPTURE(split);
    REQUIRE(h.Final() == expected);
  }
}

TEST_CASE_TEMPLATE("Byte-by-byte and odd-sized chunks give the same digest",
                   Hasher, HWYSHA_FIXED_HASHERS) {
  const Bytes msg = PseudoRandomBytes(kMessageSize, 2);
  const auto expected = Hasher::Hash(msg.data(), msg.size());

  for (size_t chunk : {size_t{1}, size_t{3}, size_t{63}, size_t{65},
                       size_t{127}, size_t{129}, size_t{200}}) {
    Hasher h;
    for (size_t pos = 0; pos < msg.size(); pos += chunk) {
      const size_t n = msg.size() - pos < chunk ? msg.size() - pos : chunk;
      h.Update(msg.data() + pos, n);
    }
    CAPTURE(chunk);
    CHECK(h.Final() == expected);
  }
}

TEST_CASE_TEMPLATE("Final() resets the hasher; copies are independent", Hasher,
                   HWYSHA_FIXED_HASHERS) {
  const Bytes a = PseudoRandomBytes(100, 3);
  const Bytes b = PseudoRandomBytes(300, 4);

  Hasher h;
  h.Update(a.data(), a.size());
  const auto first = h.Final();
  h.Update(a.data(), a.size());
  CHECK(h.Final() == first);  // reused after Final()

  // Copy after a common prefix, then diverge.
  Hasher prefix;
  prefix.Update(a.data(), a.size());
  Hasher copy = prefix;
  copy.Update(b.data(), b.size());
  Bytes ab = a;
  ab.insert(ab.end(), b.begin(), b.end());
  CHECK(copy.Final() == Hasher::Hash(ab.data(), ab.size()));
  CHECK(prefix.Final() == first);

  // Reset() discards absorbed input.
  h.Update(b.data(), b.size());
  h.Reset();
  h.Update(a.data(), a.size());
  CHECK(h.Final() == first);
}

TEST_CASE_TEMPLATE("Empty input may be passed as nullptr", Hasher,
                   HWYSHA_FIXED_HASHERS) {
  Hasher h;
  h.Update(nullptr, 0);
  CHECK(h.Final() == Hasher::Hash(std::string_view()));
}

// Well-known digests of "abc" (FIPS 180-4 / FIPS 202 examples), also
// documenting how to call the one-shot API.
TEST_CASE("Known answers for \"abc\"") {
  CHECK(ToHex(hwysha::Sha256::Hash("abc")) ==
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  CHECK(ToHex(hwysha::Sha512::Hash("abc")) ==
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
  CHECK(ToHex(hwysha::Sha3_256::Hash("abc")) ==
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
  CHECK(ToHex(hwysha::Shake128::Hash<32>("abc")) ==
        "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8");
}

TEST_CASE_TEMPLATE("SHAKE output can be squeezed incrementally", Xof,
                   hwysha::Shake128, hwysha::Shake256) {
  const Bytes msg = PseudoRandomBytes(500, 5);
  constexpr size_t kOutSize = 3 * Xof::kBlockSize + 17;
  Bytes expected(kOutSize);
  Xof::Hash(msg.data(), msg.size(), expected.data(), expected.size());

  for (size_t chunk : {size_t{1}, size_t{7}, Xof::kBlockSize - 1,
                       Xof::kBlockSize, Xof::kBlockSize + 1}) {
    Xof xof;
    xof.Update(msg.data(), 123);
    xof.Update(msg.data() + 123, msg.size() - 123);
    Bytes out(kOutSize);
    for (size_t pos = 0; pos < out.size(); pos += chunk) {
      const size_t n = out.size() - pos < chunk ? out.size() - pos : chunk;
      xof.Squeeze(out.data() + pos, n);
    }
    CAPTURE(chunk);
    CHECK(out == expected);
  }
}

TEST_CASE("Runtime information") {
  CHECK(std::string(hwysha::Version()) == HWYSHA_VERSION_STRING);
  CHECK(std::strlen(hwysha::KernelName(hwysha::Kernel::kSha256)) > 0);
  CHECK(std::strlen(hwysha::KernelName(hwysha::Kernel::kSha512)) > 0);
  CHECK(std::strlen(hwysha::KernelName(hwysha::Kernel::kKeccak)) > 0);
  CHECK(!hwysha::HighwayTargets().empty());
}

}  // namespace
}  // namespace hwysha_test
