// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// SHA-2 against the NIST CAVP byte-oriented test vectors
// (https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program,
// "Secure Hashing"). See "The Secure Hash Algorithm Validation System
// (SHAVS)" for the definition of the ShortMsg, LongMsg and Monte tests.

#include <string>

#include "doctest.h"
#include "hwysha/sha2.h"
#include "kernel_util.h"
#include "test_util.h"

namespace hwysha_test {
namespace {

// ShortMsg / LongMsg: hash each message and compare with MD.
template <class Hasher>
void CheckMessageFile(const std::string& file) {
  const std::vector<RspRecord> records = ReadRspFile(file);
  REQUIRE(records.size() > 0);
  size_t checked = 0;
  for (const RspRecord& r : records) {
    if (!r.Has("Len")) continue;
    // Len is in bits; a zero-length message is written as "Msg = 00".
    Bytes msg = FromHex(r.Field("Msg"));
    msg.resize(std::stoul(r.Field("Len")) / 8);

    const auto digest = Hasher::Hash(msg.data(), msg.size());
    CAPTURE(file);
    CAPTURE(msg.size());
    CHECK(ToHex(digest) == r.Field("MD"));
    ++checked;
  }
  CHECK(checked > 0);
}

// SHAVS 6.4 pseudorandomly generated messages (Monte Carlo) test:
//   for j = 0..99:
//     MD0 = MD1 = MD2 = Seed
//     for i = 3..1002:
//       Mi  = MD(i-3) || MD(i-2) || MD(i-1)
//       MDi = SHA(Mi)
//     Seed = MD1002, which must equal the record with COUNT = j.
template <class Hasher>
void CheckMonteFile(const std::string& file) {
  const std::vector<RspRecord> records = ReadRspFile(file);
  REQUIRE(records.size() == 101);
  REQUIRE(records[0].Has("Seed"));
  Bytes seed = FromHex(records[0].Field("Seed"));
  REQUIRE(seed.size() == Hasher::kDigestSize);

  for (int j = 0; j < 100; ++j) {
    Bytes md[3] = {seed, seed, seed};
    for (int i = 3; i < 1003; ++i) {
      Hasher h;
      h.Update(md[0].data(), md[0].size());
      h.Update(md[1].data(), md[1].size());
      h.Update(md[2].data(), md[2].size());
      const auto digest = h.Final();
      md[0] = md[1];
      md[1] = md[2];
      md[2].assign(digest.begin(), digest.end());
    }
    seed = md[2];
    const RspRecord& expected = records[static_cast<size_t>(j) + 1];
    REQUIRE(std::stoi(expected.Field("COUNT")) == j);
    CAPTURE(file);
    CAPTURE(j);
    CHECK(ToHex(seed) == expected.Field("MD"));
  }
}

// Runs all three test types once per available kernel of the family.
template <class Hasher>
void CheckAll(const std::string& name, hwysha::Kernel kernel) {
  const std::string base = "sha2/" + name;
  SUBCASE("ShortMsg") {
    ForEachKernel(kernel,
                  [&] { CheckMessageFile<Hasher>(base + "ShortMsg.rsp"); });
  }
  SUBCASE("LongMsg") {
    ForEachKernel(kernel,
                  [&] { CheckMessageFile<Hasher>(base + "LongMsg.rsp"); });
  }
  SUBCASE("Monte") {
    ForEachKernel(kernel, [&] { CheckMonteFile<Hasher>(base + "Monte.rsp"); });
  }
}

using hwysha::Kernel;
TEST_CASE("NIST CAVP SHA-224") {
  CheckAll<hwysha::Sha224>("SHA224", Kernel::kSha256);
}
TEST_CASE("NIST CAVP SHA-256") {
  CheckAll<hwysha::Sha256>("SHA256", Kernel::kSha256);
}
TEST_CASE("NIST CAVP SHA-384") {
  CheckAll<hwysha::Sha384>("SHA384", Kernel::kSha512);
}
TEST_CASE("NIST CAVP SHA-512") {
  CheckAll<hwysha::Sha512>("SHA512", Kernel::kSha512);
}
TEST_CASE("NIST CAVP SHA-512/224") {
  CheckAll<hwysha::Sha512_224>("SHA512_224", Kernel::kSha512);
}
TEST_CASE("NIST CAVP SHA-512/256") {
  CheckAll<hwysha::Sha512_256>("SHA512_256", Kernel::kSha512);
}

}  // namespace
}  // namespace hwysha_test
