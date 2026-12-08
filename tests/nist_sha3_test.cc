// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// SHA-3 and SHAKE against the NIST CAVP byte-oriented test vectors. See
// "The Secure Hash Algorithm 3 Validation System (SHA3VS)" for the
// definition of the individual tests.

#include <string>

#include "doctest.h"
#include "hwysha/sha3.h"
#include "kernel_util.h"
#include "test_util.h"

namespace hwysha_test {
namespace {

// ---------------------------------------------------------------- SHA3-*

// ShortMsg / LongMsg: hash each message and compare with MD.
template <class Hasher>
void CheckSha3MessageFile(const std::string& file) {
  const std::vector<RspRecord> records = ReadRspFile(file);
  size_t checked = 0;
  for (const RspRecord& r : records) {
    if (!r.Has("Len")) continue;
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

// SHA3VS 6.2.3 Monte Carlo test (unlike SHA-2, each message is the previous
// digest only):
//   MD0 = Seed
//   for j = 0..99:
//     for i = 1..1000: MDi = SHA3(MD(i-1))
//     MD0 = MD1000, which must equal the record with COUNT = j.
template <class Hasher>
void CheckSha3MonteFile(const std::string& file) {
  const std::vector<RspRecord> records = ReadRspFile(file);
  REQUIRE(records.size() == 101);
  Bytes md = FromHex(records[0].Field("Seed"));
  for (int j = 0; j < 100; ++j) {
    for (int i = 0; i < 1000; ++i) {
      const auto digest = Hasher::Hash(md.data(), md.size());
      md.assign(digest.begin(), digest.end());
    }
    const RspRecord& expected = records[static_cast<size_t>(j) + 1];
    REQUIRE(std::stoi(expected.Field("COUNT")) == j);
    CAPTURE(j);
    CHECK(ToHex(md) == expected.Field("MD"));
  }
}

template <class Hasher>
void CheckSha3All(const std::string& name) {
  const std::string base = "sha3/" + name;
  const hwysha::Kernel k = hwysha::Kernel::kKeccak;
  SUBCASE("ShortMsg") {
    ForEachKernel(k,
                  [&] { CheckSha3MessageFile<Hasher>(base + "ShortMsg.rsp"); });
  }
  SUBCASE("LongMsg") {
    ForEachKernel(k,
                  [&] { CheckSha3MessageFile<Hasher>(base + "LongMsg.rsp"); });
  }
  SUBCASE("Monte") {
    ForEachKernel(k, [&] { CheckSha3MonteFile<Hasher>(base + "Monte.rsp"); });
  }
}

TEST_CASE("NIST CAVP SHA3-224") { CheckSha3All<hwysha::Sha3_224>("SHA3_224"); }
TEST_CASE("NIST CAVP SHA3-256") { CheckSha3All<hwysha::Sha3_256>("SHA3_256"); }
TEST_CASE("NIST CAVP SHA3-384") { CheckSha3All<hwysha::Sha3_384>("SHA3_384"); }
TEST_CASE("NIST CAVP SHA3-512") { CheckSha3All<hwysha::Sha3_512>("SHA3_512"); }

// ---------------------------------------------------------------- SHAKE

// ShortMsg / LongMsg use one output length for the whole file
// ("[Outputlen = 128]", in bits); VariableOut gives it per record.
template <class Xof>
void CheckShakeMessageFile(const std::string& file) {
  const std::vector<RspRecord> records = ReadRspFile(file);
  size_t checked = 0;
  for (const RspRecord& r : records) {
    if (!r.Has("Output")) continue;
    Bytes msg = FromHex(r.Field("Msg"));
    if (r.Has("Len")) msg.resize(std::stoul(r.Field("Len")) / 8);
    const std::string& out_bits =
        r.Has("Outputlen") ? r.Field("Outputlen") : r.section.at("Outputlen");

    Bytes out(std::stoul(out_bits) / 8);
    Xof::Hash(msg.data(), msg.size(), out.data(), out.size());
    CAPTURE(file);
    CAPTURE(msg.size());
    CAPTURE(out.size());
    CHECK(ToHex(out) == r.Field("Output"));
    ++checked;
  }
  CHECK(checked > 0);
}

// SHA3VS 6.3.3 Monte Carlo test for SHAKE (byte-oriented variant): the output
// length varies pseudorandomly between the minimum and maximum.
//   Output0 = Msg, Outputlen = maxoutlen
//   for j = 0..99:
//     for i = 1..1000:
//       Msg_i    = leftmost 128 bits of Output(i-1), zero-padded if shorter
//       Output_i = SHAKE(Msg_i, Outputlen)
//       Outputlen = minoutbytes + (rightmost 16 bits of Output_i) mod range
//     Output0 = Output1000, which must equal the record with COUNT = j.
template <class Xof>
void CheckShakeMonteFile(const std::string& file) {
  const std::vector<RspRecord> records = ReadRspFile(file);
  REQUIRE(records.size() == 101);
  const size_t min_bytes =
      std::stoul(records[0].section.at("Minimum Output Length (bits)")) / 8;
  const size_t max_bytes =
      std::stoul(records[0].section.at("Maximum Output Length (bits)")) / 8;
  const size_t range = max_bytes - min_bytes + 1;

  Bytes output = FromHex(records[0].Field("Msg"));
  size_t out_len = max_bytes;
  for (int j = 0; j < 100; ++j) {
    for (int i = 0; i < 1000; ++i) {
      Bytes msg(16, 0);
      for (size_t k = 0; k < 16 && k < output.size(); ++k) msg[k] = output[k];

      output.assign(out_len, 0);
      Xof::Hash(msg.data(), msg.size(), output.data(), output.size());

      const size_t rightmost =
          (size_t{output[out_len - 2]} << 8) | output[out_len - 1];
      out_len = min_bytes + rightmost % range;
    }
    const RspRecord& expected = records[static_cast<size_t>(j) + 1];
    REQUIRE(std::stoi(expected.Field("COUNT")) == j);
    CAPTURE(j);
    CHECK(std::stoul(expected.Field("Outputlen")) == output.size() * 8);
    CHECK(ToHex(output) == expected.Field("Output"));
  }
}

template <class Xof>
void CheckShakeAll(const std::string& name) {
  const std::string base = "sha3/" + name;
  const hwysha::Kernel k = hwysha::Kernel::kKeccak;
  SUBCASE("ShortMsg") {
    ForEachKernel(k,
                  [&] { CheckShakeMessageFile<Xof>(base + "ShortMsg.rsp"); });
  }
  SUBCASE("LongMsg") {
    ForEachKernel(k, [&] { CheckShakeMessageFile<Xof>(base + "LongMsg.rsp"); });
  }
  SUBCASE("VariableOut") {
    ForEachKernel(
        k, [&] { CheckShakeMessageFile<Xof>(base + "VariableOut.rsp"); });
  }
  SUBCASE("Monte") {
    ForEachKernel(k, [&] { CheckShakeMonteFile<Xof>(base + "Monte.rsp"); });
  }
}

TEST_CASE("NIST CAVP SHAKE128") { CheckShakeAll<hwysha::Shake128>("SHAKE128"); }
TEST_CASE("NIST CAVP SHAKE256") { CheckShakeAll<hwysha::Shake256>("SHAKE256"); }

}  // namespace
}  // namespace hwysha_test
