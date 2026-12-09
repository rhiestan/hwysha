// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// The "extremely long message" test vector: the 64-byte string
//   abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno
// repeated 16,777,216 times, 1 GiB in total. The expected digests are
// published at https://www.di-mgt.com.au/sha_testvectors.html.
//
// It checks the message length handling with a length that does not fit in
// 32 bits when counted in bits (2^33). That handling is in the engines, not
// in the kernels, which only ever see whole blocks, so each engine is tested
// once, with the automatically selected kernel.
//
// Takes a few seconds, so the test is skipped by default (doctest::skip) and
// run by CTest as the separate test "hwysha_tests_long" with the label
// "slow"; `ctest -LE slow` leaves it out (done in the sanitizer job). Run it
// directly with `hwysha_tests --no-skip -tc="*1 GiB*"`.

#include <cstddef>
#include <cstdint>
#include <string>

#include "doctest.h"
#include "hwysha/hwysha.h"
#include "test_util.h"

namespace hwysha_test {
namespace {

constexpr char kPattern[] =
    "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno";
constexpr size_t kPatternBytes = sizeof(kPattern) - 1;  // 64
constexpr size_t kMessageBytes = size_t{1} << 30;      // 16,777,216 x 64

// Hashes the 1 GiB message, fed in 1 MiB pieces (so that kernels also get
// many blocks per call).
template <class Hasher>
std::string HashLongMessage() {
  std::string piece;
  piece.reserve(size_t{1} << 20);
  while (piece.size() < (size_t{1} << 20)) piece.append(kPattern, kPatternBytes);
  Hasher hasher;
  for (size_t done = 0; done < kMessageBytes; done += piece.size()) {
    hasher.Update(piece);
  }
  return ToHex(hasher.Final());
}

TEST_CASE("1 GiB message (SHA-256, SHA-512, SHA3-256)" * doctest::skip()) {
  CHECK(HashLongMessage<hwysha::Sha256>() ==
        "50e72a0e26442fe2552dc3938ac58658228c0cbfb1d2ca872ae435266fcd055e");
  CHECK(HashLongMessage<hwysha::Sha512>() ==
        "b47c933421ea2db149ad6e10fce6c7f93d0752380180ffd7f4629a712134831d"
        "77be6091b819ed352c2967a2e2d4fa5050723c9630691f1a05a7281dbe6c1086");
  CHECK(HashLongMessage<hwysha::Sha3_256>() ==
        "ecbbc42cbf296603acb2c6bc0410ef4378bafb24b710357f12df607758b33e2b");
}

}  // namespace
}  // namespace hwysha_test
