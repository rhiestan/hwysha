// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// Kernel registry behavior, and differential tests: every accelerated kernel
// must produce exactly the same results as the scalar reference kernel for
// many message lengths and (mis)alignments.

#include <algorithm>
#include <string>
#include <vector>

#include "doctest.h"
#include "hwysha/hwysha.h"
#include "kernel_util.h"
#include "test_util.h"

namespace hwysha_test {
namespace {

using hwysha::Kernel;

const Kernel kAllKernels[] = {Kernel::kSha256, Kernel::kSha512,
                              Kernel::kKeccak};

TEST_CASE("Kernel registry") {
  for (Kernel kernel : kAllKernels) {
    KernelSelectionGuard guard(kernel);
    const std::vector<std::string> names = hwysha::AvailableKernels(kernel);
    REQUIRE(!names.empty());
    CHECK(names.back() == "scalar");
    // The default is one of the available implementations. Usually the
    // first, but a kernel may be skipped where it is known to be slower than
    // the next one (see dispatch.cc).
    const std::string automatic = hwysha::KernelName(kernel);
    CHECK(std::find(names.begin(), names.end(), automatic) != names.end());

    for (const std::string& name : names) {
      CHECK(hwysha::SelectKernel(kernel, name.c_str()));
      CHECK(name == hwysha::KernelName(kernel));
    }
    CHECK_FALSE(hwysha::SelectKernel(kernel, "no-such-kernel"));
    CHECK(hwysha::SelectKernel(kernel, nullptr));  // back to automatic
    CHECK(automatic == hwysha::KernelName(kernel));
  }
}

// Restricting Highway to one target must reach the library's dispatch.
// This fails if the tests and the library use separate copies of Highway,
// in which case the per-target tests would silently test only one target.
TEST_CASE("Highway targets can be selected one at a time") {
  const std::vector<int64_t>& targets = AllHighwayTargets();
  REQUIRE(!targets.empty());
  std::string all;
  for (const int64_t target : targets) {
    const std::string name = hwy::TargetName(target);
    all += all.empty() ? name : " " + name;
    HighwayTargetGuard guard(target);
    CHECK(hwysha::HighwayTargets() == name);
  }
  CHECK(hwysha::HighwayTargets() == all);
  MESSAGE("Highway targets tested: " << all);
}

// Hashes messages of every length from 0 to `max_len` (crossing several
// block boundaries) at 16 different alignments, with the given kernel, and
// returns all digests concatenated.
template <class Hasher>
Bytes DigestCorpus(size_t max_len) {
  const Bytes data = PseudoRandomBytes(max_len + 16, 42);
  Bytes all;
  for (size_t len = 0; len <= max_len; ++len) {
    const size_t offset = len % 16;  // misalign the input pointer
    const auto d = Hasher::Hash(data.data() + offset, len);
    all.insert(all.end(), d.begin(), d.end());
  }
  return all;
}

template <class Hasher>
void CheckAgainstScalar(Kernel kernel, size_t max_len) {
  Bytes expected;
  {
    KernelSelectionGuard guard(kernel);
    REQUIRE(hwysha::SelectKernel(kernel, "scalar"));
    expected = DigestCorpus<Hasher>(max_len);
  }
  ForEachKernel(kernel, [&] {
    // Compare digest by digest to report the first differing length.
    const Bytes actual = DigestCorpus<Hasher>(max_len);
    REQUIRE(actual.size() == expected.size());
    const size_t n = Hasher::kDigestSize;
    for (size_t i = 0; i < actual.size(); i += n) {
      CAPTURE(i / n);  // message length
      REQUIRE(ToHex(actual.data() + i, n) == ToHex(expected.data() + i, n));
    }
  });
}

TEST_CASE("SHA-256 kernels match the scalar reference") {
  CheckAgainstScalar<hwysha::Sha256>(Kernel::kSha256, 10 * 64 + 1);
  CheckAgainstScalar<hwysha::Sha224>(Kernel::kSha256, 3 * 64);
}

TEST_CASE("SHA-512 kernels match the scalar reference") {
  CheckAgainstScalar<hwysha::Sha512>(Kernel::kSha512, 10 * 128 + 1);
  CheckAgainstScalar<hwysha::Sha384>(Kernel::kSha512, 3 * 128);
}

TEST_CASE("Keccak kernels match the scalar reference") {
  CheckAgainstScalar<hwysha::Sha3_256>(Kernel::kKeccak, 10 * 136 + 1);
  CheckAgainstScalar<hwysha::Sha3_512>(Kernel::kKeccak, 3 * 72);
}

// A large multi-block call: kernels see many blocks at once, which is the
// path that keeps the state in registers across blocks.
TEST_CASE("Kernels agree on a 1 MiB message") {
  const Bytes msg = PseudoRandomBytes(1 << 20, 7);
  for (Kernel kernel : kAllKernels) {
    std::string expected;
    {
      KernelSelectionGuard guard(kernel);
      REQUIRE(hwysha::SelectKernel(kernel, "scalar"));
      expected = ToHex(hwysha::Sha256::Hash(msg.data(), msg.size())) +
                 ToHex(hwysha::Sha512::Hash(msg.data(), msg.size())) +
                 ToHex(hwysha::Sha3_256::Hash(msg.data(), msg.size()));
    }
    ForEachKernel(kernel, [&] {
      CHECK(ToHex(hwysha::Sha256::Hash(msg.data(), msg.size())) +
                ToHex(hwysha::Sha512::Hash(msg.data(), msg.size())) +
                ToHex(hwysha::Sha3_256::Hash(msg.data(), msg.size())) ==
            expected);
    });
  }
}

}  // namespace
}  // namespace hwysha_test
