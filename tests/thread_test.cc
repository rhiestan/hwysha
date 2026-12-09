// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// Thread safety, as documented in docs/api.md and hwysha/info.h:
// - different hasher objects may be used concurrently from different
//   threads;
// - SelectKernel() may be called while other threads are hashing; a hasher
//   keeps the kernel it started its message with.
//
// The test hashes from several threads while another thread keeps switching
// kernels and reading the kernel names, and checks every digest. In a normal
// build it checks the results; built with ThreadSanitizer (CI job
// linux-x64-clang-tsan, see docs/testing.md) it also detects data races,
// including benign-looking ones in the kernel registry.

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "doctest.h"
#include "hwysha/hwysha.h"
#include "test_util.h"

namespace hwysha_test {
namespace {

using hwysha::Kernel;

// Lengths around block boundaries of SHA-256 (64), SHA-512 (128) and
// SHA3-256 (136), and a multi-block message.
constexpr size_t kLengths[] = {0, 55, 64, 111, 136, 1000, 10000};
constexpr size_t kNumLengths = sizeof(kLengths) / sizeof(kLengths[0]);

// The digests of all test messages with all checked algorithms,
// concatenated as hex; computed with one-shot or streaming hashing.
std::string AllDigests(const std::vector<Bytes>& messages, bool streaming) {
  std::string all;
  for (const Bytes& m : messages) {
    if (streaming) {
      // Two Update() calls, so that a message spans more than one call.
      const size_t half = m.size() / 2;
      hwysha::Sha256 a;
      hwysha::Sha512 b;
      hwysha::Sha3_256 c;
      hwysha::Shake128 d;
      a.Update(m.data(), half).Update(m.data() + half, m.size() - half);
      b.Update(m.data(), half).Update(m.data() + half, m.size() - half);
      c.Update(m.data(), half).Update(m.data() + half, m.size() - half);
      d.Update(m.data(), half).Update(m.data() + half, m.size() - half);
      std::array<uint8_t, 32> xof;
      d.Squeeze(xof.data(), xof.size());
      all += ToHex(a.Final()) + ToHex(b.Final()) + ToHex(c.Final()) +
             ToHex(xof);
    } else {
      all += ToHex(hwysha::Sha256::Hash(m.data(), m.size())) +
             ToHex(hwysha::Sha512::Hash(m.data(), m.size())) +
             ToHex(hwysha::Sha3_256::Hash(m.data(), m.size())) +
             ToHex(hwysha::Shake128::Hash<32>(
                 std::string_view(reinterpret_cast<const char*>(m.data()),
                                  m.size())));
    }
  }
  return all;
}

TEST_CASE("Concurrent hashing while SelectKernel() switches kernels") {
  std::vector<Bytes> messages;
  for (size_t i = 0; i < kNumLengths; ++i) {
    messages.push_back(PseudoRandomBytes(kLengths[i], 100 + i));
  }
  const std::string expected = AllDigests(messages, false);
  REQUIRE(AllDigests(messages, true) == expected);

  // Assertions are made on this thread only; the threads count.
  std::atomic<bool> stop{false};
  std::atomic<int> mismatches{0};
  std::atomic<long> rounds{0};

  constexpr int kWorkers = 4;
  std::vector<std::thread> workers;
  for (int w = 0; w < kWorkers; ++w) {
    workers.emplace_back([&, w] {
      // Even workers hash one-shot, odd ones streaming. Both run until the
      // switcher is done, but at least a few rounds each.
      for (long n = 0; n < 3 || !stop.load(); ++n) {
        if (AllDigests(messages, w % 2 == 1) != expected) ++mismatches;
        ++rounds;
      }
    });
  }

  // Switches every kernel family through all its implementations and back
  // to automatic, many times, reading names and lists in between; at least
  // until the workers have hashed 400 rounds, so that both overlap well.
  std::thread switcher([&] {
    const Kernel kernels[] = {Kernel::kSha256, Kernel::kSha512,
                              Kernel::kKeccak};
    for (int i = 0; i < 200 || rounds.load() < 400; ++i) {
      for (const Kernel k : kernels) {
        for (const std::string& name : hwysha::AvailableKernels(k)) {
          if (!hwysha::SelectKernel(k, name.c_str())) ++mismatches;
          if (std::string(hwysha::KernelName(k)).empty()) ++mismatches;
          std::this_thread::yield();
        }
        hwysha::SelectKernel(k, nullptr);
      }
    }
    stop.store(true);
  });

  switcher.join();
  for (std::thread& t : workers) t.join();

  CHECK(mismatches.load() == 0);
  CHECK(rounds.load() >= 3 * kWorkers);
  MESSAGE("hashing rounds while switching kernels: " << rounds.load());
}

// Hashers created on one thread and used on another: a hasher has no
// affinity to the thread that created it.
TEST_CASE("Hashers can move between threads") {
  const Bytes msg = PseudoRandomBytes(5000, 9);
  const auto expected = hwysha::Sha512::Hash(msg.data(), msg.size());

  hwysha::Sha512 hasher;
  hasher.Update(msg.data(), 1000);
  std::thread([&] { hasher.Update(msg.data() + 1000, 4000); }).join();
  hwysha::Sha512::Digest digest{};
  std::thread([&] { digest = hasher.Final(); }).join();
  CHECK(digest == expected);
}

}  // namespace
}  // namespace hwysha_test
