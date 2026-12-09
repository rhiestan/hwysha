// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// Differential fuzzer for all hash functions, kernels and Highway targets.
//
// The fuzzer input chooses an algorithm, a kernel, a Highway target, how the
// message is split into Update() calls, where the hasher is copied, how
// SHAKE output is squeezed, and the message itself. The result must equal
//   1. the one-shot hash computed with the scalar reference kernel, and
//   2. if built with OpenSSL (HWYSHA_FUZZ_WITH_OPENSSL), OpenSSL's result,
//      an independent implementation.
// Any difference aborts with a description, which libFuzzer reports as a
// crash. Built with AddressSanitizer and UBSan, so out-of-bounds accesses in
// the buffering and padding code are found as well.
//
// Build and run (Clang): see docs/testing.md.

#include <fuzzer/FuzzedDataProvider.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "hwy/targets.h"
#include "hwysha/hwysha.h"

#if HWYSHA_FUZZ_WITH_OPENSSL
#include <openssl/evp.h>
#endif

namespace {

using Bytes = std::vector<uint8_t>;

// ---------------------------------------------------------------- the plan

// Everything the input decides apart from the algorithm and the message.
struct Plan {
  std::vector<size_t> chunks;    // sizes of the Update() calls; rest at end
  size_t copy_after = 0;         // continue with a copy after this many chunks
  std::vector<size_t> squeezes;  // SHAKE: sizes of the Squeeze() calls
  size_t offset = 0;             // misalignment of the message in memory
};

Plan ReadPlan(FuzzedDataProvider& in) {
  Plan plan;
  const size_t num_chunks = in.ConsumeIntegralInRange<size_t>(0, 16);
  for (size_t i = 0; i < num_chunks; ++i) {
    // Mostly small chunks, around block boundaries; sometimes large ones.
    plan.chunks.push_back(in.ConsumeBool()
                              ? in.ConsumeIntegralInRange<size_t>(0, 200)
                              : in.ConsumeIntegralInRange<size_t>(0, 5000));
  }
  plan.copy_after = in.ConsumeIntegralInRange<size_t>(0, num_chunks);
  const size_t num_squeezes = in.ConsumeIntegralInRange<size_t>(1, 8);
  for (size_t i = 0; i < num_squeezes; ++i) {
    plan.squeezes.push_back(in.ConsumeIntegralInRange<size_t>(0, 400));
  }
  plan.offset = in.ConsumeIntegralInRange<size_t>(0, 15);
  return plan;
}

// Feeds `msg` to `hasher` in the planned chunks. After chunk `copy_after`,
// continues with a copy of the hasher (the original is destroyed, which
// wipes it), so copies must carry the complete state.
template <class Hasher>
Hasher AbsorbPlanned(const Plan& plan, const uint8_t* msg, size_t size) {
  Hasher hasher;
  size_t pos = 0;
  for (size_t i = 0; i <= plan.chunks.size(); ++i) {
    if (i == plan.copy_after) {
      Hasher copy = hasher;
      hasher.Reset();  // must not affect the copy
      hasher = copy;
    }
    if (i == plan.chunks.size()) break;
    const size_t n = plan.chunks[i] < size - pos ? plan.chunks[i] : size - pos;
    hasher.Update(n == 0 ? nullptr : msg + pos, n);
    pos += n;
  }
  hasher.Update(msg + pos, size - pos);
  return hasher;
}

// ---------------------------------------------------------------- checks

[[noreturn]] void Fail(const char* algorithm, const char* what,
                       const Bytes& expected, const Bytes& actual) {
  std::fprintf(stderr, "hwysha_fuzz: %s: %s\n", algorithm, what);
  std::fprintf(stderr, "  kernels: SHA-256 %s, SHA-512 %s, Keccak %s\n",
               hwysha::KernelName(hwysha::Kernel::kSha256),
               hwysha::KernelName(hwysha::Kernel::kSha512),
               hwysha::KernelName(hwysha::Kernel::kKeccak));
  std::fprintf(stderr, "  Highway target: %s\n",
               hwysha::HighwayTargets().c_str());
  std::fprintf(stderr, "  expected (%zu bytes):", expected.size());
  for (uint8_t b : expected) std::fprintf(stderr, " %02x", b);
  std::fprintf(stderr, "\n  actual   (%zu bytes):", actual.size());
  for (uint8_t b : actual) std::fprintf(stderr, " %02x", b);
  std::fprintf(stderr, "\n");
  std::abort();
}

void Expect(const char* algorithm, const char* what, const Bytes& expected,
            const Bytes& actual) {
  if (expected != actual) Fail(algorithm, what, expected, actual);
}

#if HWYSHA_FUZZ_WITH_OPENSSL
Bytes OpenSslHash(const EVP_MD* md, const uint8_t* msg, size_t size,
                  size_t out_size) {
  Bytes out(out_size);
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  bool ok = ctx != nullptr && EVP_DigestInit_ex(ctx, md, nullptr) == 1 &&
            EVP_DigestUpdate(ctx, msg, size) == 1;
  if (ok && (EVP_MD_flags(md) & EVP_MD_FLAG_XOF) != 0) {
    ok = EVP_DigestFinalXOF(ctx, out.data(), out_size) == 1;
  } else if (ok) {
    ok = EVP_DigestFinal_ex(ctx, out.data(), nullptr) == 1;
  }
  EVP_MD_CTX_free(ctx);
  if (!ok) {
    std::fprintf(stderr, "hwysha_fuzz: OpenSSL failed\n");
    std::abort();
  }
  return out;
}
#endif

// ---------------------------------------------------------------- algorithms

// The kernel family of each algorithm, and the selected kernel's name.
struct Selection {
  hwysha::Kernel family;
  std::string kernel;
};

// Runs `compute` once with the scalar kernel (the reference) and returns
// its result; the caller then computes with the selected kernel.
template <class Fn>
Bytes WithScalar(hwysha::Kernel family, const std::string& kernel,
                 const Fn& compute) {
  hwysha::SelectKernel(family, "scalar");
  Bytes reference = compute();
  hwysha::SelectKernel(family, kernel.c_str());
  return reference;
}

template <class Hasher>
void CheckFixed(const char* name, const void* (*openssl_md)(),
                const Selection& sel, const Plan& plan, const uint8_t* msg,
                size_t size) {
  (void)openssl_md;
  auto to_bytes = [](const typename Hasher::Digest& d) {
    return Bytes(d.begin(), d.end());
  };
  const Bytes expected = WithScalar(sel.family, sel.kernel, [&] {
    return to_bytes(Hasher::Hash(msg, size));
  });

  // Streaming in the planned chunks, with a copy along the way.
  Hasher hasher = AbsorbPlanned<Hasher>(plan, msg, size);
  Expect(name, "streaming", expected, to_bytes(hasher.Final()));
  // Final() reset the hasher: it is ready for the next message.
  Expect(name, "reuse after Final()", expected,
         to_bytes(hasher.Update(msg, size).Final()));
  Expect(name, "one-shot", expected, to_bytes(Hasher::Hash(msg, size)));

#if HWYSHA_FUZZ_WITH_OPENSSL
  const EVP_MD* md = static_cast<const EVP_MD*>(openssl_md());
  Expect(name, "OpenSSL", OpenSslHash(md, msg, size, Hasher::kDigestSize),
         expected);
#endif
}

template <class Xof>
void CheckShake(const char* name, const void* (*openssl_md)(),
                const Selection& sel, const Plan& plan, const uint8_t* msg,
                size_t size) {
  (void)openssl_md;
  size_t total = 0;
  for (size_t n : plan.squeezes) total += n;

  const Bytes expected = WithScalar(sel.family, sel.kernel, [&] {
    Bytes out(total);
    Xof::Hash(msg, size, out.data(), out.size());
    return out;
  });

  // Streaming input, then the output in the planned pieces.
  Xof xof = AbsorbPlanned<Xof>(plan, msg, size);
  Bytes actual(total);
  size_t pos = 0;
  for (size_t n : plan.squeezes) {
    xof.Squeeze(actual.data() + pos, n);
    pos += n;
  }
  Expect(name, "streaming", expected, actual);

#if HWYSHA_FUZZ_WITH_OPENSSL
  const EVP_MD* md = static_cast<const EVP_MD*>(openssl_md());
  Expect(name, "OpenSSL", OpenSslHash(md, msg, size, total), expected);
#endif
}

#if HWYSHA_FUZZ_WITH_OPENSSL
#define HWYSHA_MD(fn) [] { return static_cast<const void*>(fn()); }
#else
#define HWYSHA_MD(fn) nullptr
#endif

struct Algorithm {
  const char* name;
  hwysha::Kernel family;
  void (*check)(const char*, const void* (*)(), const Selection&,
                const Plan&, const uint8_t*, size_t);
  const void* (*openssl_md)();
};

const Algorithm kAlgorithms[] = {
    {"SHA-224", hwysha::Kernel::kSha256, &CheckFixed<hwysha::Sha224>,
     HWYSHA_MD(EVP_sha224)},
    {"SHA-256", hwysha::Kernel::kSha256, &CheckFixed<hwysha::Sha256>,
     HWYSHA_MD(EVP_sha256)},
    {"SHA-384", hwysha::Kernel::kSha512, &CheckFixed<hwysha::Sha384>,
     HWYSHA_MD(EVP_sha384)},
    {"SHA-512", hwysha::Kernel::kSha512, &CheckFixed<hwysha::Sha512>,
     HWYSHA_MD(EVP_sha512)},
    {"SHA-512/224", hwysha::Kernel::kSha512, &CheckFixed<hwysha::Sha512_224>,
     HWYSHA_MD(EVP_sha512_224)},
    {"SHA-512/256", hwysha::Kernel::kSha512, &CheckFixed<hwysha::Sha512_256>,
     HWYSHA_MD(EVP_sha512_256)},
    {"SHA3-224", hwysha::Kernel::kKeccak, &CheckFixed<hwysha::Sha3_224>,
     HWYSHA_MD(EVP_sha3_224)},
    {"SHA3-256", hwysha::Kernel::kKeccak, &CheckFixed<hwysha::Sha3_256>,
     HWYSHA_MD(EVP_sha3_256)},
    {"SHA3-384", hwysha::Kernel::kKeccak, &CheckFixed<hwysha::Sha3_384>,
     HWYSHA_MD(EVP_sha3_384)},
    {"SHA3-512", hwysha::Kernel::kKeccak, &CheckFixed<hwysha::Sha3_512>,
     HWYSHA_MD(EVP_sha3_512)},
    {"SHAKE128", hwysha::Kernel::kKeccak, &CheckShake<hwysha::Shake128>,
     HWYSHA_MD(EVP_shake128)},
    {"SHAKE256", hwysha::Kernel::kKeccak, &CheckShake<hwysha::Shake256>,
     HWYSHA_MD(EVP_shake256)},
};
constexpr size_t kNumAlgorithms = sizeof(kAlgorithms) / sizeof(kAlgorithms[0]);

// The Highway targets this build contains and the CPU supports, determined
// before the fuzzer restricts them.
const std::vector<int64_t>& HighwayTargets() {
  static const std::vector<int64_t> targets = [] {
    std::vector<int64_t> list;
    for (int64_t bits = hwy::SupportedTargets() & HWY_TARGETS; bits != 0;
         bits &= bits - 1) {
      list.push_back(bits & -bits);
    }
    return list;
  }();
  return targets;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider in(data, size);
  const Algorithm& algo =
      kAlgorithms[in.ConsumeIntegralInRange<size_t>(0, kNumAlgorithms - 1)];

  const std::vector<std::string> kernels = hwysha::AvailableKernels(algo.family);
  const Selection sel{
      algo.family,
      kernels[in.ConsumeIntegralInRange<size_t>(0, kernels.size() - 1)]};
  const std::vector<int64_t>& targets = HighwayTargets();
  const int64_t target =
      targets[in.ConsumeIntegralInRange<size_t>(0, targets.size() - 1)];
  const Plan plan = ReadPlan(in);

  // The message, copied to a fresh allocation at the planned misalignment,
  // so that ASan detects reads past its end.
  const std::vector<uint8_t> rest = in.ConsumeRemainingBytes<uint8_t>();
  uint8_t* buffer = new uint8_t[plan.offset + rest.size()];
  uint8_t* msg = buffer + plan.offset;
  if (!rest.empty()) std::memcpy(msg, rest.data(), rest.size());

  hwy::SetSupportedTargetsForTest(target);
  hwysha::SelectKernel(algo.family, sel.kernel.c_str());
  algo.check(algo.name, algo.openssl_md, sel, plan, msg, rest.size());
  hwysha::SelectKernel(algo.family, nullptr);
  hwy::SetSupportedTargetsForTest(0);

  delete[] buffer;
  return 0;
}
