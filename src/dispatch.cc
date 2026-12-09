// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// Kernel registry, selection and runtime introspection.
//
// For each algorithm family there is a table of implementations, best first,
// each with the CPU feature it requires and, optionally, a condition under
// which it is worth using. On first use the first entry that is supported
// and worthwhile becomes the active kernel. An entry that is supported but
// not worthwhile stays available (for tests, benchmarks and
// SelectKernel()). Engines read the active kernel once per message (in
// Init()), so changing it with SelectKernel() affects messages started
// afterwards and never a message in progress.

#include <atomic>
#include <cstring>
#include <string>
#include <vector>

#include "cpu_features.h"
#include "hwy/targets.h"
#include "hwysha/version.h"
#include "internal.h"

namespace hwysha {
namespace detail {
namespace {

// One implementation of a kernel family.
template <class Fn>
struct Implementation {
  const char* name;
  Fn fn;
  // Member of CpuFeatures that must be true, or nullptr if always usable.
  bool CpuFeatures::* required;
  // Whether this implementation beats the ones after it on this machine, or
  // nullptr if it always does. Consulted only for automatic selection.
  bool (*worthwhile)();

  bool Supported() const {
    return required == nullptr || GetCpuFeatures().*required;
  }
  bool Preferred() const {
    return Supported() && (worthwhile == nullptr || worthwhile());
  }
};

// All implementations of a family (best first, scalar last) and the one that
// is currently active.
template <class Fn>
class Family {
 public:
  template <size_t N>
  explicit Family(const Implementation<Fn> (&impls)[N])
      : impls_(impls), count_(N), active_(Best()) {}

  const Implementation<Fn>& Active() const {
    return *active_.load(std::memory_order_acquire);
  }

  std::vector<std::string> AvailableNames() const {
    std::vector<std::string> names;
    for (size_t i = 0; i < count_; ++i) {
      if (impls_[i].Supported()) names.push_back(impls_[i].name);
    }
    return names;
  }

  // nullptr or "" selects the best available implementation.
  bool Select(const char* name) {
    if (name == nullptr || name[0] == '\0') {
      active_.store(Best(), std::memory_order_release);
      return true;
    }
    for (size_t i = 0; i < count_; ++i) {
      if (std::strcmp(impls_[i].name, name) == 0 && impls_[i].Supported()) {
        active_.store(&impls_[i], std::memory_order_release);
        return true;
      }
    }
    return false;
  }

 private:
  const Implementation<Fn>* Best() const {
    for (size_t i = 0; i < count_; ++i) {
      if (impls_[i].Preferred()) return &impls_[i];
    }
    return &impls_[count_ - 1];  // unreachable: scalar is always supported
  }

  const Implementation<Fn>* impls_;
  size_t count_;
  std::atomic<const Implementation<Fn>*> active_;
};

// ---------------------------------------------------------------- tables

#if HWYSHA_HAVE_KECCAK_ARM
// The SHA3 instructions are fast on Apple cores, but on Arm Neoverse cores
// (measured on N2) the Keccak kernel using them is about 40% slower than
// the scalar "unrolled" kernel, which can issue more instructions per cycle.
// OpenSSL makes the same choice.
bool ArmSha3Worthwhile() { return HWY_OS_APPLE; }
#endif

const Implementation<Sha256BlocksFn> kSha256Impls[] = {
#if HWYSHA_HAVE_SHA256_X86
    {"SHA-NI", &Sha256BlocksShaNi, &CpuFeatures::x86_sha, nullptr},
#endif
#if HWYSHA_HAVE_SHA256_ARM
    {"ARMv8-SHA2", &Sha256BlocksArmv8, &CpuFeatures::arm_sha2, nullptr},
#endif
    {"Highway", &Sha256BlocksHighway, nullptr, &Sha256HighwayWorthwhile},
    {"scalar", &Sha256BlocksScalar, nullptr, nullptr},
};

const Implementation<Sha512BlocksFn> kSha512Impls[] = {
#if HWYSHA_HAVE_SHA512_ARM
    {"ARMv8-SHA512", &Sha512BlocksArmv8, &CpuFeatures::arm_sha512, nullptr},
#endif
#if HWYSHA_HAVE_SHA512_X86
    {"x86-SHA512", &Sha512BlocksX86, &CpuFeatures::x86_sha512, nullptr},
#endif
    {"Highway", &Sha512BlocksHighway, nullptr, &Sha512HighwayWorthwhile},
    {"scalar", &Sha512BlocksScalar, nullptr, nullptr},
};

const Implementation<KeccakPermuteFn> kKeccakImpls[] = {
#if HWYSHA_HAVE_KECCAK_ARM
    {"ARMv8-SHA3", &KeccakPermuteArmv8, &CpuFeatures::arm_sha3,
     &ArmSha3Worthwhile},
#endif
    {"unrolled", &KeccakPermuteUnrolled, nullptr, nullptr},
    {"scalar", &KeccakPermuteScalar, nullptr, nullptr},
};

// Function-local statics: initialized on first use, thread-safe (C++11).
Family<Sha256BlocksFn>& Sha256Family() {
  static Family<Sha256BlocksFn> family(kSha256Impls);
  return family;
}
Family<Sha512BlocksFn>& Sha512Family() {
  static Family<Sha512BlocksFn> family(kSha512Impls);
  return family;
}
Family<KeccakPermuteFn>& KeccakFamily() {
  static Family<KeccakPermuteFn> family(kKeccakImpls);
  return family;
}

}  // namespace

Sha256BlocksFn ActiveSha256Kernel() noexcept {
  return Sha256Family().Active().fn;
}
Sha512BlocksFn ActiveSha512Kernel() noexcept {
  return Sha512Family().Active().fn;
}
KeccakPermuteFn ActiveKeccakKernel() noexcept {
  return KeccakFamily().Active().fn;
}

void SecureZero(void* ptr, size_t size) noexcept {
  // A byte-by-byte volatile loop is also safe, but it cost about 50 ns per
  // one-shot hash, a quarter of the time for a 64-byte SHA-3 message.
  static void* (*const volatile memset_fn)(void*, int, size_t) = std::memset;
  memset_fn(ptr, 0, size);
}

}  // namespace detail

const char* KernelName(Kernel kernel) {
  switch (kernel) {
    case Kernel::kSha256:
      return detail::Sha256Family().Active().name;
    case Kernel::kSha512:
      return detail::Sha512Family().Active().name;
    case Kernel::kKeccak:
      return detail::KeccakFamily().Active().name;
  }
  return "unknown";
}

std::vector<std::string> AvailableKernels(Kernel kernel) {
  switch (kernel) {
    case Kernel::kSha256:
      return detail::Sha256Family().AvailableNames();
    case Kernel::kSha512:
      return detail::Sha512Family().AvailableNames();
    case Kernel::kKeccak:
      return detail::KeccakFamily().AvailableNames();
  }
  return {};
}

bool SelectKernel(Kernel kernel, const char* name) {
  switch (kernel) {
    case Kernel::kSha256:
      return detail::Sha256Family().Select(name);
    case Kernel::kSha512:
      return detail::Sha512Family().Select(name);
    case Kernel::kKeccak:
      return detail::KeccakFamily().Select(name);
  }
  return false;
}

std::string HighwayTargets() {
  std::string names;
  for (const int64_t target : hwy::SupportedAndGeneratedTargets()) {
    if (!names.empty()) names += ' ';
    names += hwy::TargetName(target);
  }
  return names;
}

const char* Version() { return HWYSHA_VERSION_STRING; }

}  // namespace hwysha
