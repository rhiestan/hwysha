// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// Kernel selection and runtime introspection.
//
// Each algorithm family has one compression kernel signature. At first use,
// GetKernels() asks the CPU which instruction sets it supports and picks the
// fastest kernel compiled into this build. Today only the portable scalar
// kernels exist; SIMD and hardware-accelerated kernels (Highway, SHA-NI,
// ARMv8 crypto extensions) plug in here without changing any caller.

#include <string>

#include "hwy/targets.h"
#include "hwysha/version.h"
#include "internal.h"

namespace hwysha {
namespace detail {
namespace {

Kernels SelectKernels() noexcept {
  Kernels k;
  k.sha256 = &Sha256BlocksScalar;
  k.sha256_name = "scalar";
  k.sha512 = &Sha512BlocksScalar;
  k.sha512_name = "scalar";
  k.keccak = &KeccakPermuteScalar;
  k.keccak_name = "scalar";
  return k;
}

}  // namespace

const Kernels& GetKernels() noexcept {
  // C++11 guarantees thread-safe initialization of function-local statics.
  static const Kernels kernels = SelectKernels();
  return kernels;
}

void SecureZero(void* ptr, size_t size) noexcept {
  volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
  for (size_t i = 0; i < size; ++i) p[i] = 0;
}

}  // namespace detail

const char* KernelName(Kernel kernel) {
  const detail::Kernels& k = detail::GetKernels();
  switch (kernel) {
    case Kernel::kSha256:
      return k.sha256_name;
    case Kernel::kSha512:
      return k.sha512_name;
    case Kernel::kKeccak:
      return k.keccak_name;
  }
  return "unknown";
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
