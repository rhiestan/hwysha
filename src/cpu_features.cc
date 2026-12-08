// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

#include "cpu_features.h"

#include <cstdint>

#include "hwy/detect_compiler_arch.h"

#if HWY_ARCH_X86_64
#include "hwy/x86_cpuid.h"
#if HWY_COMPILER_MSVC || HWY_COMPILER_CLANGCL
#include <intrin.h>  // _xgetbv
#endif
#elif HWY_ARCH_ARM_A64
#if HWY_OS_WIN
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>  // IsProcessorFeaturePresent
#elif HWY_OS_APPLE
#include <sys/sysctl.h>
#elif HWY_OS_LINUX
#include <sys/auxv.h>  // getauxval
#endif
#endif

namespace hwysha {
namespace detail {
namespace {

#if HWY_ARCH_X86_64

// Reads extended control register 0, which tells which register states the
// OS saves on context switches. Only valid if CPUID reports OSXSAVE.
uint64_t ReadXcr0() {
#if HWY_COMPILER_MSVC || HWY_COMPILER_CLANGCL
  return _xgetbv(0);
#else
  uint32_t lo, hi;
  __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
  return (uint64_t{hi} << 32) | lo;
#endif
}

CpuFeatures Detect() {
  using hwy::x86::Cpuid;
  using hwy::x86::IsBitSet;
  CpuFeatures f;
  uint32_t leaf1[4] = {0}, leaf7[4] = {0}, leaf7_1[4] = {0};
  const uint32_t max_level = hwy::x86::MaxLevel();
  Cpuid(1, 0, leaf1);
  if (max_level >= 7) {
    Cpuid(7, 0, leaf7);
    Cpuid(7, 1, leaf7_1);
  }
  // Register indices in abcd[]: 0 = EAX, 1 = EBX, 2 = ECX, 3 = EDX.
  const bool ssse3 = IsBitSet(leaf1[2], 9);
  const bool sse41 = IsBitSet(leaf1[2], 19);
  const bool osxsave = IsBitSet(leaf1[2], 27);
  const bool avx = IsBitSet(leaf1[2], 28);
  const bool avx2 = IsBitSet(leaf7[1], 5);
  const bool bmi2 = IsBitSet(leaf7[1], 8);
  const bool sha = IsBitSet(leaf7[1], 29);
  const bool sha512 = IsBitSet(leaf7_1[0], 0);

  // XCR0 bits 1 (SSE) and 2 (AVX): the OS preserves XMM and YMM registers.
  const bool os_ymm = osxsave && (ReadXcr0() & 6) == 6;

  f.x86_sha = sha && ssse3 && sse41;
  f.x86_avx2 = avx && avx2 && bmi2 && os_ymm;
  f.x86_sha512 = sha512 && f.x86_avx2;
  return f;
}

#elif HWY_ARCH_ARM_A64 && HWY_OS_WIN

CpuFeatures Detect() {
  CpuFeatures f;
  // PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE covers AES, SHA-1 and SHA-256.
  f.arm_sha2 =
      IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE) != 0;
  // SHA-512 and SHA-3 constants exist only in recent Windows SDKs.
#if defined(PF_ARM_SHA512_INSTRUCTIONS_AVAILABLE)
  f.arm_sha512 =
      IsProcessorFeaturePresent(PF_ARM_SHA512_INSTRUCTIONS_AVAILABLE) != 0;
#endif
#if defined(PF_ARM_SHA3_INSTRUCTIONS_AVAILABLE)
  f.arm_sha3 =
      IsProcessorFeaturePresent(PF_ARM_SHA3_INSTRUCTIONS_AVAILABLE) != 0;
#endif
  return f;
}

#elif HWY_ARCH_ARM_A64 && HWY_OS_APPLE

bool HasSysctlFeature(const char* name) {
  int value = 0;
  size_t size = sizeof(value);
  return sysctlbyname(name, &value, &size, nullptr, 0) == 0 && value != 0;
}

CpuFeatures Detect() {
  CpuFeatures f;
  // Every Apple Silicon CPU implements SHA-256; older macOS versions lack the
  // FEAT_* sysctl names, so the query is only a confirmation.
  f.arm_sha2 = true;
  f.arm_sha512 = HasSysctlFeature("hw.optional.arm.FEAT_SHA512");
  f.arm_sha3 = HasSysctlFeature("hw.optional.arm.FEAT_SHA3");
  return f;
}

#elif HWY_ARCH_ARM_A64 && HWY_OS_LINUX

CpuFeatures Detect() {
  // Bit positions from the Linux kernel's arch/arm64/include/uapi/asm/hwcap.h;
  // spelled out because <asm/hwcap.h> is not always installed.
  constexpr unsigned long kHwcapSha2 = 1ul << 6;
  constexpr unsigned long kHwcapSha3 = 1ul << 17;
  constexpr unsigned long kHwcapSha512 = 1ul << 21;
  const unsigned long hwcap = getauxval(AT_HWCAP);
  CpuFeatures f;
  f.arm_sha2 = (hwcap & kHwcapSha2) != 0;
  f.arm_sha512 = (hwcap & kHwcapSha512) != 0;
  f.arm_sha3 = (hwcap & kHwcapSha3) != 0;
  return f;
}

#else

// Other architectures or operating systems: portable kernels only.
CpuFeatures Detect() { return CpuFeatures(); }

#endif

}  // namespace

const CpuFeatures& GetCpuFeatures() noexcept {
  static const CpuFeatures features = Detect();
  return features;
}

}  // namespace detail
}  // namespace hwysha
