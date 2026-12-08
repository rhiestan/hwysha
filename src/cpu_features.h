// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

/// @file
/// Detection of the CPU instructions used by the accelerated kernels.
///
/// Highway detects SIMD *targets* (SSE4, AVX2, NEON, SVE, ...) but not the
/// dedicated hash instructions, which are separate CPU features:
///
/// | Feature       | Instructions                         | Detected via           |
/// |---------------|--------------------------------------|------------------------|
/// | x86 SHA-NI    | sha256rnds2, sha256msg1/2            | CPUID.7.0:EBX[29]      |
/// | x86 SHA512    | vsha512rnds2, vsha512msg1/2          | CPUID.7.1:EAX[0] + AVX |
/// | ARMv8 SHA2    | sha256h, sha256h2, sha256su0/1       | HWCAP / sysctl / Win32 |
/// | ARMv8.2 SHA512| sha512h, sha512h2, sha512su0/1       | HWCAP / sysctl / Win32 |
/// | ARMv8.2 SHA3  | eor3, rax1, xar, bcax                | HWCAP / sysctl / Win32 |
///
/// A feature is reported only if both the CPU and the operating system
/// support it (e.g. the OS must save AVX registers on context switches).

#ifndef HWYSHA_SRC_CPU_FEATURES_H_
#define HWYSHA_SRC_CPU_FEATURES_H_

namespace hwysha {
namespace detail {

struct CpuFeatures {
  // x86-64
  bool x86_sha = false;     // SHA-NI plus the SSSE3/SSE4.1 shuffles it needs
  bool x86_avx2 = false;    // AVX2 + BMI2, with OS support for YMM state
  bool x86_sha512 = false;  // SHA512 extension (requires AVX2)
  // ARM64
  bool arm_sha2 = false;
  bool arm_sha512 = false;
  bool arm_sha3 = false;
};

/// Features of the running CPU, detected once. Thread-safe.
const CpuFeatures& GetCpuFeatures() noexcept;

}  // namespace detail
}  // namespace hwysha

#endif  // HWYSHA_SRC_CPU_FEATURES_H_
