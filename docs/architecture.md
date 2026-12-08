# Architecture

hwysha has four layers. Each layer only knows the one below it.

```
  ┌──────────────────────────────────────────────────────────────┐
  │ Public API      FixedHasher<Engine, N>, Shake<bits>          │  include/hwysha/hasher.h
  │                 aliases Sha256, Sha3_512, Shake128, ...      │  include/hwysha/sha2.h, sha3.h
  ├──────────────────────────────────────────────────────────────┤
  │ Engines         Sha256Engine, Sha512Engine, KeccakSponge     │  src/sha256.cc, sha512.cc, sha3.cc
  │                 buffering, padding, length encoding, output  │
  ├──────────────────────────────────────────────────────────────┤
  │ Kernels         compress N blocks / permute the state        │  src/*.cc (scalar), more to come
  ├──────────────────────────────────────────────────────────────┤
  │ Dispatch        picks the best kernel for this CPU, once     │  src/dispatch.cc
  └──────────────────────────────────────────────────────────────┘
```

## Public API

`FixedHasher<Engine, kDigestBytes>` (in `hasher.h`) is the only class
template users meet. It adds the convenience functions (`Hash`, `Update`
overloads, `Final` returning `std::array`) and wipes the state in its
destructor. The concrete algorithms are type aliases:

```cpp
using Sha224 = FixedHasher<detail::Sha256Engine, 28>;
using Sha256 = FixedHasher<detail::Sha256Engine, 32>;
```

The digest size selects the variant inside an engine (initial hash value
for SHA-2, rate for SHA-3), so related algorithms share all their code.

SHAKE has its own small template `Shake<kSecurityBits>`, because an XOF has
no fixed digest and supports repeated `Squeeze()` calls.

## Engines

An engine turns a byte stream into calls to a kernel. It

- buffers input until a full block is available, and passes whole blocks of
  the caller's buffer directly to the kernel (no copy) when possible;
- applies the padding of the standard (FIPS 180-4 5.1, FIPS 202 5.1 with
  the domain suffix of 6.1/6.2);
- produces the output (big-endian words for SHA-2, little-endian lanes
  for Keccak).

Engines are non-template classes compiled into the library, so the public
headers stay small and contain no algorithm details.

## Kernels

A kernel is the hot loop, with a deliberately narrow signature:

| Family | Signature |
|--------|-----------|
| SHA-256 | `void(uint32_t state[8], const uint8_t* blocks, size_t num_blocks)` |
| SHA-512 | `void(uint64_t state[8], const uint8_t* blocks, size_t num_blocks)` |
| Keccak  | `void(uint64_t state[25])` (Keccak-f[1600], 24 rounds) |

Passing many blocks at once lets a kernel keep the state in registers
across blocks, which is essential for the hardware-accelerated versions.

Every family has a **scalar reference kernel** written to mirror the
standard step by step (`Sha256BlocksScalar`, `Sha512BlocksScalar`,
`KeccakPermuteScalar`). It runs everywhere and is the yardstick that all
accelerated kernels are tested against.

## CPU feature detection

Highway detects SIMD *targets* (SSE4, AVX2, AVX-512, NEON, SVE, ...), but the
hash instructions are separate CPU features that it does not report.
`src/cpu_features.cc` detects them directly:

| Feature | x86-64 | ARM64 Linux | ARM64 macOS | ARM64 Windows |
|---------|--------|-------------|-------------|---------------|
| SHA-256 | CPUID.7.0:EBX[29] (+SSSE3, SSE4.1) | `HWCAP_SHA2` | always present | `PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE` |
| SHA-512 | CPUID.7.1:EAX[0] (+AVX2, OS YMM support) | `HWCAP_SHA512` | `hw.optional.arm.FEAT_SHA512` | `PF_ARM_SHA512_INSTRUCTIONS_AVAILABLE` |
| SHA-3   | (none) | `HWCAP_SHA3` | `hw.optional.arm.FEAT_SHA3` | `PF_ARM_SHA3_INSTRUCTIONS_AVAILABLE` |

It reuses Highway's `hwy::x86::Cpuid()` and its compiler, architecture and
OS macros (`hwy/detect_compiler_arch.h`).

## Dispatch

`src/dispatch.cc` holds one table per family, best implementation first,
each entry naming the CPU feature it needs; `scalar` is always last. On
first use (thread-safe static initialization) the first supported entry
becomes active. Each engine copies the active kernel pointer in `Init()`, so
the hot path is a single indirect call per batch of blocks.

`hwysha::AvailableKernels()` lists the implementations the CPU supports and
`hwysha::SelectKernel()` switches between them. The test suite uses this to
run every test with every available kernel, and benchmarks use it to
compare kernels.

## Compiling instruction-set-specific code

The library is compiled for the baseline ISA (x86-64 or ARMv8.0), so the
compiler may not use SHA instructions in general. Kernels enable them per
function: `HWYSHA_TARGET_X86_SHA` / `HWYSHA_TARGET_ARM_SHA2` expand to
`__attribute__((target("sha,sse4.1")))` / `target("+sha2")` on GCC and Clang
(including clang-cl), and to nothing on MSVC, which allows all intrinsics
everywhere. Helpers inlined into a kernel carry the same attribute. No
per-file compiler flags are needed, which keeps the build identical on all
compilers and avoids mixing differently compiled inline functions.

The 64 rounds are written as 16 groups of four, instantiated as a
compile-time sequence (`std::integer_sequence` and a C++17 fold expression).
This guarantees straight-line code with all message words in registers on
every compiler, while the source shows one group of rounds once.

## Role of Google Highway, and why not everything is Highway

Highway provides portable SIMD vectors and runtime CPU dispatch
(`HWY_DYNAMIC_DISPATCH`), with targets from SSE2 to AVX-512 and from NEON to
SVE2. It does **not** wrap the dedicated hash instructions that make
OpenSSL fast:

| Instruction set | Accelerates | Speed-up over scalar (typ.) |
|-----------------|-------------|-----------------------------|
| x86 SHA-NI | SHA-256 | 5-10x |
| x86 SHA512 (Arrow Lake, Lunar Lake and later) | SHA-512 | 3-5x |
| ARMv8 SHA2 (`sha256h`, ...) | SHA-256 | 5-10x |
| ARMv8.2 SHA512 (`sha512h`, ...) | SHA-512 | 3-5x |
| ARMv8.2 SHA3 (`eor3`, `rax1`, `bcax`, `xar`) | Keccak | 1.5-2x |

hwysha therefore combines two techniques:

1. **Highway kernels** where SIMD helps generically: the Keccak permutation
   (Highway's `Xor3` maps to `vpternlogq` on AVX-512 and `EOR3` on ARM with
   SHA3), and the SHA-512 message schedule on AVX2.
2. **Intrinsic kernels** for SHA-NI and the ARMv8 crypto extensions, kept in
   small, separately compiled files. Highway's CPU detection
   (`hwy::SupportedTargets()`) and target attributes decide when they may run.

## Kernels

| Kernel | x86-64 | ARM64 | State |
|--------|--------|-------|-------|
| SHA-256 | `SHA-NI` (`src/sha256_x86.cc`) | `ARMv8-SHA2` (`src/sha256_arm.cc`) | done |
| SHA-512 | SHA512 extension; AVX2 message schedule with scalar rounds otherwise | ARMv8.2 SHA512 | planned |
| Keccak  | Highway (AVX2 / AVX-512) | Highway NEON + SHA3 instructions | planned |

For SHA-512 without dedicated instructions, the 80 rounds form a strict
dependency chain, so SIMD cannot speed up the rounds themselves; the gain
comes from vectorizing the message schedule and using `rorx` (BMI2) for the
rotations.

Platform notes:

- Highway disables its AVX-512 targets when compiling with MSVC
  (`HWY_BROKEN_MSVC` in `hwy/detect_targets.h`), because of MSVC code
  generation bugs. MSVC builds therefore stop at AVX2 + SHA-NI; building
  with clang-cl on Windows enables AVX-512.
- With MSVC on Windows ARM64, Highway offers only its EMU128 fallback, not
  NEON. The ARMv8 hash kernels use plain ACLE intrinsics, which MSVC
  supports, so they are not affected.

## File map

| Path | Content |
|------|---------|
| `include/hwysha/` | public headers (installed) |
| `src/internal.h` | byte order helpers, rotations, `SecureZero`, target attribute macros, kernel declarations |
| `src/cpu_features.h`, `.cc` | detection of the SHA instruction set extensions |
| `src/sha256.cc`, `src/sha512.cc`, `src/sha3.cc` | engines and scalar kernels |
| `src/sha256_x86.cc` | SHA-256 with SHA-NI |
| `src/sha256_arm.cc` | SHA-256 with the ARMv8 Cryptographic Extension |
| `src/dispatch.cc` | kernel registry and selection, `KernelName()`, `AvailableKernels()`, `SelectKernel()`, `HighwayTargets()` |
| `tools/hwysum.cc` | command line tool |
| `tests/` | doctest suite, NIST vectors in `tests/vectors/` |
| `third_party/highway` | Google Highway 1.4.0 (git submodule) |
| `third_party/doctest` | doctest 2.4.12 single header |
