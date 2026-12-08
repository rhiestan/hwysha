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

## Dispatch

`GetKernels()` builds a table of function pointers the first time it is
called (thread-safe static initialization) and returns the same table
afterwards. Each engine copies its kernel pointer in `Init()`, so the hot
path is a single indirect call per batch of blocks.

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

## Planned kernels (Phase 3)

| Kernel | x86-64 | ARM64 |
|--------|--------|-------|
| SHA-256 | SHA-NI | ARMv8 SHA2 |
| SHA-512 | SHA512 extension; AVX2 schedule otherwise | ARMv8.2 SHA512 |
| Keccak  | Highway (AVX2 / AVX-512) | Highway NEON + SHA3 instructions |

Platform note: Highway disables its AVX-512 targets when compiling with
MSVC (`HWY_BROKEN_MSVC` in `hwy/detect_targets.h`), because of MSVC code
generation bugs. MSVC builds therefore stop at AVX2 + SHA-NI; building
with clang-cl on Windows enables AVX-512.

## File map

| Path | Content |
|------|---------|
| `include/hwysha/` | public headers (installed) |
| `src/internal.h` | byte order helpers, rotations, `SecureZero`, kernel table |
| `src/sha256.cc`, `src/sha512.cc`, `src/sha3.cc` | engines and scalar kernels |
| `src/dispatch.cc` | kernel selection, `KernelName()`, `HighwayTargets()` |
| `tools/hwysum.cc` | command line tool |
| `tests/` | doctest suite, NIST vectors in `tests/vectors/` |
| `third_party/highway` | Google Highway 1.4.0 (git submodule) |
| `third_party/doctest` | doctest 2.4.12 single header |
