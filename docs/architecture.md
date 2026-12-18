# Architecture

hwysha has four layers. Each layer only knows the one below it.

```
  ┌──────────────────────────────────────────────────────────────┐
  │ Public API      FixedHasher<Engine, N>, Shake<bits>,         │  include/hwysha/hasher.h
  │                 CShake, Kmac, TupleHash <bits>               │  include/hwysha/sp800_185.h
  │                 Hmac, Hkdf <Hasher> (on the hashers above)   │  include/hwysha/hmac.h
  │                 aliases Sha256, Sha3_512, Shake128, ...      │  include/hwysha/sha2.h, sha3.h
  ├──────────────────────────────────────────────────────────────┤
  │ Engines         Sha256Engine, Sha512Engine, KeccakSponge,    │  src/sha256.cc, sha512.cc, sha3.cc
  │                 Sp800185Sponge (SP 800-185 encodings)        │  src/sp800_185.cc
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

The SP 800-185 functions (`sp800_185.h`) are thin templates over
`detail::Sp800185Sponge` in `src/sp800_185.cc`. It wraps a `KeccakSponge`
and adds the encodings of SP 800-185 (left_encode, right_encode,
encode_string, bytepad). After the customization string, and for KMAC the
key, have been absorbed, it saves a copy of the sponge, so `Reset()` and
`Final()` return to that point without processing them again.

HMAC and HKDF (`hmac.h`) are header-only templates over any fixed-size
hasher, so they need no engine of their own. `Hmac<Hasher>` keeps two
hashers that have absorbed the padded key XOR ipad and XOR opad, and a
third for the message; `Reset()` and `Final()` copy the first back. Only
two helpers live in the library (`src/hmac.cc`): wiping a buffer, and
comparing tags in constant time, out of the compiler's sight at the call
site.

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
each entry naming the CPU feature it needs; `scalar` is always last. An
entry may also name a condition under which it is worth using. On first use
(thread-safe static initialization) the first entry that is supported and
worthwhile becomes active.

Two kernels have such a condition, both based on measurements on the CI
runners (`hwysum --bench`):

- `ARMv8-SHA3` is chosen only on Apple CPUs. On Arm Neoverse cores (N2),
  Keccak with the SHA3 instructions is about 40% slower than the scalar
  `unrolled` kernel; OpenSSL makes the same choice.
- `Highway` (SHA-512) is chosen only if Highway has a real SIMD target. With
  MSVC for ARM64, Highway only offers EMU128 (vectors emulated in memory),
  and the kernel is about 3x slower than `scalar`.

Kernels that are supported but not worthwhile remain available for tests,
benchmarks and `SelectKernel()`. Each engine copies the active kernel pointer in `Init()`, so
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

1. **Highway kernels**, compiled once per Highway target: the SHA-256 and
   SHA-512 message schedules run on Highway vectors, and the scalar parts
   (SHA-2 rounds, the Keccak permutation) benefit from each target's instruction
   set, e.g. BMI1 `andn` and BMI2 `rorx` on AVX2.
2. **Intrinsic kernels** for SHA-NI and the ARMv8 crypto extensions, kept in
   small, separately compiled files. Highway's CPU detection
   (`hwy::SupportedTargets()`) and target attributes decide when they may run.

## Kernels

| Kernel | x86-64 | ARM64 | State |
|--------|--------|-------|-------|
| SHA-256 | `SHA-NI` (`src/sha256_x86.cc`); `Highway` otherwise | `ARMv8-SHA2` (`src/sha256_arm.cc`); `Highway` otherwise | done |
| SHA-512 | `x86-SHA512` (`src/sha512_x86.cc`, Arrow Lake, Lunar Lake and later; needs GCC 14, Clang 18 or MSVC 17.14); `Highway` otherwise | `ARMv8-SHA512` (`src/sha512_arm.cc`); `Highway` otherwise | done |
| Keccak  | `unrolled` (`src/keccak_hwy.cc`) | `ARMv8-SHA3` (`src/keccak_arm.cc`) on Apple; `unrolled` otherwise | done |

### Keccak, unrolled

For a single message, Keccak-f[1600] does not vectorize well: its 25 lanes
are rotated by 25 different amounts, and the steps mix lanes across rows
and columns. `src/keccak_hwy.cc` is therefore scalar, but organized for
speed:

- Every lane index is a compile-time constant; the code was generated from
  the step-mapping definitions of FIPS 202.
- Each round is computed **one output row at a time**: theta, rho and pi
  produce the five lanes that chi combines into a row just before chi
  needs them, as in the Keccak team's optimized code. Few values are alive
  at once, which matters on x86-64 with 16 general-purpose registers.
- Rounds alternate between two copies of the state, so no lane is copied.

It is compiled per Highway target, so on AVX2 machines chi uses `andn` and
rotations use `rorx`. The file is built with SLP vectorization disabled
(`-fno-slp-vectorize`, as Highway does for its own sources): for AVX-512
targets Clang otherwise moves parts of the round into vector registers,
which made the kernel 2.5x slower on AMD Zen 4. The reference loop in
`src/sha3.cc` stays as `scalar`.

### SHA-512 with Highway

Without dedicated instructions, the 80 SHA-512 rounds form one long
dependency chain (each round needs the previous round's `a` and `e`), so SIMD
cannot speed up the rounds themselves. `src/sha512_hwy.cc` therefore splits
the work:

- The **message schedule** runs on 128-bit Highway vectors, two words at a
  time (`RotateRight`, `ShiftRight`, `Xor3`, `CombineShiftRightBytes`). The
  eight vectors stay in registers because every index is a template
  parameter.
- The **rounds** are scalar, using the reformulations
  `Ch = ((f ^ g) & e) ^ g` and `Maj = ((a ^ b) & (b ^ c)) ^ b` with `b ^ c`
  carried from the previous round, and rotating variable *names* instead of
  moving values. `Sigma1(e)` is added last, so that only one addition
  separates it from the next round's `e`, the critical path.
- Schedule and rounds are **interleaved**: every 8 rounds, the W + K values
  for 16 rounds later are computed. This keeps vector and scalar work close
  together so the CPU runs them in parallel. (A separate schedule pass was
  measured to be about 20% slower.)

The file is compiled once per Highway target, so the scalar rounds also
benefit from the target's instruction set, e.g. BMI2 `rorx` on AVX2 (MSVC
needs the `_rorx_u64` intrinsic for this). The same source serves x86,
ARM64 without FEAT_SHA512 (e.g. Graviton 2), and other architectures.

The kernel reaches about 0.85-0.90 of OpenSSL's AVX2 assembly on Zen 3
([benchmarks.md](benchmarks.md)). Tried and not kept: OpenSSL's two-block
scheme, which schedules two blocks in one 256-bit vector so that every
second block runs its rounds without schedule work. It gained 2% here, too
little for the extra code: the scalar rounds, not the schedule, set the
speed.

### SHA-256 with Highway

`src/sha256_hwy.cc` applies the same design to SHA-256, for x86 CPUs
without SHA-NI (Intel client CPUs before Ice Lake) and ARM64 CPUs without
the SHA2 instructions. The one difference is the schedule: a 128-bit vector
holds four 32-bit words, but `W[t+2]` and `W[t+3]` depend on `W[t]` and
`W[t+1]` through `sigma1(W[t-2])`. `sigma1` is therefore applied in two
halves: first to the two known words, then to the two just computed, as
in OpenSSL's SSSE3/AVX code. It is about 1.8x faster than the scalar
kernel and reaches about 0.85 of OpenSSL's AVX2 assembly on Zen 3 with
clang (0.7 with MSVC).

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
| `src/sp800_185.cc` | cSHAKE, KMAC and TupleHash on the Keccak sponge |
| `src/hmac.cc` | the wipe and constant-time comparison used by `hmac.h` |
| `src/sha256_x86.cc` | SHA-256 with SHA-NI |
| `src/sha256_arm.cc` | SHA-256 with the ARMv8 Cryptographic Extension |
| `src/sha256_hwy.cc` | SHA-256 with Highway (vector schedule, scalar rounds) |
| `src/sha512_arm.cc` | SHA-512 with the ARMv8.2 SHA512 instructions |
| `src/sha512_x86.cc` | SHA-512 with the x86 SHA512 extension |
| `src/sha512_hwy.cc` | SHA-512 with Highway (vector schedule, scalar rounds) |
| `src/keccak_hwy.cc` | Keccak-f[1600], unrolled and row-wise, per Highway target |
| `src/keccak_arm.cc` | Keccak-f[1600] with the ARMv8.2 SHA3 instructions |
| `src/dispatch.cc` | kernel registry and selection, `KernelName()`, `AvailableKernels()`, `SelectKernel()`, `HighwayTargets()` |
| `tools/hwysum.cc` | command line tool |
| `tools/gen_sp800_185_vectors.py` | generates `tests/sp800_185_vectors.inc` with PyCryptodome |
| `tools/gen_hmac_vectors.py` | generates `tests/hmac_vectors.inc` with Python's `hmac` and `hashlib` |
| `bench/hwysha_bench.cc` | benchmark against OpenSSL ([benchmarks.md](benchmarks.md)) |
| `tests/` | doctest suite, NIST vectors in `tests/vectors/` |
| `third_party/highway` | Google Highway 1.4.0 (git submodule) |
| `third_party/doctest` | doctest 2.4.12 single header |
