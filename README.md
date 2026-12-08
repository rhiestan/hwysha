# hwysha

**Portable, fast SHA-2 and SHA-3 for C++17, built on [Google Highway](https://github.com/google/highway).**

[![CI](https://github.com/rhiestan/hwysha/actions/workflows/ci.yml/badge.svg)](https://github.com/rhiestan/hwysha/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

hwysha implements the secure hash functions of FIPS 180-4 (SHA-2) and
FIPS 202 (SHA-3, SHAKE). Goals:

1. **Portable**: MSVC, Clang and GCC; Windows, Linux and macOS; x86-64 and ARM64.
2. **Fast**: performance comparable to OpenSSL, by choosing the best kernel
   for the CPU at run time (Highway SIMD, SHA-NI, ARMv8 crypto extensions).
3. **Clear**: code you can read next to the standard, with inline
   references to the FIPS sections it implements.

## Algorithms

| Family | Algorithms | Standard |
|--------|------------|----------|
| SHA-2  | `Sha224`, `Sha256`, `Sha384`, `Sha512`, `Sha512_224`, `Sha512_256` | FIPS 180-4 |
| SHA-3  | `Sha3_224`, `Sha3_256`, `Sha3_384`, `Sha3_512` | FIPS 202 |
| XOF    | `Shake128`, `Shake256` | FIPS 202 |

All algorithms are validated against the complete NIST CAVP byte-oriented
test vectors (short, long and Monte Carlo tests) on every CI platform.

## Status

| Phase | Content | State |
|-------|---------|-------|
| 0 | Repository, CMake, CI on all platforms | done |
| 1 | Portable scalar reference implementations | done |
| 2 | NIST CAVP test suite (doctest) | done |
| 3 | Accelerated kernels: SHA-256 (SHA-NI, ARMv8), SHA-512 (x86 SHA512, ARMv8.2, Highway), Keccak (unrolled, ARMv8.2 SHA3) | done |
| 4 | Benchmarks against OpenSSL | planned |
| 5 | Complete documentation, GitHub Pages | in progress |

`hwysum --info` shows which kernel is active on your machine. See
[docs/architecture.md](docs/architecture.md) for how the kernels are chosen.

## Performance

In-memory throughput in MB/s on an AMD Ryzen 9 5950X (Zen 3), built with
clang 22; OpenSSL 3.2.1 via `openssl speed -evp`:

| Algorithm | Message size | hwysha | OpenSSL | hwysha scalar |
|-----------|--------------|--------|---------|---------------|
| SHA-256 (SHA-NI)  | 64 B   | 597   | 337   | 123 |
|                   | 1 KiB  | 1,834 | 1,515 | 266 |
|                   | 16 KiB | 2,127 | 2,076 | 284 |
| SHA-512 (Highway) | 64 B   | 303   | 202   | 188 |
|                   | 1 KiB  | 743   | 675   | 379 |
|                   | 16 KiB | 875   | 894   | 443 |
| SHA3-256 (unrolled) | 64 B | 195   | 164   | 120 |
|                   | 1 KiB  | 479   | 513   | 303 |
|                   | 16 KiB | 591   | 606   | 338 |

With MSVC, at 16 KiB, SHA-512 reaches 746 MB/s and SHA3-256 482 MB/s.

## Quick start

```cpp
#include "hwysha/hwysha.h"

// One-shot
hwysha::Sha256::Digest d = hwysha::Sha256::Hash("abc");

// Streaming
hwysha::Sha3_512 h;
h.Update(header, header_len).Update(body, body_len);
hwysha::Sha3_512::Digest d2 = h.Final();   // h is reset and reusable

// Extendable output
hwysha::Shake256 xof;
xof.Update(seed, seed_len);
uint8_t key[32];
xof.Squeeze(key, sizeof(key));
```

See [docs/api.md](docs/api.md) for the full API.

## Using hwysha in your CMake project

As a subdirectory (or with `FetchContent`):

```cmake
add_subdirectory(hwysha)            # brings its own Highway submodule
target_link_libraries(my_app PRIVATE hwysha::hwysha)
```

From an installation (release package or `cmake --install`):

```cmake
find_package(hwysha REQUIRED CONFIG)
target_link_libraries(my_app PRIVATE hwysha::hwysha)
```

## Building

```sh
git clone --recursive https://github.com/rhiestan/hwysha.git
cd hwysha
cmake --preset release          # or: msvc, debug, sanitize, clang-cl
cmake --build --preset release
ctest --preset release
```

Requirements: CMake 3.16+ (3.21+ for presets) and a C++17 compiler; CI tests
MSVC 2022, clang-cl, Clang, GCC and AppleClang. Details and all options: [docs/building.md](docs/building.md).

## hwysum

A small command line tool with the output format of `sha256sum`:

```console
$ printf abc | hwysum -a sha3-256
3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532  -
$ hwysum -a shake128 -l 128 file.bin
$ hwysum --info     # active kernels on this CPU
$ hwysum --bench    # throughput of every kernel on this CPU
```

Prebuilt binaries for all platforms are attached to each
[GitHub release](https://github.com/rhiestan/hwysha/releases).

## Documentation

- [Architecture](docs/architecture.md): layers, kernel dispatch, role of Highway
- [API reference](docs/api.md)
- [Building](docs/building.md)
- [Testing](docs/testing.md): NIST vectors and how the tests work
- [Security notes](docs/security.md)
- [Continuous integration and releases](docs/ci.md)

## License

Apache License 2.0, see [LICENSE](LICENSE). Third-party components:
[Google Highway](https://github.com/google/highway) (Apache-2.0, git submodule),
[doctest](https://github.com/doctest/doctest) (MIT, tests only). The NIST
test vectors are in the public domain.
