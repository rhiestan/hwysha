# hwysha

**Portable, fast SHA-2 and SHA-3 for C++17, built on [Google Highway](https://github.com/google/highway).**

[![CI](https://github.com/rhiestan/hwysha/actions/workflows/ci.yml/badge.svg)](https://github.com/rhiestan/hwysha/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](https://github.com/rhiestan/hwysha/blob/main/LICENSE)

hwysha implements the secure hash functions of FIPS 180-4 (SHA-2) and
FIPS 202 (SHA-3, SHAKE), the SHA-3 derived functions of SP 800-185
(cSHAKE, KMAC, TupleHash), and HMAC and HKDF on top of them. Goals:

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
| SHA-3 derived | `CShake128/256`, `Kmac128/256` (MAC, also KMACXOF), `TupleHash128/256` (also TupleHashXOF) | SP 800-185 |
| HMAC   | `Hmac<Hash>` for every SHA-2 and SHA-3 hash, e.g. `HmacSha256`, `HmacSha3_256` | FIPS 198-1, RFC 2104 |
| HKDF   | `Hkdf<Hash>`, e.g. `HkdfSha256` | RFC 5869 |

SHA-2, SHA-3 and SHAKE are validated against the complete NIST CAVP
byte-oriented test vectors (short, long and Monte Carlo tests) on every CI
platform; the SP 800-185 functions against the NIST samples and further
vectors from an independent implementation; HMAC against the NIST CAVP
HMAC vectors and RFC 4231, HKDF against RFC 5869.

## Status

| Phase | Content | State |
|-------|---------|-------|
| 0 | Repository, CMake, CI on all platforms | done |
| 1 | Portable scalar reference implementations | done |
| 2 | NIST CAVP test suite (doctest) | done |
| 3 | Accelerated kernels: SHA-256 (SHA-NI, ARMv8, Highway), SHA-512 (x86 SHA512, ARMv8.2, Highway), Keccak (unrolled, ARMv8.2 SHA3) | done |
| 4 | Benchmarks against OpenSSL (`hwysha_bench`, CI report) | done |
| 5 | Complete documentation, GitHub Pages | done |

`hwysum --info` shows which kernel is active on your machine. See
[docs/architecture.md](docs/architecture.md) for how the kernels are chosen.

## Performance

Throughput in MB/s on an AMD Ryzen 9 5950X (Zen 3), built with clang 22,
against OpenSSL 3.2.1, both measured in the same process by `hwysha_bench`:

| Algorithm | Kernel | 64 B | 1 KiB | 16 KiB | hwysha / OpenSSL at 16 KiB |
|-----------|--------|-----:|------:|-------:|-----:|
| SHA-256   | SHA-NI   | 745 | 1,968 | 2,203 | 1.00 |
| SHA-512   | Highway  | 342 |   760 |   877 | 0.85 |
| SHA3-256  | unrolled | 259 |   556 |   597 | 0.99 |
| SHAKE128  | unrolled | 260 |   635 |   737 | 1.03 |

hwysha is at least as fast as OpenSSL on small messages, and on par for
large ones except SHA-2 without CPU support (about 0.85, e.g. SHA-256 on
Intel CPUs before Ice Lake). MSVC builds are 5-20% slower
than clang builds. Method, MSVC numbers and the reasons for the gaps:
[docs/benchmarks.md](docs/benchmarks.md). Every CI run measures all
platforms; releases include the report as `benchmarks.md`.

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

// Message authentication code (KMAC256, 32-byte tag)
hwysha::Kmac256 mac(mac_key, mac_key_len, "my protocol v1");
mac.Update(message, message_len);
std::array<uint8_t, 32> tag = mac.Final<32>();

// HMAC-SHA-256, and a key derived with HKDF
hwysha::HmacSha256::Tag tag2 =
    hwysha::HmacSha256::Mac(mac_key, mac_key_len, message, message_len);
uint8_t session_key[32];
hwysha::HkdfSha256::DeriveKey(salt, secret, "session key", session_key, 32);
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

The documentation, including an API reference generated from the headers,
is published at **<https://rhiestan.github.io/hwysha/>**. The same pages in
this repository:

- [Architecture](docs/architecture.md): layers, kernel dispatch, role of Highway
- [API reference](docs/api.md)
- [Building](docs/building.md)
- [Testing](docs/testing.md): NIST vectors and how the tests work
- [Security notes](docs/security.md)
- [Benchmarks](docs/benchmarks.md): hwysha vs OpenSSL, method and results
- [Continuous integration and releases](docs/ci.md)

## License

Apache License 2.0, see [LICENSE](https://github.com/rhiestan/hwysha/blob/main/LICENSE). Third-party components:
[Google Highway](https://github.com/google/highway) (Apache-2.0, git submodule),
[doctest](https://github.com/doctest/doctest) (MIT, tests only). The NIST
test vectors are in the public domain.
