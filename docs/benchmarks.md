# Benchmarks

hwysha aims at OpenSSL's speed. `hwysha_bench` measures both libraries
side by side; CI runs it on every platform.

## Running it

`hwysha_bench` is built with the project (CMake option
`HWYSHA_BUILD_BENCHMARKS`, on by default for a top-level build):

```console
$ build/bin/hwysha_bench                  # all algorithms
$ build/bin/hwysha_bench SHA-512 SHA3-256 # only these
$ build/bin/hwysha_bench --libcrypto /path/to/libcrypto.so.3
```

It prints a Markdown table of MB/s by algorithm and message size, with the
ratio hwysha / OpenSSL (above 1: hwysha is faster). Before timing, it checks
that both libraries produce the same digest for every algorithm.

OpenSSL is loaded **at run time** (`dlopen` / `LoadLibrary`), so building the
benchmark needs no OpenSSL headers or libraries, and one binary works with
any libcrypto 1.1 or 3.x. It uses, in this order, `--libcrypto`, the
environment variable `HWYSHA_LIBCRYPTO`, then the usual names and locations:

| OS | Searched |
|----|----------|
| Linux | `libcrypto.so.3`, `libcrypto.so.1.1` |
| macOS | Homebrew's `openssl@3` (`/opt/homebrew`, `/usr/local`). Never the system `/usr/lib/libcrypto.dylib`: macOS aborts processes that load it. |
| Windows | `libcrypto-3-x64.dll` (or `-arm64`) on the `PATH`, in `C:\Program Files\OpenSSL\bin`, or the copy shipped with Git for Windows |

Without libcrypto, only the hwysha column is filled.

`--kernel NAME` makes hwysha use another kernel, e.g. `--kernel Highway`
or `--kernel scalar`, in every family that has one of that name. To see
both libraries on a CPU without SHA-NI, hide SHA-NI from OpenSSL as well:

```sh
OPENSSL_ia32cap=":~0x20000000" hwysha_bench --kernel Highway SHA-256
```

For a comparison of all kernels within hwysha, use `hwysum --bench`.

## Method

- **Same process, same method.** For each algorithm and message size,
  hwysha and OpenSSL take turns in five rounds of about 0.1 s; the best
  round of each counts. Taking turns spreads clock changes and background
  load evenly over both libraries; repeated runs agree within about 2%.
- **One-shot hashing** of complete messages, one at a time: hwysha's
  `Hasher::Hash()`; for OpenSSL, `EVP_DigestInit_ex`, `EVP_DigestUpdate` and
  `EVP_DigestFinal_ex` (`EVP_DigestFinalXOF` for SHAKE) on a reused context,
  with the digest fetched once by `EVP_MD_fetch`. This is OpenSSL's fastest
  documented use.
- **Algorithms:** one per code path and rate: SHA-256, SHA-512 (SHA-224 and
  SHA-384 run the same code), SHA3-256, SHA3-512 and SHAKE128 with 32 bytes
  of output.
- **Message sizes** 64 B, 256 B, 1 KiB and 16 KiB: small messages show the
  per-message overhead (initialization, padding, output), large ones the
  speed of the compression function.

`openssl speed -evp` reports much lower numbers for small messages than
this benchmark, because OpenSSL 3 looks up the algorithm again for every
message there. Comparisons with it overstate hwysha's lead on small
messages.

## Results

AMD Ryzen 9 5950X (Zen 3: SHA-NI, AVX2, no AVX-512), Windows 11,
OpenSSL 3.2.1 (the copy shipped with Git for Windows), MB/s:

| Algorithm | Message | clang 22 | MSVC 19.44 | OpenSSL | clang / OpenSSL | MSVC / OpenSSL |
|---|---:|---:|---:|---:|---:|---:|
| SHA-256  | 64 B   |   745 |   662 |   685 | 1.09 | 0.96 |
| SHA-256  | 256 B  | 1,481 | 1,393 | 1,425 | 1.04 | 0.98 |
| SHA-256  | 1 KiB  | 1,968 | 1,928 | 1,941 | 1.01 | 0.99 |
| SHA-256  | 16 KiB | 2,203 | 2,157 | 2,212 | 1.00 | 0.98 |
| SHA-512  | 64 B   |   342 |   278 |   340 | 1.01 | 0.82 |
| SHA-512  | 256 B  |   532 |   430 |   593 | 0.90 | 0.84 |
| SHA-512  | 1 KiB  |   760 |   614 |   875 | 0.87 | 0.70 |
| SHA-512  | 16 KiB |   877 |   716 | 1,032 | 0.85 | 0.69 |
| SHA3-256 | 64 B   |   259 |   229 |   229 | 1.13 | 0.98 |
| SHA3-256 | 256 B  |   525 |   477 |   510 | 1.03 | 0.93 |
| SHA3-256 | 1 KiB  |   556 |   505 |   553 | 1.01 | 0.91 |
| SHA3-256 | 16 KiB |   597 |   538 |   603 | 0.99 | 0.90 |
| SHA3-512 | 16 KiB |   322 |   288 |   328 | 0.98 | 0.88 |
| SHAKE128 | 16 KiB |   737 |   665 |   715 | 1.03 | 0.93 |

The OpenSSL column is from the clang run; the MSVC ratios use the OpenSSL
numbers of their own run, which differed by less than 1%.

Results for every CI platform (x86-64 and ARM64; Linux, Windows and macOS)
are in the `benchmarks` artifact of each CI run, in the job summaries, and
attached to every release as `benchmarks.md`. The libcrypto found on the
Windows ARM64 runner is built without assembly, so its ratios of 1.3-5 say
nothing about optimized OpenSSL.

## Where hwysha is slower, and why

- **SHA-512 on x86 without the SHA512 extension** (most x86 CPUs today):
  about 0.85-0.90 with clang. hwysha runs the rounds in C++ with a SIMD
  message schedule; OpenSSL's hand-scheduled assembly is faster. Processing
  two blocks per schedule, as OpenSSL does with AVX2, gained only 2% and was
  not kept (see [architecture.md](architecture.md#sha-512-with-highway)).
- **SHA-256 on x86 without SHA-NI** (Intel client CPUs before Ice Lake):
  the `Highway` kernel reaches 0.72-0.84 of OpenSSL on the Core i7-8700B
  in CI (AppleClang) and about 0.85 on Zen 3 with SHA-NI hidden from both
  libraries (clang, see above), for the same reason as SHA-512. The scalar
  kernel alone was at 0.4-0.45.
- **SHA-256 with the ARMv8 instructions on Neoverse N2**: about 0.77 at
  16 KiB, while small messages are faster than OpenSSL. On Apple M1 it is
  0.93.
- **SHA-3 with the ARMv8.2 SHA3 instructions on Apple M1**: 0.78-0.86 for
  large messages.
- **MSVC** generates slower scalar code than clang for the SHA-512 rounds and
  for Keccak (about 20% and 10%). Building with clang-cl on Windows avoids
  this.
- With CPU instructions for the hash (SHA-NI, ARMv8 SHA2/SHA512/SHA3, x86
  SHA512), the instruction sequence is largely fixed by the hardware, and
  both libraries should reach about the same speed; SHA-NI above confirms
  this. The CI report shows the ARM64 kernels.

hwysha's lead on small messages comes from a lighter per-message path:
the one-shot `Hash()` has no algorithm lookup and no heap allocation.
