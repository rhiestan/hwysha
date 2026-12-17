# Testing

The test suite uses [doctest](https://github.com/doctest/doctest)
(`third_party/doctest/doctest.h`, MIT license) and consists of:

| File | What it checks |
|------|----------------|
| `tests/nist_sha2_test.cc` | SHA-224/256/384/512/512-224/512-256 against NIST CAVP |
| `tests/nist_sha3_test.cc` | SHA3-224/256/384/512 and SHAKE128/256 against NIST CAVP |
| `tests/api_test.cc` | streaming, reuse, copies, incremental squeeze, runtime info |
| `tests/kernel_test.cc` | kernel registry; every kernel against the scalar reference |
| `tests/thread_test.cc` | concurrent hashing while `SelectKernel()` switches kernels (ThreadSanitizer in CI) |
| `tests/long_message_test.cc` | the 1 GiB test vector (CTest `hwysha_tests_long`, label `slow`) |
| `tests/package/` | an installed package can be found and used with CMake |
| `fuzz/hash_fuzzer.cc` | differential fuzzer: against the scalar kernel and OpenSSL |
| `fuzz/api_fuzzer.cc` | stateful fuzzer: sequences of API calls against a model |

## NIST CAVP test vectors

`tests/vectors/` contains the byte-oriented response files (`.rsp`) of the
NIST Cryptographic Algorithm Validation Program, unchanged:

- `sha2/`: from `shabytetestvectors.zip` (SHA-1 files omitted)
- `sha3/`: from `sha-3bytetestvectors.zip` and `shakebytetestvectors.zip`

Source: <https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing>.
They are public domain. `.gitattributes` marks them `-text` so git keeps
them byte-identical to the published files (CRLF line endings).

### Test types

**ShortMsg / LongMsg.** Hash each message and compare with the expected
digest. Short messages cover every length from 0 to a few blocks, which
exercises all padding cases; long messages cover many blocks. `Len` is in
bits; a zero-length message is written as `Msg = 00`.

**Monte Carlo (SHA-2, SHAVS 6.4).** 100 checkpoints of 1000 chained
hashes each. Every message is the concatenation of the last three digests:

```
for j = 0..99:
  MD0 = MD1 = MD2 = Seed
  for i = 3..1002:
    MDi = SHA(MD(i-3) || MD(i-2) || MD(i-1))
  Seed = MD1002          -> must equal record COUNT = j
```

**Monte Carlo (SHA-3, SHA3VS 6.2.3).** Each message is the previous digest:

```
MD0 = Seed
for j = 0..99:
  for i = 1..1000: MDi = SHA3(MD(i-1))
  MD0 = MD1000           -> must equal record COUNT = j
```

**Monte Carlo (SHAKE, SHA3VS 6.3.3).** The output length changes
pseudorandomly, which exercises multi-block squeezing:

```
Output0 = Msg, Outputlen = max
for j = 0..99:
  for i = 1..1000:
    Msg      = first 16 bytes of Output(i-1) (zero-padded)
    Output_i = SHAKE(Msg, Outputlen)
    Outputlen = min + (last 2 bytes of Output_i as big-endian) mod (max - min + 1)
  Output0 = Output1000   -> must equal record COUNT = j
```

**VariableOut (SHAKE).** Fixed 16-byte messages with output lengths that
vary per record.

## API tests

- Splitting a message into two `Update()` calls at **every** position gives
  the same digest as hashing it at once (covers every buffer state).
- Byte-by-byte and odd chunk sizes (1, 3, 63, 65, 127, 129, 200).
- `Final()` resets the object; copies are independent; `Reset()` discards input.
- `Update(nullptr, 0)` is valid.
- SHAKE output squeezed in chunks equals one-shot output, including chunks
  around the rate boundary.

## The 1 GiB test vector

`tests/long_message_test.cc` hashes the "extremely long message": the
64-byte string `abcdefghbcdefghi...hijklmno` repeated 16,777,216 times, 1 GiB
in total, with SHA-256, SHA-512 and SHA3-256. The expected digests are
published at <https://www.di-mgt.com.au/sha_testvectors.html> (SHA-256,
SHA-512) and were cross-checked with Python's `hashlib`.

Its length in bits (2^33) does not fit in 32 bits, so it checks the length
handling and padding for long messages. That code is in the engines, which
all kernels share; kernels only see whole blocks. The test therefore runs
once per engine, with the automatically selected kernel, not per kernel or
Highway target.

It takes about 4 seconds in a Release build, so it is a separate CTest
test, `hwysha_tests_long`, labelled `slow`; the main `hwysha_tests` run
skips it. Every CI build job runs it; the sanitizer job, where it would take
minutes, leaves it out with `ctest -LE slow`, and so do the SDE jobs, which
run the test binary directly. Locally:

```sh
ctest --preset release -LE slow                           # without it
build/release/bin/hwysha_tests --no-skip -tc="*1 GiB*"    # only it
```

## Thread safety

`tests/thread_test.cc` checks the documented guarantees: different hashers
may be used concurrently, and `SelectKernel()` may be called while other
threads are hashing. Four threads hash messages around the block
boundaries with SHA-256, SHA-512, SHA3-256 and SHAKE128, one-shot and
streaming, while another thread switches every kernel family through all
its implementations and reads `KernelName()` and `AvailableKernels()`.
Every digest must be correct. A second test moves a hasher between
threads in the middle of a message.

In a normal build this checks results only. The CI job
`linux-x64-clang-tsan` builds everything, Highway included, with
ThreadSanitizer, which also reports data races:

```sh
cmake --preset tsan            # GCC or Clang; Linux or macOS
cmake --build --preset tsan
ctest --preset tsan -LE slow
```

To check that the test would find a race, the atomic pointer to the
active kernel in `src/dispatch.cc` was replaced by a plain pointer; TSan
reported the race between `SelectKernel()` and `Sha256Engine::Init()`
immediately. The suite was also run with TSan using GCC 10 and Clang 11
(Debian 11).

## Testing every kernel

All NIST tests run once **per kernel the CPU supports**, not only with the
fastest one: `ForEachKernel()` (`tests/kernel_util.h`) selects each
implementation in turn with `hwysha::SelectKernel()` and restores the
automatic choice afterwards. On a CPU with SHA-NI, SHA-256 is therefore
validated with the SHA-NI, the Highway and the scalar kernel.

Kernels built with Highway (`Highway`, `unrolled`) are compiled once per
Highway target and pick one at run time, normally the best the CPU has.
`ForEachKernel()` therefore runs them once **per Highway target** the CPU
supports, restricting Highway with `hwy::SetSupportedTargetsForTest()`. On
an AVX2 machine this covers AVX2, SSE4, SSSE3 and SSE2; on an AVX-512
machine also the AVX3 variants; on ARM64 NEON and SVE. The test case
"Highway targets can be selected one at a time" checks that the restriction
reaches the library (it would not if the tests and the library used
separate copies of Highway) and prints the targets covered.

`tests/kernel_test.cc` adds differential tests: each kernel must produce
the same digests as the scalar reference for every message length from 0 to
about ten blocks, with input pointers at 16 different alignments, and for a
1 MiB message (many blocks per kernel call).

The test binary starts by listing the kernels it will test, so each CI log
shows what was covered on that runner.

Kernels for instructions that no hosted runner has, currently the x86
SHA512 extension, are tested by running the whole suite under the Intel
Software Development Emulator (SDE) in CI. CI also emulates older CPUs
(Haswell, Skylake-X, Westmere) and checks that the automatic choice is
right there, e.g. the `Highway` SHA-256 kernel without SHA-NI; see
[ci.md](ci.md#build-matrix). Locally, with SDE installed:
`sde64 -arl -- build/bin/hwysha_tests` (or `-hsw`, `-skx`, `-wsm`).

## Fuzzing

There are two [libFuzzer](https://llvm.org/docs/LibFuzzer.html) targets.
Hash functions have no parser to crash, so both compare results with a
reference instead, and both are built with AddressSanitizer and UBSan.

### Differential fuzzer

`fuzz/hash_fuzzer.cc` (`hwysha_fuzz`) hashes one message in one planned
way. Each input chooses

- the algorithm (all twelve), the kernel and the Highway target;
- how the message is split into `Update()` calls (up to 16 chunks, sizes
  around and far beyond block boundaries), and after which chunk the
  hasher is copied and the copy continued;
- for SHAKE, the sizes of up to 8 `Squeeze()` calls;
- the misalignment of the message, and the message itself.

The result must equal the one-shot hash with the scalar kernel, a reused
hasher after `Final()`, and OpenSSL's result (if OpenSSL's development
files were found at configure time). A difference aborts with the
algorithm, kernel, Highway target and both outputs. The fuzzer is built
with AddressSanitizer and UBSan, and the message is copied into an
allocation of exactly its size, so reads past its end are found too.

### Stateful API fuzzer

`fuzz/api_fuzzer.cc` (`hwysha_api_fuzz`) uses the API the way a program
might. Each input chooses an algorithm and then up to 64 operations on
three hasher objects:

- `Update()` with bytes from the input (in an allocation of exactly their
  size, misaligned), or with a generated run of up to 20000 bytes;
- `Final()`, or for SHAKE `Squeeze()` of up to 1000 bytes;
- `Reset()`, copy assignment (also to itself), and copy construction
  followed by destroying the copy;
- `SelectKernel()` with an available kernel or the automatic choice, and a
  different Highway target, both in the middle of messages;
- `SelectKernel()` with an arbitrary name from the input, which must
  succeed exactly for `""` and the available kernels and otherwise leave
  the kernel unchanged.

Next to each object it keeps a model: the bytes absorbed since the last
reset and, for SHAKE, how much output was read. Every output must equal the
scalar kernel's one-shot result for the modelled message; at the end every
object produces output once more. Calls the API forbids (`Update()` on a
SHAKE object after `Squeeze()` without `Reset()`) are not made. To check it,
`SelectKernel()` was changed to accept prefixes of kernel names; the fuzzer
reported it within seconds.

### Running the fuzzers

Requires Clang on Linux or macOS (on Windows, ASan conflicts with the
uninstrumented Highway library; without ASan it works):

```sh
cmake --preset fuzz            # Clang, ASan + UBSan, HWYSHA_BUILD_FUZZERS=ON
cmake --build --preset fuzz --target hwysha_fuzz hwysha_api_fuzz
mkdir -p corpus api_corpus
build/fuzz/bin/hwysha_fuzz corpus -max_total_time=300 -max_len=16384
build/fuzz/bin/hwysha_api_fuzz api_corpus -max_total_time=300 -max_len=4096
build/fuzz/bin/hwysha_fuzz crash-<hash>     # replay a failing input
```

In CI (`.github/workflows/fuzz.yml`) both run on x86-64 and ARM64: for
60 seconds on every push and pull request, for an hour every week. Each
fuzzer's corpus is kept in the Actions cache between runs; a failing input
is uploaded as artifact `fuzz-crash-<fuzzer>-<arch>` (`hash` or `api`).

To check that the differential fuzzer finds real bugs, a bug was planted in
one Highway target of the SHA-256 kernel (wrong result for calls with three
blocks, SSE2 only); it was reported within seconds.
