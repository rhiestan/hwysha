# Testing

The test suite uses [doctest](https://github.com/doctest/doctest)
(`third_party/doctest/doctest.h`, MIT license) and consists of:

| File | What it checks |
|------|----------------|
| `tests/nist_sha2_test.cc` | SHA-224/256/384/512/512-224/512-256 against NIST CAVP |
| `tests/nist_sha3_test.cc` | SHA3-224/256/384/512 and SHAKE128/256 against NIST CAVP |
| `tests/api_test.cc` | streaming, reuse, copies, incremental squeeze, runtime info |
| `tests/kernel_test.cc` | kernel registry; every kernel against the scalar reference |
| `tests/package/` | an installed package can be found and used with CMake |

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

## Testing every kernel

All NIST tests run once **per kernel the CPU supports**, not only with the
fastest one: `ForEachKernel()` (`tests/kernel_util.h`) selects each
implementation in turn with `hwysha::SelectKernel()` and restores the
automatic choice afterwards. On a CPU with SHA-NI, SHA-256 is therefore
validated with the SHA-NI, the Highway and the scalar kernel.

`tests/kernel_test.cc` adds differential tests: each kernel must produce
the same digests as the scalar reference for every message length from 0 to
about ten blocks, with input pointers at 16 different alignments, and for a
1 MiB message (many blocks per kernel call).

The test binary starts by listing the kernels it will test, so each CI log
shows what was covered on that runner.

Kernels for instructions that no hosted runner has, currently the x86
SHA512 extension, are tested by running the whole suite under the Intel
Software Development Emulator (SDE) in CI; see [ci.md](ci.md). Locally,
with SDE installed: `sde64 -arl -- build/bin/hwysha_tests`.
