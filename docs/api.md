# API reference

Include `hwysha/hwysha.h` for everything, or `hwysha/sha2.h` /
`hwysha/sha3.h` for one family. All names are in namespace `hwysha`.

## Fixed-size hash functions

| Type | Digest bytes | Block bytes |
|------|--------------|-------------|
| `Sha224` | 28 | 64 |
| `Sha256` | 32 | 64 |
| `Sha384` | 48 | 128 |
| `Sha512` | 64 | 128 |
| `Sha512_224` | 28 | 128 |
| `Sha512_256` | 32 | 128 |
| `Sha3_224` | 28 | 144 |
| `Sha3_256` | 32 | 136 |
| `Sha3_384` | 48 | 104 |
| `Sha3_512` | 64 | 72 |

All of them are instances of `FixedHasher<Engine, kDigestBytes>` and have
the same interface:

```cpp
class Sha256 {
 public:
  static constexpr size_t kDigestSize;   // 32
  static constexpr size_t kBlockSize;    // 64
  using Digest = std::array<uint8_t, kDigestSize>;

  Sha256();                                         // ready for a message
  void    Reset();                                  // discard input
  Sha256& Update(const void* data, size_t size);    // absorb bytes
  Sha256& Update(std::string_view bytes);
  void    Final(uint8_t* out);                      // write kDigestSize bytes, then Reset()
  Digest  Final();                                  // return digest, then Reset()

  static Digest Hash(const void* data, size_t size);  // one-shot
  static Digest Hash(std::string_view bytes);
};
```

Notes:

- `Update()` returns `*this`, so calls can be chained.
- `Update(nullptr, 0)` is valid.
- `Final()` resets the object, so it can be reused for the next message.
- Copying a hasher copies its state. This is a cheap way to hash several
  messages that share a prefix:

  ```cpp
  hwysha::Sha256 prefix;
  prefix.Update(common_header, header_len);
  hwysha::Sha256 a = prefix, b = prefix;
  a.Update(body_a, len_a);
  b.Update(body_b, len_b);
  ```

- The destructor overwrites the internal state, including buffered input.
- All functions are `noexcept` and never allocate.

## Extendable-output functions (SHAKE)

```cpp
template <size_t kSecurityBits>   // 128 or 256
class Shake {
 public:
  static constexpr size_t kBlockSize;   // rate: 168 (SHAKE128), 136 (SHAKE256)

  Shake();
  void   Reset();
  Shake& Update(const void* data, size_t size);
  Shake& Update(std::string_view bytes);
  void   Squeeze(uint8_t* out, size_t size);   // may be called repeatedly

  static void Hash(const void* data, size_t size, uint8_t* out, size_t out_size);
  template <size_t kOutBytes>
  static std::array<uint8_t, kOutBytes> Hash(std::string_view bytes);
};
using Shake128 = Shake<128>;
using Shake256 = Shake<256>;
```

`Squeeze()` continues the output stream: `Squeeze(a, 10)` followed by
`Squeeze(b, 20)` gives the same 30 bytes as one `Squeeze(ab, 30)`. Once
squeezing has started, call `Reset()` before calling `Update()` again (debug
builds assert this).

The security strength of SHAKE128 is min(128, 8·output bytes / 2) bits.
Request at least 32 bytes of output for 128-bit collision resistance.

## Runtime information (`hwysha/info.h`)

```cpp
enum class Kernel { kSha256, kSha512, kKeccak };

const char* KernelName(Kernel kernel);                      // e.g. "SHA-NI"
std::vector<std::string> AvailableKernels(Kernel kernel);   // e.g. {"SHA-NI", "scalar"}
bool SelectKernel(Kernel kernel, const char* name);         // nullptr = automatic

std::string HighwayTargets();            // e.g. "AVX2 SSE4 SSSE3 SSE2"
const char* Version();                   // e.g. "0.1.0"
```

The library always picks the fastest kernel the CPU supports, so most
programs never call `SelectKernel()`. It exists for tests and benchmarks:

```cpp
for (const std::string& name : hwysha::AvailableKernels(hwysha::Kernel::kSha256)) {
  hwysha::SelectKernel(hwysha::Kernel::kSha256, name.c_str());
  // ... measure hwysha::Sha256 ...
}
hwysha::SelectKernel(hwysha::Kernel::kSha256, nullptr);   // back to automatic
```

A hasher keeps the kernel that was active when its message started
(construction, `Reset()` or the previous `Final()`).

## Version (`hwysha/version.h`)

`HWYSHA_VERSION_MAJOR`, `HWYSHA_VERSION_MINOR`, `HWYSHA_VERSION_PATCH` and
`HWYSHA_VERSION_STRING` for compile-time checks.

## Thread safety

Different hasher objects may be used concurrently from different threads.
A single object must not be used from several threads at once without
external synchronization. Kernel selection on first use is thread-safe,
and `SelectKernel()` may be called while other threads are hashing; a
hasher keeps the kernel its message started with. `tests/thread_test.cc`
checks this under ThreadSanitizer.
