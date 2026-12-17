# API reference

Include `hwysha/hwysha.h` for everything, or `hwysha/sha2.h`,
`hwysha/sha3.h` or `hwysha/sp800_185.h` for one family. All names are in
namespace `hwysha`.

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

## cSHAKE, KMAC and TupleHash (`hwysha/sp800_185.h`)

The SHA-3 derived functions of NIST SP 800-185, with 128 or 256 bit
security. All take a *customization string* S, which separates uses: the
same input with a different S gives unrelated output. Strings are byte
strings (`std::string_view`), as in most implementations.

### cSHAKE

```cpp
template <size_t kSecurityBits>   // 128 or 256
class CShake {
 public:
  static constexpr size_t kBlockSize;   // rate: 168 (cSHAKE128), 136 (cSHAKE256)

  explicit CShake(std::string_view customization = {},
                  std::string_view function_name = {});
  void    Reset();                       // new message, same S and N
  CShake& Update(const void* data, size_t size);
  CShake& Update(std::string_view bytes);
  void    Squeeze(uint8_t* out, size_t size);   // may be called repeatedly

  static void Hash(const void* data, size_t size, uint8_t* out, size_t out_size,
                   std::string_view customization = {},
                   std::string_view function_name = {});
};
using CShake128 = CShake<128>;
using CShake256 = CShake<256>;
```

Used like `Shake`. The function name N is reserved for functions NIST
defines on top of cSHAKE; leave it empty. With empty S and N, cSHAKE is
SHAKE.

### KMAC

```cpp
template <size_t kSecurityBits>   // 128 or 256
class Kmac {
 public:
  Kmac(const void* key, size_t key_size, std::string_view customization = {});
  explicit Kmac(std::string_view key, std::string_view customization = {});
  void  Reset();                          // new message, same key and S
  Kmac& Update(const void* data, size_t size);
  Kmac& Update(std::string_view bytes);

  void  Final(uint8_t* out, size_t size); // KMAC, L = 8 * size; then Reset()
  template <size_t kOutBytes>
  std::array<uint8_t, kOutBytes> Final();
  bool  Verify(const uint8_t* tag, size_t tag_size);  // constant time; then Reset()
  void  Squeeze(uint8_t* out, size_t size);           // KMACXOF

  static void Mac(const void* key, size_t key_size, const void* data, size_t size,
                  uint8_t* out, size_t out_size, std::string_view customization = {});
};
using Kmac128 = Kmac<128>;
using Kmac256 = Kmac<256>;
```

```cpp
hwysha::Kmac256 mac(key, key_len, "my protocol v1");
mac.Update(message, message_len);
auto tag = mac.Final<32>();                 // 32-byte tag

hwysha::Kmac256 check(key, key_len, "my protocol v1");
check.Update(message, message_len);
if (!check.Verify(received_tag, received_tag_len)) { /* reject */ }
```

- `Final(out, size)` is KMAC with output length L = 8 · `size` bits. L is
  part of the input, so a 64-byte tag does not start with the 32-byte tag.
- `Squeeze()` is KMACXOF: output of any length, read incrementally, where
  shorter output is a prefix of longer output. It is unrelated to the
  output of `Final()`. Do not mix the two for one message.
- `Verify()` compares in constant time and returns false for tags shorter
  than 4 bytes (SP 800-185, 8.4.2, forbids MACs under 32 bits). Prefer it
  to comparing the output of `Final()` with `memcmp`.
- The key should be at least 16 bytes for KMAC128 and 32 bytes for
  KMAC256. The object keeps the absorbed key, so `Final()`, `Verify()` and
  `Reset()` do not process it again; the destructor wipes it.

### TupleHash

```cpp
template <size_t kSecurityBits>   // 128 or 256
class TupleHash {
 public:
  explicit TupleHash(std::string_view customization = {});
  void       Reset();                          // new, empty tuple
  TupleHash& Add(const void* data, size_t size);   // one complete element
  TupleHash& Add(std::string_view element);

  void Final(uint8_t* out, size_t size);       // TupleHash, L = 8 * size; then Reset()
  template <size_t kOutBytes>
  std::array<uint8_t, kOutBytes> Final();
  void Squeeze(uint8_t* out, size_t size);     // TupleHashXOF

  static void Hash(std::initializer_list<std::string_view> elements,
                   uint8_t* out, size_t out_size,
                   std::string_view customization = {});
};
using TupleHash128 = TupleHash<128>;
using TupleHash256 = TupleHash<256>;
```

TupleHash hashes a sequence of strings so that the boundaries count:
`("ab", "c")`, `("a", "bc")` and `("abc")` give three unrelated results.
Use it instead of hashing a concatenation, e.g. for protocol transcripts
or for several fields of a record. Each `Add()` call is one element;
`Final()` and `Squeeze()` work as for KMAC.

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
