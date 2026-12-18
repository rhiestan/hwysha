# API reference

Include `hwysha/hwysha.h` for everything, or `hwysha/sha2.h`,
`hwysha/sha3.h`, `hwysha/sp800_185.h` or `hwysha/hmac.h` for one family. All names are in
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

## HMAC and HKDF (`hwysha/hmac.h`)

Header-only templates over any fixed-size hasher above, so they run on the
same kernels. For SHA-3, the HMAC block size is the rate.

### HMAC

```cpp
template <class Hasher>
class Hmac {
 public:
  static constexpr size_t kTagSize;      // Hasher::kDigestSize
  static constexpr size_t kBlockSize;    // Hasher::kBlockSize
  static constexpr size_t kMinTagSize;   // 4: shortest tag Verify() accepts
  using Tag = std::array<uint8_t, kTagSize>;

  Hmac(const void* key, size_t key_size);
  explicit Hmac(std::string_view key);

  Hmac& Update(const void* data, size_t size);
  Hmac& Update(std::string_view bytes);
  void  Final(uint8_t* out);                         // kTagSize bytes; then Reset()
  Tag   Final();
  bool  Verify(const uint8_t* tag, size_t tag_size); // constant time; then Reset()
  bool  Verify(const Tag& tag);
  void  Reset();                                     // same key, new message

  static Tag Mac(const void* key, size_t key_size, const void* data, size_t size);
  static Tag Mac(std::string_view key, std::string_view data);
};
using HmacSha256 = Hmac<Sha256>;   // also HmacSha224, HmacSha384, HmacSha512,
                                   // HmacSha512_224, HmacSha512_256,
                                   // HmacSha3_224 ... HmacSha3_512
```

```cpp
hwysha::HmacSha256 mac(key, key_len);
mac.Update(header, header_len).Update(body, body_len);
hwysha::HmacSha256::Tag tag = mac.Final();

hwysha::HmacSha256 check(key, key_len);
check.Update(message, message_len);
bool ok = check.Verify(tag);
```

- Keys longer than the block size are hashed first; shorter keys are
  padded with zeros (FIPS 198-1). The key should have at least as many bits
  as the security strength wanted.
- The object keeps the hash states after the padded key, so `Final()`,
  `Verify()` and `Reset()` do not process the key again; copies carry the
  key, and the destructor wipes it. For the same reason an `Hmac` object
  keeps the kernels that were active when it was constructed.
- `Verify(tag, tag_size)` checks a tag truncated to `tag_size` bytes, which
  must be between 4 and `kTagSize`; other sizes return false. Take the size
  from the protocol, never from the message, or a forger picks the shortest.

### HKDF

```cpp
template <class Hasher>
class Hkdf {   // static functions only
 public:
  static constexpr size_t kHashSize;        // HashLen
  static constexpr size_t kMaxOutputSize;   // 255 * HashLen
  using Prk = std::array<uint8_t, kHashSize>;
  using Mac = Hmac<Hasher>;

  static Prk  Extract(const void* salt, size_t salt_size,
                      const void* ikm, size_t ikm_size);
  static Prk  Extract(std::string_view salt, std::string_view ikm);
  static bool Expand(const void* prk, size_t prk_size,
                     const void* info, size_t info_size,
                     uint8_t* out, size_t out_size);
  static bool Expand(const Prk& prk, std::string_view info,
                     uint8_t* out, size_t out_size);
  static bool DeriveKey(const void* salt, size_t salt_size,
                        const void* ikm, size_t ikm_size,
                        const void* info, size_t info_size,
                        uint8_t* out, size_t out_size);   // Extract + Expand
  static bool DeriveKey(std::string_view salt, std::string_view ikm,
                        std::string_view info, uint8_t* out, size_t out_size);
};
using HkdfSha256 = Hkdf<Sha256>;   // and the same set as for HMAC
```

```cpp
auto prk = hwysha::HkdfSha256::Extract(salt, shared_secret);
hwysha::HkdfSha256::Expand(prk, "client key", client_key, 32);
hwysha::HkdfSha256::Expand(prk, "server key", server_key, 32);
```

`Expand()` and `DeriveKey()` return false, and write nothing, for more than
`kMaxOutputSize` bytes. An empty salt is equivalent to `kHashSize` zero
bytes, as RFC 5869 specifies.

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
