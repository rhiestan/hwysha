// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// Differential fuzzer for all hash functions, kernels and Highway targets.
//
// The fuzzer input chooses an algorithm, a kernel, a Highway target, how the
// message is split into Update() calls, where the hasher is copied, how
// SHAKE output is squeezed, and the message itself; for cSHAKE, KMAC,
// TupleHash, HMAC and HKDF also the customization string, function name,
// key and output mode (HKDF: salt and info). The result must equal
//   1. the one-shot hash computed with the scalar reference kernel,
//   2. for KMAC and TupleHash, a reference built here from the public cSHAKE
//      and the encodings of SP 800-185, written independently of the
//      library's; for HMAC and HKDF one built from the public hashers and
//      the formulas of RFC 2104 and RFC 5869, and
//   3. if built with OpenSSL (HWYSHA_FUZZ_WITH_OPENSSL), OpenSSL's result,
//      an independent implementation (KMAC needs OpenSSL 3).
// Any difference aborts with a description, which libFuzzer reports as a
// crash. Built with AddressSanitizer and UBSan, so out-of-bounds accesses in
// the buffering and padding code are found as well.
//
// Build and run (Clang): see docs/testing.md.

#include <fuzzer/FuzzedDataProvider.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "hwy/targets.h"
#include "hwysha/hwysha.h"

#if HWYSHA_FUZZ_WITH_OPENSSL
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/opensslv.h>
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/core_names.h>
#define HWYSHA_FUZZ_OPENSSL_KMAC 1
#endif
#endif

namespace {

using Bytes = std::vector<uint8_t>;

// ---------------------------------------------------------------- the plan

// Everything the input decides apart from the algorithm and the message.
struct Plan {
  std::vector<size_t> chunks;    // sizes of the Update() calls; rest at end
  size_t copy_after = 0;         // continue with a copy after this many chunks
  std::vector<size_t> squeezes;  // SHAKE: sizes of the Squeeze() calls
  size_t offset = 0;             // misalignment of the message in memory
  // cSHAKE, KMAC, TupleHash, HMAC and HKDF only:
  bool xof = false;    // KMACXOF / TupleHashXOF instead of a fixed length
  std::string custom;  // customization string S; HKDF salt
  std::string name;    // cSHAKE function name N; HKDF info
  std::string key;     // KMAC and HMAC key
};

Plan ReadPlan(FuzzedDataProvider& in) {
  Plan plan;
  const size_t num_chunks = in.ConsumeIntegralInRange<size_t>(0, 16);
  for (size_t i = 0; i < num_chunks; ++i) {
    // Mostly small chunks, around block boundaries; sometimes large ones.
    plan.chunks.push_back(in.ConsumeBool()
                              ? in.ConsumeIntegralInRange<size_t>(0, 200)
                              : in.ConsumeIntegralInRange<size_t>(0, 5000));
  }
  plan.copy_after = in.ConsumeIntegralInRange<size_t>(0, num_chunks);
  const size_t num_squeezes = in.ConsumeIntegralInRange<size_t>(1, 8);
  for (size_t i = 0; i < num_squeezes; ++i) {
    plan.squeezes.push_back(in.ConsumeIntegralInRange<size_t>(0, 400));
  }
  plan.offset = in.ConsumeIntegralInRange<size_t>(0, 15);
  return plan;
}

// Feeds `msg` to a copy of `fresh` in the planned chunks. After chunk
// `copy_after`, continues with a copy of the hasher (the original is reset,
// and destroyed later, which wipes it), so copies must carry the complete
// state.
template <class Hasher>
Hasher AbsorbPlanned(const Hasher& fresh, const Plan& plan, const uint8_t* msg,
                     size_t size) {
  Hasher hasher = fresh;
  size_t pos = 0;
  for (size_t i = 0; i <= plan.chunks.size(); ++i) {
    if (i == plan.copy_after) {
      Hasher copy = hasher;
      hasher.Reset();  // must not affect the copy
      hasher = copy;
    }
    if (i == plan.chunks.size()) break;
    const size_t n = plan.chunks[i] < size - pos ? plan.chunks[i] : size - pos;
    hasher.Update(n == 0 ? nullptr : msg + pos, n);
    pos += n;
  }
  hasher.Update(msg + pos, size - pos);
  return hasher;
}

// Reads the planned Squeeze() calls.
template <class Xof>
Bytes SqueezePlanned(Xof& xof, const Plan& plan) {
  size_t total = 0;
  for (size_t n : plan.squeezes) total += n;
  Bytes out(total);
  size_t pos = 0;
  for (size_t n : plan.squeezes) {
    xof.Squeeze(n == 0 ? nullptr : out.data() + pos, n);
    pos += n;
  }
  return out;
}

size_t TotalSqueezed(const Plan& plan) {
  size_t total = 0;
  for (size_t n : plan.squeezes) total += n;
  return total;
}

// ---------------------------------------------------------------- checks

[[noreturn]] void Fail(const char* algorithm, const char* what,
                       const Bytes& expected, const Bytes& actual) {
  std::fprintf(stderr, "hwysha_fuzz: %s: %s\n", algorithm, what);
  std::fprintf(stderr, "  kernels: SHA-256 %s, SHA-512 %s, Keccak %s\n",
               hwysha::KernelName(hwysha::Kernel::kSha256),
               hwysha::KernelName(hwysha::Kernel::kSha512),
               hwysha::KernelName(hwysha::Kernel::kKeccak));
  std::fprintf(stderr, "  Highway target: %s\n",
               hwysha::HighwayTargets().c_str());
  std::fprintf(stderr, "  expected (%zu bytes):", expected.size());
  for (uint8_t b : expected) std::fprintf(stderr, " %02x", b);
  std::fprintf(stderr, "\n  actual   (%zu bytes):", actual.size());
  for (uint8_t b : actual) std::fprintf(stderr, " %02x", b);
  std::fprintf(stderr, "\n");
  std::abort();
}

void Expect(const char* algorithm, const char* what, const Bytes& expected,
            const Bytes& actual) {
  if (expected != actual) Fail(algorithm, what, expected, actual);
}

#if HWYSHA_FUZZ_WITH_OPENSSL
Bytes OpenSslHash(const EVP_MD* md, const uint8_t* msg, size_t size,
                  size_t out_size) {
  Bytes out(out_size);
  EVP_MD_CTX* ctx = EVP_MD_CTX_new();
  bool ok = ctx != nullptr && EVP_DigestInit_ex(ctx, md, nullptr) == 1 &&
            EVP_DigestUpdate(ctx, msg, size) == 1;
  if (ok && (EVP_MD_flags(md) & EVP_MD_FLAG_XOF) != 0) {
    ok = EVP_DigestFinalXOF(ctx, out.data(), out_size) == 1;
  } else if (ok) {
    ok = EVP_DigestFinal_ex(ctx, out.data(), nullptr) == 1;
  }
  EVP_MD_CTX_free(ctx);
  if (!ok) {
    std::fprintf(stderr, "hwysha_fuzz: OpenSSL failed\n");
    std::abort();
  }
  return out;
}
#endif

// ---------------------------------------------------------------- algorithms

// The kernel family of each algorithm, and the selected kernel's name.
struct Selection {
  hwysha::Kernel family;
  std::string kernel;
};

// Runs `compute` once with the scalar kernel (the reference) and returns
// its result; the caller then computes with the selected kernel.
template <class Fn>
Bytes WithScalar(hwysha::Kernel family, const std::string& kernel,
                 const Fn& compute) {
  hwysha::SelectKernel(family, "scalar");
  Bytes reference = compute();
  hwysha::SelectKernel(family, kernel.c_str());
  return reference;
}

template <class Hasher>
void CheckFixed(const char* name, const void* (*openssl_md)(),
                const Selection& sel, const Plan& plan, const uint8_t* msg,
                size_t size) {
  (void)openssl_md;
  auto to_bytes = [](const typename Hasher::Digest& d) {
    return Bytes(d.begin(), d.end());
  };
  const Bytes expected = WithScalar(sel.family, sel.kernel, [&] {
    return to_bytes(Hasher::Hash(msg, size));
  });

  // Streaming in the planned chunks, with a copy along the way.
  Hasher hasher = AbsorbPlanned(Hasher(), plan, msg, size);
  Expect(name, "streaming", expected, to_bytes(hasher.Final()));
  // Final() reset the hasher: it is ready for the next message.
  Expect(name, "reuse after Final()", expected,
         to_bytes(hasher.Update(msg, size).Final()));
  Expect(name, "one-shot", expected, to_bytes(Hasher::Hash(msg, size)));

#if HWYSHA_FUZZ_WITH_OPENSSL
  const EVP_MD* md = static_cast<const EVP_MD*>(openssl_md());
  Expect(name, "OpenSSL", OpenSslHash(md, msg, size, Hasher::kDigestSize),
         expected);
#endif
}

template <class Xof>
void CheckShake(const char* name, const void* (*openssl_md)(),
                const Selection& sel, const Plan& plan, const uint8_t* msg,
                size_t size) {
  (void)openssl_md;
  size_t total = 0;
  for (size_t n : plan.squeezes) total += n;

  const Bytes expected = WithScalar(sel.family, sel.kernel, [&] {
    Bytes out(total);
    Xof::Hash(msg, size, out.data(), out.size());
    return out;
  });

  // Streaming input, then the output in the planned pieces.
  Xof xof = AbsorbPlanned(Xof(), plan, msg, size);
  Expect(name, "streaming", expected, SqueezePlanned(xof, plan));

#if HWYSHA_FUZZ_WITH_OPENSSL
  const EVP_MD* md = static_cast<const EVP_MD*>(openssl_md());
  Expect(name, "OpenSSL", OpenSslHash(md, msg, size, total), expected);
#endif
}

// ---------------------------------------------------------------- SP 800-185

// The encodings of SP 800-185, 2.3, written independently of
// src/sp800_185.cc: straight from the definitions, with byte vectors.
Bytes LeftEncode(uint64_t x) {
  Bytes b;
  do {
    b.insert(b.begin(), static_cast<uint8_t>(x));
    x >>= 8;
  } while (x != 0);
  b.insert(b.begin(), static_cast<uint8_t>(b.size()));
  return b;
}
Bytes RightEncode(uint64_t x) {
  Bytes b = LeftEncode(x);
  b.push_back(b[0]);
  b.erase(b.begin());
  return b;
}
Bytes EncodeString(const uint8_t* data, size_t size) {
  Bytes b = LeftEncode(uint64_t{size} * 8);
  b.insert(b.end(), data, data + size);
  return b;
}
Bytes Bytepad(const Bytes& x, size_t w) {
  Bytes b = LeftEncode(w);
  b.insert(b.end(), x.begin(), x.end());
  while (b.size() % w != 0) b.push_back(0);
  return b;
}
const uint8_t* Data(const std::string& s) {
  return reinterpret_cast<const uint8_t*>(s.data());
}

// KMAC (4.3) and TupleHash (5.3) as cSHAKE of the encoded input.
template <size_t kBits>
Bytes ReferenceKmac(const Plan& plan, const uint8_t* msg, size_t size,
                    size_t out_size) {
  hwysha::CShake<kBits> c(plan.custom, "KMAC");
  const Bytes key = Bytepad(EncodeString(Data(plan.key), plan.key.size()),
                            hwysha::CShake<kBits>::kBlockSize);
  c.Update(key.data(), key.size());
  c.Update(msg, size);
  const Bytes l = RightEncode(plan.xof ? 0 : uint64_t{out_size} * 8);
  c.Update(l.data(), l.size());
  Bytes out(out_size);
  c.Squeeze(out.data(), out.size());
  return out;
}
template <size_t kBits>
Bytes ReferenceTupleHash(const Plan& plan, const std::vector<Bytes>& elements,
                         size_t out_size) {
  hwysha::CShake<kBits> c(plan.custom, "TupleHash");
  for (const Bytes& e : elements) {
    const Bytes encoded = EncodeString(e.data(), e.size());
    c.Update(encoded.data(), encoded.size());
  }
  const Bytes l = RightEncode(plan.xof ? 0 : uint64_t{out_size} * 8);
  c.Update(l.data(), l.size());
  Bytes out(out_size);
  c.Squeeze(out.data(), out.size());
  return out;
}

#if HWYSHA_FUZZ_OPENSSL_KMAC
// OpenSSL 3 accepts keys of 4 to 512 bytes and S of at most 512 bytes.
bool OpenSslKmacAccepts(const Plan& plan, size_t out_size) {
  return plan.key.size() >= 4 && plan.key.size() <= 512 &&
         plan.custom.size() <= 512 && out_size != 0;
}

Bytes OpenSslKmac(size_t bits, const Plan& plan, const uint8_t* msg,
                  size_t size, size_t out_size) {
  static EVP_MAC* const kmac128 = EVP_MAC_fetch(nullptr, "KMAC-128", nullptr);
  static EVP_MAC* const kmac256 = EVP_MAC_fetch(nullptr, "KMAC-256", nullptr);
  EVP_MAC_CTX* ctx = EVP_MAC_CTX_new(bits == 128 ? kmac128 : kmac256);
  int xof = plan.xof ? 1 : 0;
  size_t out_len = out_size;
  std::string custom = plan.custom;
  const OSSL_PARAM params[] = {
      OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_CUSTOM, &custom[0],
                                        custom.size()),
      OSSL_PARAM_construct_int(OSSL_MAC_PARAM_XOF, &xof),
      OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &out_len),
      OSSL_PARAM_construct_end()};
  Bytes out(out_size);
  size_t written = 0;
  const bool ok =
      ctx != nullptr &&
      EVP_MAC_init(ctx, Data(plan.key), plan.key.size(), params) == 1 &&
      EVP_MAC_update(ctx, msg, size) == 1 &&
      EVP_MAC_final(ctx, out.data(), &written, out.size()) == 1 &&
      written == out_size;
  EVP_MAC_CTX_free(ctx);
  if (!ok) {
    std::fprintf(stderr, "hwysha_fuzz: OpenSSL KMAC failed\n");
    std::abort();
  }
  return out;
}
#endif

template <size_t kBits>
void CheckCShake(const char* name, const void* (*)(), const Selection& sel,
                 const Plan& plan, const uint8_t* msg, size_t size) {
  const Bytes expected = WithScalar(sel.family, sel.kernel, [&] {
    Bytes out(TotalSqueezed(plan));
    hwysha::CShake<kBits>::Hash(msg, size, out.data(), out.size(),
                                plan.custom, plan.name);
    return out;
  });
  hwysha::CShake<kBits> xof = AbsorbPlanned(
      hwysha::CShake<kBits>(plan.custom, plan.name), plan, msg, size);
  Expect(name, "streaming", expected, SqueezePlanned(xof, plan));

  if (plan.custom.empty() && plan.name.empty()) {  // then it is SHAKE
    Bytes shake(expected.size());
    hwysha::Shake<kBits>::Hash(msg, size, shake.data(), shake.size());
    Expect(name, "SHAKE (empty N and S)", shake, expected);
  }
}

template <size_t kBits>
void CheckKmac(const char* name, const void* (*)(), const Selection& sel,
               const Plan& plan, const uint8_t* msg, size_t size) {
  using Kmac = hwysha::Kmac<kBits>;
  const size_t out_size = TotalSqueezed(plan);
  const Kmac fresh(plan.key, plan.custom);
  const Bytes expected = WithScalar(sel.family, sel.kernel, [&] {
    Bytes out(out_size);
    if (plan.xof) {
      Kmac mac(plan.key, plan.custom);  // not a copy: uses the scalar kernel
      mac.Update(msg, size);
      mac.Squeeze(out.data(), out.size());
    } else {
      Kmac::Mac(plan.key.data(), plan.key.size(), msg, size, out.data(),
                out.size(), plan.custom);
    }
    return out;
  });

  Kmac mac = AbsorbPlanned(fresh, plan, msg, size);
  if (plan.xof) {
    Expect(name, "streaming KMACXOF", expected, SqueezePlanned(mac, plan));
  } else {
    Bytes out(out_size);
    mac.Final(out.data(), out.size());
    Expect(name, "streaming", expected, out);
    // Final() returned to the keyed state.
    mac.Update(msg, size);
    const bool ok = mac.Verify(expected.data(), expected.size());
    if (ok != (out_size >= 4)) {
      Fail(name, "Verify() (1: accepted)",
           Bytes{static_cast<uint8_t>(out_size >= 4)},
           Bytes{static_cast<uint8_t>(ok)});
    }
  }
  Expect(name, "SP 800-185 reference", ReferenceKmac<kBits>(plan, msg, size,
                                                            out_size),
         expected);
#if HWYSHA_FUZZ_OPENSSL_KMAC
  if (OpenSslKmacAccepts(plan, out_size)) {
    Expect(name, "OpenSSL", OpenSslKmac(kBits, plan, msg, size, out_size),
           expected);
  }
#endif
}

template <size_t kBits>
void CheckTupleHash(const char* name, const void* (*)(), const Selection& sel,
                    const Plan& plan, const uint8_t* msg, size_t size) {
  using TupleHash = hwysha::TupleHash<kBits>;
  // The planned chunks are the elements, the rest of the message the last.
  std::vector<Bytes> elements;
  size_t pos = 0;
  for (size_t chunk : plan.chunks) {
    const size_t n = chunk < size - pos ? chunk : size - pos;
    elements.emplace_back(msg + pos, msg + pos + n);
    pos += n;
  }
  elements.emplace_back(msg + pos, msg + size);

  const size_t out_size = TotalSqueezed(plan);
  auto finish = [&](TupleHash& h) {
    if (plan.xof) return SqueezePlanned(h, plan);
    Bytes out(out_size);
    h.Final(out.data(), out.size());
    return out;
  };
  const Bytes expected = WithScalar(sel.family, sel.kernel, [&] {
    TupleHash h(plan.custom);
    for (const Bytes& e : elements) h.Add(e.data(), e.size());
    return finish(h);
  });

  // With a copy after element `copy_after`.
  TupleHash h(plan.custom);
  for (size_t i = 0; i < elements.size(); ++i) {
    if (i == plan.copy_after) {
      TupleHash copy = h;
      h.Reset();
      h = copy;
    }
    h.Add(elements[i].empty() ? nullptr : elements[i].data(),
          elements[i].size());
  }
  Expect(name, "streaming", expected, finish(h));
  Expect(name, "SP 800-185 reference",
         ReferenceTupleHash<kBits>(plan, elements, out_size), expected);
}

// ---------------------------------------------------------------- HMAC, HKDF

// HMAC as RFC 2104 defines it, from the public hasher.
template <class Hasher>
Bytes ReferenceHmac(const std::string& key, const uint8_t* msg, size_t size) {
  Bytes k0(Data(key), Data(key) + key.size());
  if (k0.size() > Hasher::kBlockSize) {
    const auto d = Hasher::Hash(k0.data(), k0.size());
    k0.assign(d.begin(), d.end());
  }
  k0.resize(Hasher::kBlockSize, 0);
  Bytes ipad = k0, opad = k0;
  for (uint8_t& b : ipad) b ^= 0x36;
  for (uint8_t& b : opad) b ^= 0x5c;
  Hasher inner;
  inner.Update(ipad.data(), ipad.size()).Update(msg, size);
  const auto inner_hash = inner.Final();
  Hasher outer;
  outer.Update(opad.data(), opad.size())
      .Update(inner_hash.data(), inner_hash.size());
  const auto tag = outer.Final();
  return Bytes(tag.begin(), tag.end());
}

template <class Hasher>
void CheckHmac(const char* name, const void* (*openssl_md)(),
               const Selection& sel, const Plan& plan, const uint8_t* msg,
               size_t size) {
  (void)openssl_md;
  using Mac = hwysha::Hmac<Hasher>;
  auto to_bytes = [](const typename Mac::Tag& t) {
    return Bytes(t.begin(), t.end());
  };
  const Bytes expected = WithScalar(sel.family, sel.kernel, [&] {
    return to_bytes(Mac::Mac(plan.key.data(), plan.key.size(), msg, size));
  });

  Mac mac = AbsorbPlanned(Mac(plan.key), plan, msg, size);
  Expect(name, "streaming", expected, to_bytes(mac.Final()));
  // Final() returned to the keyed state.
  mac.Update(msg, size);
  if (!mac.Verify(expected.data(), expected.size())) {
    Fail(name, "Verify() rejected the right tag", expected, expected);
  }
  Expect(name, "RFC 2104 reference",
         ReferenceHmac<Hasher>(plan.key, msg, size), expected);

#if HWYSHA_FUZZ_WITH_OPENSSL
  Bytes theirs(Mac::kTagSize);
  unsigned int written = 0;
  if (HMAC(static_cast<const EVP_MD*>(openssl_md()), Data(plan.key),
           static_cast<int>(plan.key.size()), msg, size, theirs.data(),
           &written) == nullptr ||
      written != Mac::kTagSize) {
    std::fprintf(stderr, "hwysha_fuzz: OpenSSL HMAC failed\n");
    std::abort();
  }
  Expect(name, "OpenSSL", theirs, expected);
#endif
}

// HKDF as RFC 5869 defines it, from the public HMAC (checked above).
template <class Hasher>
Bytes ReferenceHkdf(const std::string& salt, const uint8_t* ikm,
                    size_t ikm_size, const std::string& info,
                    size_t out_size) {
  using Mac = hwysha::Hmac<Hasher>;
  const Bytes zeros(Mac::kTagSize, 0);
  const auto prk =
      salt.empty() ? Mac::Mac(zeros.data(), zeros.size(), ikm, ikm_size)
                   : Mac::Mac(salt.data(), salt.size(), ikm, ikm_size);
  Bytes okm, t;
  for (uint8_t i = 1; okm.size() < out_size; ++i) {
    Bytes input = t;
    input.insert(input.end(), info.begin(), info.end());
    input.push_back(i);
    const auto block =
        Mac::Mac(prk.data(), prk.size(), input.data(), input.size());
    t.assign(block.begin(), block.end());
    okm.insert(okm.end(), t.begin(), t.end());
  }
  okm.resize(out_size);
  return okm;
}

#if HWYSHA_FUZZ_WITH_OPENSSL
Bytes OpenSslHkdf(const EVP_MD* md, const Plan& plan, const uint8_t* ikm,
                  size_t ikm_size, size_t out_size) {
  Bytes out(out_size);
  size_t written = out_size;
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
  const bool ok =
      ctx != nullptr && EVP_PKEY_derive_init(ctx) == 1 &&
      EVP_PKEY_CTX_set_hkdf_md(ctx, md) == 1 &&
      EVP_PKEY_CTX_set1_hkdf_salt(
          ctx, Data(plan.custom), static_cast<int>(plan.custom.size())) == 1 &&
      EVP_PKEY_CTX_set1_hkdf_key(ctx, ikm, static_cast<int>(ikm_size)) == 1 &&
      EVP_PKEY_CTX_add1_hkdf_info(ctx, Data(plan.name),
                                  static_cast<int>(plan.name.size())) == 1 &&
      EVP_PKEY_derive(ctx, out.data(), &written) == 1 && written == out_size;
  EVP_PKEY_CTX_free(ctx);
  if (!ok) {
    std::fprintf(stderr, "hwysha_fuzz: OpenSSL HKDF failed\n");
    std::abort();
  }
  return out;
}
#endif

template <class Hasher>
void CheckHkdf(const char* name, const void* (*openssl_md)(),
               const Selection& sel, const Plan& plan, const uint8_t* msg,
               size_t size) {
  (void)openssl_md;
  using Kdf = hwysha::Hkdf<Hasher>;
  const size_t out_size = TotalSqueezed(plan);  // at most 3200 bytes
  const Bytes expected = WithScalar(sel.family, sel.kernel, [&] {
    Bytes out(out_size);
    if (!Kdf::DeriveKey(plan.custom, std::string_view(
                            reinterpret_cast<const char*>(msg), size),
                        plan.name, out.data(), out.size())) {
      Fail(name, "DeriveKey() refused a valid length", Bytes(), Bytes());
    }
    return out;
  });

  // Extract, then Expand in two calls of different lengths: the shorter
  // output must be a prefix of the longer.
  const auto prk = Kdf::Extract(Data(plan.custom), plan.custom.size(), msg,
                                size);
  Bytes okm(out_size);
  const size_t part = plan.squeezes[0] < out_size ? plan.squeezes[0] : out_size;
  Bytes prefix(part);
  if (!Kdf::Expand(prk.data(), prk.size(), Data(plan.name), plan.name.size(),
                   okm.data(), okm.size()) ||
      !Kdf::Expand(prk, plan.name, prefix.data(), prefix.size())) {
    Fail(name, "Expand() refused a valid length", Bytes(), Bytes());
  }
  Expect(name, "Extract() and Expand()", expected, okm);
  Expect(name, "shorter Expand()",
         Bytes(expected.begin(), expected.begin() + static_cast<ptrdiff_t>(part)),
         prefix);
  Expect(name, "RFC 5869 reference",
         ReferenceHkdf<Hasher>(plan.custom, msg, size, plan.name, out_size),
         expected);

#if HWYSHA_FUZZ_WITH_OPENSSL
  // OpenSSL refuses an empty key (IKM) and empty output.
  if (size != 0 && out_size != 0) {
    Expect(name, "OpenSSL",
           OpenSslHkdf(static_cast<const EVP_MD*>(openssl_md()), plan, msg,
                       size, out_size),
           expected);
  }
#endif
}

#if HWYSHA_FUZZ_WITH_OPENSSL
#define HWYSHA_MD(fn) [] { return static_cast<const void*>(fn()); }
#else
#define HWYSHA_MD(fn) nullptr
#endif

struct Algorithm {
  const char* name;
  hwysha::Kernel family;
  void (*check)(const char*, const void* (*)(), const Selection&,
                const Plan&, const uint8_t*, size_t);
  const void* (*openssl_md)();
  bool params = false;  // reads S, N, key and the output mode
};

const Algorithm kAlgorithms[] = {
    {"SHA-224", hwysha::Kernel::kSha256, &CheckFixed<hwysha::Sha224>,
     HWYSHA_MD(EVP_sha224)},
    {"SHA-256", hwysha::Kernel::kSha256, &CheckFixed<hwysha::Sha256>,
     HWYSHA_MD(EVP_sha256)},
    {"SHA-384", hwysha::Kernel::kSha512, &CheckFixed<hwysha::Sha384>,
     HWYSHA_MD(EVP_sha384)},
    {"SHA-512", hwysha::Kernel::kSha512, &CheckFixed<hwysha::Sha512>,
     HWYSHA_MD(EVP_sha512)},
    {"SHA-512/224", hwysha::Kernel::kSha512, &CheckFixed<hwysha::Sha512_224>,
     HWYSHA_MD(EVP_sha512_224)},
    {"SHA-512/256", hwysha::Kernel::kSha512, &CheckFixed<hwysha::Sha512_256>,
     HWYSHA_MD(EVP_sha512_256)},
    {"SHA3-224", hwysha::Kernel::kKeccak, &CheckFixed<hwysha::Sha3_224>,
     HWYSHA_MD(EVP_sha3_224)},
    {"SHA3-256", hwysha::Kernel::kKeccak, &CheckFixed<hwysha::Sha3_256>,
     HWYSHA_MD(EVP_sha3_256)},
    {"SHA3-384", hwysha::Kernel::kKeccak, &CheckFixed<hwysha::Sha3_384>,
     HWYSHA_MD(EVP_sha3_384)},
    {"SHA3-512", hwysha::Kernel::kKeccak, &CheckFixed<hwysha::Sha3_512>,
     HWYSHA_MD(EVP_sha3_512)},
    {"SHAKE128", hwysha::Kernel::kKeccak, &CheckShake<hwysha::Shake128>,
     HWYSHA_MD(EVP_shake128)},
    {"SHAKE256", hwysha::Kernel::kKeccak, &CheckShake<hwysha::Shake256>,
     HWYSHA_MD(EVP_shake256)},
    {"cSHAKE128", hwysha::Kernel::kKeccak, &CheckCShake<128>, nullptr, true},
    {"cSHAKE256", hwysha::Kernel::kKeccak, &CheckCShake<256>, nullptr, true},
    {"KMAC128", hwysha::Kernel::kKeccak, &CheckKmac<128>, nullptr, true},
    {"KMAC256", hwysha::Kernel::kKeccak, &CheckKmac<256>, nullptr, true},
    {"TupleHash128", hwysha::Kernel::kKeccak, &CheckTupleHash<128>, nullptr,
     true},
    {"TupleHash256", hwysha::Kernel::kKeccak, &CheckTupleHash<256>, nullptr,
     true},
#define HWYSHA_KEYED(prefix, check)                                          \
  {prefix "SHA-224", hwysha::Kernel::kSha256, &check<hwysha::Sha224>,        \
   HWYSHA_MD(EVP_sha224), true},                                             \
  {prefix "SHA-256", hwysha::Kernel::kSha256, &check<hwysha::Sha256>,        \
   HWYSHA_MD(EVP_sha256), true},                                             \
  {prefix "SHA-384", hwysha::Kernel::kSha512, &check<hwysha::Sha384>,        \
   HWYSHA_MD(EVP_sha384), true},                                             \
  {prefix "SHA-512", hwysha::Kernel::kSha512, &check<hwysha::Sha512>,        \
   HWYSHA_MD(EVP_sha512), true},                                             \
  {prefix "SHA-512/224", hwysha::Kernel::kSha512,                            \
   &check<hwysha::Sha512_224>, HWYSHA_MD(EVP_sha512_224), true},             \
  {prefix "SHA-512/256", hwysha::Kernel::kSha512,                            \
   &check<hwysha::Sha512_256>, HWYSHA_MD(EVP_sha512_256), true},             \
  {prefix "SHA3-224", hwysha::Kernel::kKeccak, &check<hwysha::Sha3_224>,     \
   HWYSHA_MD(EVP_sha3_224), true},                                           \
  {prefix "SHA3-256", hwysha::Kernel::kKeccak, &check<hwysha::Sha3_256>,     \
   HWYSHA_MD(EVP_sha3_256), true},                                           \
  {prefix "SHA3-384", hwysha::Kernel::kKeccak, &check<hwysha::Sha3_384>,     \
   HWYSHA_MD(EVP_sha3_384), true},                                           \
  {prefix "SHA3-512", hwysha::Kernel::kKeccak, &check<hwysha::Sha3_512>,     \
   HWYSHA_MD(EVP_sha3_512), true}
    HWYSHA_KEYED("HMAC-", CheckHmac),
    HWYSHA_KEYED("HKDF-", CheckHkdf),
#undef HWYSHA_KEYED
};
constexpr size_t kNumAlgorithms = sizeof(kAlgorithms) / sizeof(kAlgorithms[0]);

// The Highway targets this build contains and the CPU supports, determined
// before the fuzzer restricts them.
const std::vector<int64_t>& HighwayTargets() {
  static const std::vector<int64_t> targets = [] {
    std::vector<int64_t> list;
    for (int64_t bits = hwy::SupportedTargets() & HWY_TARGETS; bits != 0;
         bits &= bits - 1) {
      list.push_back(bits & -bits);
    }
    return list;
  }();
  return targets;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider in(data, size);
  const Algorithm& algo =
      kAlgorithms[in.ConsumeIntegralInRange<size_t>(0, kNumAlgorithms - 1)];

  const std::vector<std::string> kernels = hwysha::AvailableKernels(algo.family);
  const Selection sel{
      algo.family,
      kernels[in.ConsumeIntegralInRange<size_t>(0, kernels.size() - 1)]};
  const std::vector<int64_t>& targets = HighwayTargets();
  const int64_t target =
      targets[in.ConsumeIntegralInRange<size_t>(0, targets.size() - 1)];
  Plan plan = ReadPlan(in);
  if (algo.params) {
    // Lengths around OpenSSL's limits (512 bytes) and several blocks.
    plan.xof = in.ConsumeBool();
    plan.custom = in.ConsumeRandomLengthString(600);
    plan.name = in.ConsumeRandomLengthString(40);
    plan.key = in.ConsumeRandomLengthString(600);
  }

  // The message, copied to a fresh allocation at the planned misalignment,
  // so that ASan detects reads past its end.
  const std::vector<uint8_t> rest = in.ConsumeRemainingBytes<uint8_t>();
  uint8_t* buffer = new uint8_t[plan.offset + rest.size()];
  uint8_t* msg = buffer + plan.offset;
  if (!rest.empty()) std::memcpy(msg, rest.data(), rest.size());

  hwy::SetSupportedTargetsForTest(target);
  hwysha::SelectKernel(algo.family, sel.kernel.c_str());
  algo.check(algo.name, algo.openssl_md, sel, plan, msg, rest.size());
  hwysha::SelectKernel(algo.family, nullptr);
  hwy::SetSupportedTargetsForTest(0);

  delete[] buffer;
  return 0;
}
