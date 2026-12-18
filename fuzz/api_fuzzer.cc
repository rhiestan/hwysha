// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// Stateful fuzzer for the public API.
//
// hash_fuzzer.cc checks one message hashed in one planned way. This fuzzer
// instead runs a sequence of API calls chosen by the input on a few hasher
// objects of one algorithm, the way a program might use them:
//   Update() (TupleHash: Add()) with input bytes or long generated runs,
//   Final() / Squeeze() / Verify(), Reset(), copy construction and copy
//   assignment (including to itself), replacing an object with a newly
//   constructed one, SelectKernel() and a different Highway target in the
//   middle of a message, and SelectKernel() with an arbitrary name from the
//   input.
// For cSHAKE, KMAC, TupleHash and HMAC each object is constructed with its
// own customization string, function name or key from the input, so copies
// between objects also copy these.
// Next to each object it keeps a model: its parameters, the bytes (or
// TupleHash elements) absorbed since the last reset, and for the XOFs how
// much output was read. Every output is compared with the result of the
// scalar kernel for the modelled message, computed by a new object. A
// difference, a wrong Verify() or SelectKernel() return value, aborts with
// a description, which libFuzzer reports as a crash. Built with ASan and
// UBSan, so memory errors in state handling and copying are found as well.
//
// Calls the API forbids are not made: no Update(), Add(), Final() or
// Verify() after Squeeze() without Reset() in between.
//
// Build and run (Clang): see docs/testing.md.

#include <fuzzer/FuzzedDataProvider.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "hwy/targets.h"
#include "hwysha/hwysha.h"

namespace {

using Bytes = std::vector<uint8_t>;

constexpr hwysha::Kernel kFamilies[] = {hwysha::Kernel::kSha256,
                                        hwysha::Kernel::kSha512,
                                        hwysha::Kernel::kKeccak};

// Number of hasher objects the operations work on.
constexpr size_t kSlots = 3;
// Limits that keep one input fast: operations per input, bytes absorbed by
// one object, bytes read from one XOF object, and the length of keys and
// customization strings (more than one block of 168 bytes).
constexpr size_t kMaxOps = 64;
constexpr size_t kMaxMessage = 256 * 1024;
constexpr size_t kMaxOutput = 16 * 1024;
constexpr size_t kMaxString = 300;

// ---------------------------------------------------------------- state

// The kernel chosen with SelectKernel() for each family, or empty for the
// automatic choice; and the Highway target (0: all). Needed to restore them
// after computing a reference with the scalar kernel.
struct Selection {
  std::string kernel[3];
  int64_t target = 0;
};

[[noreturn]] void Fail(const char* algorithm, const char* what,
                       const Bytes& expected, const Bytes& actual) {
  std::fprintf(stderr, "hwysha_api_fuzz: %s: %s\n", algorithm, what);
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

void Apply(const Selection& sel) {
  for (size_t f = 0; f < 3; ++f) {
    const std::string& name = sel.kernel[f];
    hwysha::SelectKernel(kFamilies[f], name.empty() ? nullptr : name.c_str());
  }
  hwy::SetSupportedTargetsForTest(sel.target);
}

// Runs `compute` with the scalar kernels and all Highway targets, then
// restores `sel`.
template <class Fn>
Bytes WithScalar(const Selection& sel, const Fn& compute) {
  for (hwysha::Kernel family : kFamilies) {
    hwysha::SelectKernel(family, "scalar");
  }
  hwy::SetSupportedTargetsForTest(0);
  Bytes result = compute();
  Apply(sel);
  return result;
}

// A copy of some bytes in a heap allocation of exactly their size, at the
// given misalignment, so that ASan detects reads past the end. Used for
// messages, keys, strings and tags passed to the library.
class Exact {
 public:
  Exact(const uint8_t* data, size_t size, size_t offset = 0)
      : buffer_(new uint8_t[offset + size]),
        data_(buffer_.get() + offset),
        size_(size) {
    if (size != 0) std::memcpy(data_, data, size);
  }
  explicit Exact(std::string_view s)
      : Exact(reinterpret_cast<const uint8_t*>(s.data()), s.size()) {}

  // Null for no bytes, as a caller without a buffer would pass.
  const uint8_t* data() const { return size_ == 0 ? nullptr : data_; }
  size_t size() const { return size_; }
  std::string_view view() const {
    return {reinterpret_cast<const char*>(data_), size_};
  }

 private:
  std::unique_ptr<uint8_t[]> buffer_;
  uint8_t* data_;
  size_t size_;
};

// Calls `write(out, size)` with an output buffer of exactly `size` bytes,
// so that ASan detects writes past the end, and returns what was written.
template <class Fn>
Bytes Produce(size_t size, const Fn& write) {
  const std::unique_ptr<uint8_t[]> out(new uint8_t[size]);
  write(size == 0 ? nullptr : out.get(), size);
  return Bytes(out.get(), out.get() + size);
}

// Squeezes up to `size` more bytes from `hasher`, which must equal the
// bytes from `squeezed` on of the output `reference(out, n)` writes with the
// scalar kernel.
template <class Hasher, class Reference>
void CheckSqueeze(const char* name, const Selection& sel, Hasher& hasher,
                  size_t& squeezed, size_t size, const Reference& reference) {
  size = std::min(size, kMaxOutput - squeezed);
  const Bytes all = WithScalar(sel, [&] {
    Bytes out(squeezed + size);
    reference(out.data(), out.size());
    return out;
  });
  const Bytes expected(all.begin() + static_cast<ptrdiff_t>(squeezed),
                       all.end());
  const Bytes actual = Produce(
      size, [&](uint8_t* out, size_t n) { hasher.Squeeze(out, n); });
  if (actual != expected) Fail(name, "Squeeze()", expected, actual);
  squeezed += size;
}

// ---------------------------------------------------------------- slots
//
// A slot is a hasher object with its model. Each slot type has
//   static Slot Create(in)       construct, with parameters from the input
//   bool CanAbsorb(size)         whether Update() of `size` bytes is allowed
//   void Update(data, size, offset)
//   void Reset()
//   void Output(name, sel, size, mode)
//                                produce output and check it; `mode` (0..3)
//                                chooses between the kinds of output

// A fixed-size hasher and the bytes it has absorbed since the last reset.
template <class Hasher>
struct FixedSlot {
  Hasher hasher;
  Bytes message;

  static FixedSlot Create(FuzzedDataProvider& /*in*/) { return FixedSlot(); }
  bool CanAbsorb(size_t size) const {
    return message.size() + size <= kMaxMessage;
  }
  void Update(const uint8_t* data, size_t size, size_t offset) {
    const Exact copy(data, size, offset);
    hasher.Update(copy.data(), size);
    message.insert(message.end(), data, data + size);
  }
  void Reset() {
    hasher.Reset();
    message.clear();
  }
  // Final() must return the scalar one-shot digest of the message, and
  // leave the hasher reset.
  void Output(const char* name, const Selection& sel, size_t /*size*/,
              uint8_t /*mode*/) {
    const Bytes expected = WithScalar(sel, [&] {
      const auto d = Hasher::Hash(message.data(), message.size());
      return Bytes(d.begin(), d.end());
    });
    const auto digest = hasher.Final();
    const Bytes actual(digest.begin(), digest.end());
    if (actual != expected) Fail(name, "Final()", expected, actual);
    message.clear();
  }
};

// A SHAKE object, the bytes it has absorbed, and how many it has output.
template <class Xof>
struct XofSlot {
  Xof hasher;
  Bytes message;
  size_t squeezed = 0;
  bool squeezing = false;

  static XofSlot Create(FuzzedDataProvider& /*in*/) { return XofSlot(); }
  bool CanAbsorb(size_t size) const {
    return !squeezing && message.size() + size <= kMaxMessage;
  }
  void Update(const uint8_t* data, size_t size, size_t offset) {
    const Exact copy(data, size, offset);
    hasher.Update(copy.data(), size);
    message.insert(message.end(), data, data + size);
  }
  void Reset() {
    hasher.Reset();
    message.clear();
    squeezed = 0;
    squeezing = false;
  }
  // Squeeze(size) must return the next `size` bytes of the scalar one-shot
  // output.
  void Output(const char* name, const Selection& sel, size_t size,
              uint8_t /*mode*/) {
    CheckSqueeze(name, sel, hasher, squeezed, size,
                 [&](uint8_t* out, size_t n) {
                   Xof::Hash(message.data(), message.size(), out, n);
                 });
    squeezing = true;
  }
};

// A cSHAKE object with its customization string S and function name N.
template <class Xof>
struct CShakeSlot {
  std::string custom;
  std::string function;
  Xof hasher;
  Bytes message;
  size_t squeezed = 0;
  bool squeezing = false;

  static CShakeSlot Create(FuzzedDataProvider& in) {
    std::string custom = in.ConsumeRandomLengthString(kMaxString);
    std::string function = in.ConsumeRandomLengthString(40);
    const Exact c(custom), f(function);
    Xof hasher(c.view(), f.view());
    return CShakeSlot{std::move(custom), std::move(function), hasher, Bytes(),
                      0, false};
  }
  bool CanAbsorb(size_t size) const {
    return !squeezing && message.size() + size <= kMaxMessage;
  }
  void Update(const uint8_t* data, size_t size, size_t offset) {
    const Exact copy(data, size, offset);
    hasher.Update(copy.data(), size);
    message.insert(message.end(), data, data + size);
  }
  void Reset() {
    hasher.Reset();
    message.clear();
    squeezed = 0;
    squeezing = false;
  }
  void Output(const char* name, const Selection& sel, size_t size,
              uint8_t /*mode*/) {
    CheckSqueeze(name, sel, hasher, squeezed, size,
                 [&](uint8_t* out, size_t n) {
                   Xof::Hash(message.data(), message.size(), out, n, custom,
                             function);
                 });
    squeezing = true;
  }
};

// A KMAC object with its key and customization string. Output modes:
// 0 Final(), 1 Squeeze() (KMACXOF), 2 Verify() with the right tag, 3
// Verify() with one bit of the tag flipped. After the first Squeeze(),
// every output is Squeeze() until Reset().
template <class KmacT>
struct KmacSlot {
  std::string key;
  std::string custom;
  KmacT hasher;
  Bytes message;
  size_t squeezed = 0;
  bool squeezing = false;

  static KmacSlot Create(FuzzedDataProvider& in) {
    std::string key = in.ConsumeRandomLengthString(kMaxString);
    std::string custom = in.ConsumeRandomLengthString(kMaxString);
    const bool from_view = in.ConsumeBool();  // which constructor
    const Exact k(key), c(custom);
    KmacT hasher = from_view ? KmacT(k.view(), c.view())
                             : KmacT(k.data(), k.size(), c.view());
    return KmacSlot{std::move(key), std::move(custom), hasher, Bytes(), 0,
                    false};
  }
  bool CanAbsorb(size_t size) const {
    return !squeezing && message.size() + size <= kMaxMessage;
  }
  void Update(const uint8_t* data, size_t size, size_t offset) {
    const Exact copy(data, size, offset);
    hasher.Update(copy.data(), size);
    message.insert(message.end(), data, data + size);
  }
  void Reset() {
    hasher.Reset();
    message.clear();
    squeezed = 0;
    squeezing = false;
  }
  void Output(const char* name, const Selection& sel, size_t size,
              uint8_t mode) {
    if (squeezing || mode == 1) {
      CheckSqueeze(name, sel, hasher, squeezed, size,
                   [&](uint8_t* out, size_t n) {
                     KmacT reference(key, custom);
                     reference.Update(message.data(), message.size());
                     reference.Squeeze(out, n);
                   });
      squeezing = true;
      return;
    }
    const Bytes expected = WithScalar(sel, [&] {
      Bytes out(size);
      KmacT::Mac(key.data(), key.size(), message.data(), message.size(),
                 out.data(), out.size(), custom);
      return out;
    });
    if (mode == 0) {
      // Final() must return the tag and leave the key in place.
      const Bytes actual = Produce(
          size, [&](uint8_t* out, size_t n) { hasher.Final(out, n); });
      if (actual != expected) Fail(name, "Final()", expected, actual);
    } else {
      // Verify() must accept exactly the right tags of at least 4 bytes.
      Bytes tag = expected;
      const bool corrupt = mode == 3 && size != 0;
      if (corrupt) tag[size / 2] ^= static_cast<uint8_t>(1u << (size % 8));
      const Exact copy(tag.data(), tag.size());
      const bool ok = hasher.Verify(copy.data(), size);
      const bool want = size >= 4 && !corrupt;
      if (ok != want) {
        Fail(name, "Verify() return value (1: true)",
             Bytes{static_cast<uint8_t>(want)}, Bytes{static_cast<uint8_t>(ok)});
      }
    }
    message.clear();
  }
};

// A TupleHash object with its customization string and the elements added
// since the last reset. Output modes: 1 Squeeze() (TupleHashXOF), others
// Final(). After the first Squeeze(), every output is Squeeze() until
// Reset().
template <class TupleHashT>
struct TupleHashSlot {
  std::string custom;
  TupleHashT hasher;
  std::vector<Bytes> elements;
  size_t absorbed = 0;  // total size of the elements
  size_t squeezed = 0;
  bool squeezing = false;

  static TupleHashSlot Create(FuzzedDataProvider& in) {
    std::string custom = in.ConsumeRandomLengthString(kMaxString);
    const Exact c(custom);
    TupleHashT hasher(c.view());
    return TupleHashSlot{std::move(custom), hasher, {}, 0, 0, false};
  }
  bool CanAbsorb(size_t size) const {
    return !squeezing && absorbed + size <= kMaxMessage;
  }
  // Adds one element.
  void Update(const uint8_t* data, size_t size, size_t offset) {
    const Exact copy(data, size, offset);
    hasher.Add(copy.data(), size);
    elements.emplace_back(data, data + size);
    absorbed += size;
  }
  void Reset() {
    hasher.Reset();
    elements.clear();
    absorbed = 0;
    squeezed = 0;
    squeezing = false;
  }
  // A new object with the modelled elements, using the scalar kernel.
  TupleHashT Reference() const {
    TupleHashT reference(custom);
    for (const Bytes& e : elements) reference.Add(e.data(), e.size());
    return reference;
  }
  void Output(const char* name, const Selection& sel, size_t size,
              uint8_t mode) {
    if (squeezing || mode == 1) {
      CheckSqueeze(name, sel, hasher, squeezed, size,
                   [&](uint8_t* out, size_t n) { Reference().Squeeze(out, n); });
      squeezing = true;
      return;
    }
    const Bytes expected = WithScalar(sel, [&] {
      Bytes out(size);
      Reference().Final(out.data(), out.size());
      return out;
    });
    const Bytes actual =
        Produce(size, [&](uint8_t* out, size_t n) { hasher.Final(out, n); });
    if (actual != expected) Fail(name, "Final()", expected, actual);
    elements.clear();
    absorbed = 0;
  }
};

// An HMAC object with its key. Output modes: 0 Final(out), 1 Final()
// returning the tag, 2 Verify() with the right tag, 3 Verify() with one bit
// of the tag flipped. For Verify(), the tag length is `size` modulo
// kTagSize + 2, so that truncated, too short and too long tags occur.
template <class Mac>
struct HmacSlot {
  std::string key;
  Mac hasher;
  Bytes message;

  static HmacSlot Create(FuzzedDataProvider& in) {
    std::string key = in.ConsumeRandomLengthString(kMaxString);
    const bool from_view = in.ConsumeBool();  // which constructor
    const Exact k(key);
    Mac hasher = from_view ? Mac(k.view()) : Mac(k.data(), k.size());
    return HmacSlot{std::move(key), hasher, Bytes()};
  }
  bool CanAbsorb(size_t size) const {
    return message.size() + size <= kMaxMessage;
  }
  void Update(const uint8_t* data, size_t size, size_t offset) {
    const Exact copy(data, size, offset);
    hasher.Update(copy.data(), size);
    message.insert(message.end(), data, data + size);
  }
  void Reset() {
    hasher.Reset();
    message.clear();
  }
  void Output(const char* name, const Selection& sel, size_t size,
              uint8_t mode) {
    const Bytes expected = WithScalar(sel, [&] {
      const auto tag = Mac::Mac(key.data(), key.size(), message.data(),
                                message.size());
      return Bytes(tag.begin(), tag.end());
    });
    if (mode == 0) {
      // Final() must return the tag and leave the key in place.
      const Bytes actual = Produce(
          Mac::kTagSize, [&](uint8_t* out, size_t) { hasher.Final(out); });
      if (actual != expected) Fail(name, "Final(out)", expected, actual);
    } else if (mode == 1) {
      const auto tag = hasher.Final();
      const Bytes actual(tag.begin(), tag.end());
      if (actual != expected) Fail(name, "Final()", expected, actual);
    } else {
      // Verify() must accept exactly the right tags of 4 to kTagSize bytes.
      const size_t tag_size = size % (Mac::kTagSize + 2);
      Bytes tag = expected;
      tag.resize(tag_size, 0);
      const bool corrupt = mode == 3 && tag_size != 0;
      if (corrupt) {
        tag[tag_size / 2] ^= static_cast<uint8_t>(1u << (tag_size % 8));
      }
      const Exact copy(tag.data(), tag.size());
      const bool ok = hasher.Verify(copy.data(), tag_size);
      const bool want = tag_size >= Mac::kMinTagSize &&
                        tag_size <= Mac::kTagSize && !corrupt;
      if (ok != want) {
        Fail(name, "Verify() return value (1: true)",
             Bytes{static_cast<uint8_t>(want)}, Bytes{static_cast<uint8_t>(ok)});
      }
    }
    message.clear();
  }
};

// ---------------------------------------------------------------- the run

enum Op : uint8_t {
  kUpdate,         // Update() / Add() with bytes from the input
  kUpdateLong,     // the same with a generated run of up to 20000 bytes
  kOutput,         // Final(), Squeeze() or Verify()
  kReset,          // Reset()
  kCopyAssign,     // a = b, including a = a
  kCopyConstruct,  // tmp(b); reset a; a = tmp; destroy tmp
  kSelectKernel,   // SelectKernel() with an available kernel or automatic
  kSelectTarget,   // a different Highway target
  kSelectByName,   // SelectKernel() with a name from the input
  kRecreate,       // a = a new object, with new parameters from the input
  kNumOps
};

template <class Slot>
void Run(const char* name, FuzzedDataProvider& in) {
  Selection sel;
  Apply(sel);
  std::vector<Slot> slots;
  slots.reserve(kSlots);
  for (size_t i = 0; i < kSlots; ++i) slots.push_back(Slot::Create(in));

  for (size_t op = 0; op < kMaxOps && in.remaining_bytes() > 0; ++op) {
    Slot& slot = slots[in.ConsumeIntegralInRange<size_t>(0, kSlots - 1)];
    switch (in.ConsumeIntegralInRange<uint8_t>(0, kNumOps - 1)) {
      case kUpdate: {
        const size_t offset = in.ConsumeIntegralInRange<size_t>(0, 15);
        const Bytes data = in.ConsumeBytes<uint8_t>(
            in.ConsumeIntegralInRange<size_t>(0, 600));
        if (slot.CanAbsorb(data.size())) {
          slot.Update(data.data(), data.size(), offset);
        }
        break;
      }
      case kUpdateLong: {
        // Many blocks at once: a pattern from a seed byte.
        const size_t size = in.ConsumeIntegralInRange<size_t>(0, 20000);
        const uint8_t seed = in.ConsumeIntegral<uint8_t>();
        if (!slot.CanAbsorb(size)) break;
        Bytes data(size);
        for (size_t i = 0; i < size; ++i) {
          data[i] = static_cast<uint8_t>(seed + i * 7 + (i >> 8));
        }
        slot.Update(data.data(), data.size(), 0);
        break;
      }
      case kOutput: {
        const size_t size = in.ConsumeIntegralInRange<size_t>(0, 1000);
        const uint8_t mode = in.ConsumeIntegralInRange<uint8_t>(0, 3);
        slot.Output(name, sel, size, mode);
        break;
      }
      case kReset:
        slot.Reset();
        break;
      case kCopyAssign: {
        Slot& from = slots[in.ConsumeIntegralInRange<size_t>(0, kSlots - 1)];
        slot = from;  // may be a self-assignment
        break;
      }
      case kCopyConstruct: {
        Slot& from = slots[in.ConsumeIntegralInRange<size_t>(0, kSlots - 1)];
        Slot* copy = new Slot(from);
        slot.Reset();  // must not affect the copy
        slot = *copy;
        delete copy;  // wipes the copy, must not affect `slot`
        break;
      }
      case kSelectKernel: {
        // Affects messages started afterwards, never one in progress.
        const size_t f = in.ConsumeIntegralInRange<size_t>(0, 2);
        const std::vector<std::string> kernels =
            hwysha::AvailableKernels(kFamilies[f]);
        const size_t k = in.ConsumeIntegralInRange<size_t>(0, kernels.size());
        sel.kernel[f] = k == kernels.size() ? std::string() : kernels[k];
        Apply(sel);
        break;
      }
      case kSelectTarget: {
        const std::vector<int64_t>& targets = HighwayTargets();
        const size_t t = in.ConsumeIntegralInRange<size_t>(0, targets.size());
        sel.target = t == targets.size() ? 0 : targets[t];
        Apply(sel);
        break;
      }
      case kSelectByName: {
        // Must succeed exactly for "" and the available kernels (the name
        // ends at an embedded NUL, as in C), and keep the kernel otherwise.
        const size_t f = in.ConsumeIntegralInRange<size_t>(0, 2);
        const std::string input = in.ConsumeRandomLengthString(32);
        const std::string kname = input.c_str();
        const std::vector<std::string> kernels =
            hwysha::AvailableKernels(kFamilies[f]);
        const bool known =
            kname.empty() ||
            std::find(kernels.begin(), kernels.end(), kname) != kernels.end();
        const std::string before = hwysha::KernelName(kFamilies[f]);
        const bool ok = hwysha::SelectKernel(kFamilies[f], input.c_str());
        const std::string after = hwysha::KernelName(kFamilies[f]);
        if (ok != known) {
          Fail(name, "SelectKernel() return value (1: true)",
               Bytes{static_cast<uint8_t>(known)},
               Bytes{static_cast<uint8_t>(ok)});
        }
        if (!ok && after != before) {
          Fail(name, "failed SelectKernel() changed the kernel",
               Bytes(before.begin(), before.end()),
               Bytes(after.begin(), after.end()));
        }
        if (ok) sel.kernel[f] = kname;
        break;
      }
      case kRecreate:
        // The temporary is destroyed (and wiped) after the assignment.
        slot = Slot::Create(in);
        break;
      default:
        break;
    }
  }

  // Every object must still produce the right output.
  for (Slot& slot : slots) slot.Output(name, sel, 64, 0);

  // Back to the defaults for the next input.
  Apply(Selection{});
}

struct Algorithm {
  const char* name;
  void (*run)(const char*, FuzzedDataProvider&);
};

const Algorithm kAlgorithms[] = {
    {"SHA-224", &Run<FixedSlot<hwysha::Sha224>>},
    {"SHA-256", &Run<FixedSlot<hwysha::Sha256>>},
    {"SHA-384", &Run<FixedSlot<hwysha::Sha384>>},
    {"SHA-512", &Run<FixedSlot<hwysha::Sha512>>},
    {"SHA-512/224", &Run<FixedSlot<hwysha::Sha512_224>>},
    {"SHA-512/256", &Run<FixedSlot<hwysha::Sha512_256>>},
    {"SHA3-224", &Run<FixedSlot<hwysha::Sha3_224>>},
    {"SHA3-256", &Run<FixedSlot<hwysha::Sha3_256>>},
    {"SHA3-384", &Run<FixedSlot<hwysha::Sha3_384>>},
    {"SHA3-512", &Run<FixedSlot<hwysha::Sha3_512>>},
    {"SHAKE128", &Run<XofSlot<hwysha::Shake128>>},
    {"SHAKE256", &Run<XofSlot<hwysha::Shake256>>},
    {"cSHAKE128", &Run<CShakeSlot<hwysha::CShake128>>},
    {"cSHAKE256", &Run<CShakeSlot<hwysha::CShake256>>},
    {"KMAC128", &Run<KmacSlot<hwysha::Kmac128>>},
    {"KMAC256", &Run<KmacSlot<hwysha::Kmac256>>},
    {"TupleHash128", &Run<TupleHashSlot<hwysha::TupleHash128>>},
    {"TupleHash256", &Run<TupleHashSlot<hwysha::TupleHash256>>},
    {"HMAC-SHA-224", &Run<HmacSlot<hwysha::HmacSha224>>},
    {"HMAC-SHA-256", &Run<HmacSlot<hwysha::HmacSha256>>},
    {"HMAC-SHA-384", &Run<HmacSlot<hwysha::HmacSha384>>},
    {"HMAC-SHA-512", &Run<HmacSlot<hwysha::HmacSha512>>},
    {"HMAC-SHA-512/224", &Run<HmacSlot<hwysha::HmacSha512_224>>},
    {"HMAC-SHA-512/256", &Run<HmacSlot<hwysha::HmacSha512_256>>},
    {"HMAC-SHA3-224", &Run<HmacSlot<hwysha::HmacSha3_224>>},
    {"HMAC-SHA3-256", &Run<HmacSlot<hwysha::HmacSha3_256>>},
    {"HMAC-SHA3-384", &Run<HmacSlot<hwysha::HmacSha3_384>>},
    {"HMAC-SHA3-512", &Run<HmacSlot<hwysha::HmacSha3_512>>},
};
constexpr size_t kNumAlgorithms = sizeof(kAlgorithms) / sizeof(kAlgorithms[0]);

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider in(data, size);
  const Algorithm& algo =
      kAlgorithms[in.ConsumeIntegralInRange<size_t>(0, kNumAlgorithms - 1)];
  algo.run(algo.name, in);
  return 0;
}
