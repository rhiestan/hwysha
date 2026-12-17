// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// Stateful fuzzer for the public API.
//
// hash_fuzzer.cc checks one message hashed in one planned way. This fuzzer
// instead runs a sequence of API calls chosen by the input on a few hasher
// objects of one algorithm, the way a program might use them:
//   Update() with input bytes or long generated runs, Final() / Squeeze(),
//   Reset(), copy construction and copy assignment (including to itself),
//   SelectKernel() and a different Highway target in the middle of a message,
//   and SelectKernel() with an arbitrary name from the input.
// Next to each object it keeps a model: the bytes absorbed since the last
// reset, and for SHAKE how much output was read. Every output is compared
// with the one-shot result of the scalar kernel for the modelled message.
// A difference, or a wrong SelectKernel() return value, aborts with a
// description, which libFuzzer reports as a crash. Built with ASan and UBSan,
// so memory errors in state handling and copying are found as well.
//
// Calls the API forbids are not made: no Update() on a SHAKE object after
// Squeeze() without Reset() in between.
//
// Build and run (Clang): see docs/testing.md.

#include <fuzzer/FuzzedDataProvider.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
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
// one object, bytes read from one SHAKE object.
constexpr size_t kMaxOps = 64;
constexpr size_t kMaxMessage = 256 * 1024;
constexpr size_t kMaxOutput = 16 * 1024;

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

// Absorbs `size` bytes from a fresh allocation of exactly that size at the
// given misalignment, so that ASan detects reads past the end.
template <class Hasher>
void UpdateFrom(Hasher& hasher, const uint8_t* data, size_t size,
                size_t offset) {
  uint8_t* buffer = new uint8_t[offset + size];
  if (size != 0) std::memcpy(buffer + offset, data, size);
  hasher.Update(size == 0 ? nullptr : buffer + offset, size);
  delete[] buffer;
}

// ---------------------------------------------------------------- slots

// A fixed-size hasher and the bytes it has absorbed since the last reset.
template <class Hasher>
struct FixedSlot {
  static constexpr bool kIsXof = false;
  Hasher hasher;
  Bytes message;

  bool CanUpdate() const { return true; }
  void Reset() {
    hasher.Reset();
    message.clear();
  }
  // Final() must return the scalar one-shot digest of the message, and
  // leave the hasher reset.
  void Output(const char* name, const Selection& sel, size_t /*size*/) {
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
  static constexpr bool kIsXof = true;
  Xof hasher;
  Bytes message;
  size_t squeezed = 0;
  bool squeezing = false;

  bool CanUpdate() const { return !squeezing; }
  void Reset() {
    hasher.Reset();
    message.clear();
    squeezed = 0;
    squeezing = false;
  }
  // Squeeze(size) must return the next `size` bytes of the scalar one-shot
  // output.
  void Output(const char* name, const Selection& sel, size_t size) {
    size = std::min(size, kMaxOutput - squeezed);
    const Bytes all = WithScalar(sel, [&] {
      Bytes out(squeezed + size);
      Xof::Hash(message.data(), message.size(), out.data(), out.size());
      return out;
    });
    const Bytes expected(all.begin() + static_cast<ptrdiff_t>(squeezed),
                         all.end());
    // Exact-size allocation, so that ASan detects writes past the end.
    uint8_t* out = new uint8_t[size];
    hasher.Squeeze(size == 0 ? nullptr : out, size);
    const Bytes actual(out, out + size);
    delete[] out;
    if (actual != expected) Fail(name, "Squeeze()", expected, actual);
    squeezed += size;
    squeezing = true;
  }
};

// ---------------------------------------------------------------- the run

enum Op : uint8_t {
  kUpdate,         // Update() with bytes from the input
  kUpdateLong,     // Update() with a generated run of up to 20000 bytes
  kOutput,         // Final() or Squeeze()
  kReset,          // Reset()
  kCopyAssign,     // a = b, including a = a
  kCopyConstruct,  // tmp(b); reset a; a = tmp; destroy tmp
  kSelectKernel,   // SelectKernel() with an available kernel or automatic
  kSelectTarget,   // a different Highway target
  kSelectByName,   // SelectKernel() with a name from the input
  kNumOps
};

template <class Slot>
void Run(const char* name, FuzzedDataProvider& in) {
  Slot slots[kSlots];
  Selection sel;
  Apply(sel);

  for (size_t op = 0; op < kMaxOps && in.remaining_bytes() > 0; ++op) {
    Slot& slot = slots[in.ConsumeIntegralInRange<size_t>(0, kSlots - 1)];
    switch (in.ConsumeIntegralInRange<uint8_t>(0, kNumOps - 1)) {
      case kUpdate: {
        const size_t offset = in.ConsumeIntegralInRange<size_t>(0, 15);
        const Bytes data = in.ConsumeBytes<uint8_t>(
            in.ConsumeIntegralInRange<size_t>(0, 600));
        if (!slot.CanUpdate() ||
            slot.message.size() + data.size() > kMaxMessage) {
          break;
        }
        UpdateFrom(slot.hasher, data.data(), data.size(), offset);
        slot.message.insert(slot.message.end(), data.begin(), data.end());
        break;
      }
      case kUpdateLong: {
        // Many blocks at once: a pattern from a seed byte.
        const size_t size = in.ConsumeIntegralInRange<size_t>(0, 20000);
        const uint8_t seed = in.ConsumeIntegral<uint8_t>();
        if (!slot.CanUpdate() || slot.message.size() + size > kMaxMessage) {
          break;
        }
        Bytes data(size);
        for (size_t i = 0; i < size; ++i) {
          data[i] = static_cast<uint8_t>(seed + i * 7 + (i >> 8));
        }
        UpdateFrom(slot.hasher, data.data(), data.size(), 0);
        slot.message.insert(slot.message.end(), data.begin(), data.end());
        break;
      }
      case kOutput:
        slot.Output(name, sel, in.ConsumeIntegralInRange<size_t>(0, 1000));
        break;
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
      default:
        break;
    }
  }

  // Every object must still produce the right output.
  for (Slot& slot : slots) slot.Output(name, sel, 64);

  // Back to the defaults for the next input.
  Apply(Selection{});
}

struct Algorithm {
  const char* name;
  void (*run)(const char*, FuzzedDataProvider&);
};

template <class Hasher>
void RunFixed(const char* name, FuzzedDataProvider& in) {
  Run<FixedSlot<Hasher>>(name, in);
}
template <class Xof>
void RunXof(const char* name, FuzzedDataProvider& in) {
  Run<XofSlot<Xof>>(name, in);
}

const Algorithm kAlgorithms[] = {
    {"SHA-224", &RunFixed<hwysha::Sha224>},
    {"SHA-256", &RunFixed<hwysha::Sha256>},
    {"SHA-384", &RunFixed<hwysha::Sha384>},
    {"SHA-512", &RunFixed<hwysha::Sha512>},
    {"SHA-512/224", &RunFixed<hwysha::Sha512_224>},
    {"SHA-512/256", &RunFixed<hwysha::Sha512_256>},
    {"SHA3-224", &RunFixed<hwysha::Sha3_224>},
    {"SHA3-256", &RunFixed<hwysha::Sha3_256>},
    {"SHA3-384", &RunFixed<hwysha::Sha3_384>},
    {"SHA3-512", &RunFixed<hwysha::Sha3_512>},
    {"SHAKE128", &RunXof<hwysha::Shake128>},
    {"SHAKE256", &RunXof<hwysha::Shake256>},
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
