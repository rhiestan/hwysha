// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// hwysha_bench: throughput of hwysha next to OpenSSL's libcrypto, measured in
// the same process with the same method, printed as a Markdown table.
//
//   hwysha_bench [--libcrypto PATH] [--title TEXT] [--kernel NAME]...
//                [ALGORITHM...]
//
// OpenSSL is loaded at run time (dlopen / LoadLibrary), so building the
// benchmark needs no OpenSSL headers or import libraries, and one binary works
// with whatever libcrypto 1.1 or 3.x the machine has. The library is taken
// from --libcrypto, else from the HWYSHA_LIBCRYPTO environment variable, else
// from a list of usual names and install locations. Without libcrypto, only
// the hwysha column is filled.
//
// Method: for each algorithm and message size, hwysha and OpenSSL take turns
// in five rounds of about 0.1 s each, and the best round of each counts.
// Taking turns spreads clock-speed changes and background load evenly over
// both libraries. Both sides hash complete messages one at a time with their
// one-shot path: hwysha's Hasher::Hash(), and OpenSSL's EVP_DigestInit_ex /
// EVP_DigestUpdate / EVP_DigestFinal_ex on a reused context with a digest
// fetched once, which is OpenSSL's fastest documented way.
//
// Before timing, every algorithm's digest is compared between the two
// libraries; a mismatch is reported and the program exits with status 1.

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "hwysha/hwysha.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#endif
#if defined(__APPLE__)
#include <sys/sysctl.h>
#endif

namespace {

// ------------------------------------------------------------ system info

// The CPU's marketing name, or "unknown CPU". Benchmark numbers mean little
// without it, and CI runners of one label do not always have the same CPU.
std::string CpuName() {
  std::string name;
#if defined(_WIN32)
  char buffer[256] = {};
  DWORD size = sizeof(buffer);
  if (RegGetValueA(HKEY_LOCAL_MACHINE,
                   "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
                   "ProcessorNameString", RRF_RT_REG_SZ, nullptr, buffer,
                   &size) == ERROR_SUCCESS) {
    name = buffer;
  }
#elif defined(__APPLE__)
  char buffer[256] = {};
  size_t size = sizeof(buffer);
  if (sysctlbyname("machdep.cpu.brand_string", buffer, &size, nullptr, 0) ==
      0) {
    name = buffer;
  }
#else
  // x86 Linux has "model name"; ARM Linux usually has no name, only the
  // implementer and part numbers.
  if (FILE* f = std::fopen("/proc/cpuinfo", "r")) {
    std::string implementer, part;
    char line[512];
    while (std::fgets(line, sizeof(line), f) != nullptr) {
      const std::string text = line;
      const size_t colon = text.find(':');
      if (colon == std::string::npos) continue;
      std::string value = text.substr(colon + 1);
      value.erase(0, value.find_first_not_of(" \t"));
      value.erase(value.find_last_not_of(" \t\r\n") + 1);
      if (text.compare(0, 10, "model name") == 0 && name.empty()) name = value;
      if (text.compare(0, 15, "CPU implementer") == 0) implementer = value;
      if (text.compare(0, 8, "CPU part") == 0) part = value;
    }
    std::fclose(f);
    if (name.empty() && !part.empty()) {
      name = "ARM CPU, implementer " + implementer + ", part " + part;
    }
  }
#endif
  // Trim the padding some CPUs put into their name.
  name.erase(0, name.find_first_not_of(' '));
  name.erase(name.find_last_not_of(' ') + 1);
  return name.empty() ? "unknown CPU" : name;
}

// ------------------------------------------------------------ libcrypto

// The handful of libcrypto functions the benchmark needs. Their C ABI has
// been stable since OpenSSL 1.1.0. All OpenSSL types are opaque here.
struct LibCrypto {
  using VersionFn = const char* (*)(int);
  using CtxNewFn = void* (*)();
  using CtxFreeFn = void (*)(void*);
  using MdFetchFn = void* (*)(void*, const char*, const char*);  // 3.0+
  using MdFreeFn = void (*)(void*);                              // 3.0+
  using DigestByNameFn = const void* (*)(const char*);
  using InitFn = int (*)(void*, const void*, void*);
  using UpdateFn = int (*)(void*, const void*, size_t);
  using FinalFn = int (*)(void*, unsigned char*, unsigned int*);
  using FinalXofFn = int (*)(void*, unsigned char*, size_t);

  std::string path;  // empty if no libcrypto was loaded
  VersionFn version = nullptr;
  CtxNewFn ctx_new = nullptr;
  CtxFreeFn ctx_free = nullptr;
  MdFetchFn md_fetch = nullptr;
  MdFreeFn md_free = nullptr;
  DigestByNameFn digest_by_name = nullptr;
  InitFn init = nullptr;
  UpdateFn update = nullptr;
  FinalFn final_ = nullptr;
  FinalXofFn final_xof = nullptr;

  bool Loaded() const { return !path.empty(); }

  // Returns the digest object for an OpenSSL algorithm name such as
  // "SHA3-256". OpenSSL 3 prefers digests fetched once over the legacy
  // lookup, which repeats the fetch on every EVP_DigestInit_ex.
  const void* Digest(const char* name) const {
    if (md_fetch != nullptr) return md_fetch(nullptr, name, nullptr);
    return digest_by_name(name);
  }
};

// Copies a symbol address into a typed function pointer. memcpy avoids the
// conditionally-supported cast between object and function pointers, which
// some compilers warn about.
template <typename Fn, typename Raw>
void AssignSymbol(Fn& fn, Raw raw) {
  static_assert(sizeof(fn) == sizeof(raw), "unexpected pointer size");
  std::memcpy(&fn, &raw, sizeof(fn));
}

#if defined(_WIN32)
using LibraryHandle = HMODULE;
LibraryHandle OpenLibrary(const char* path) {
  // For a full path, also search the library's own directory for its
  // dependencies (for example the copy of libcrypto shipped with Git).
  const bool has_dir =
      std::strchr(path, '\\') != nullptr || std::strchr(path, '/') != nullptr;
  return LoadLibraryExA(path, nullptr,
                        has_dir ? LOAD_WITH_ALTERED_SEARCH_PATH : 0);
}
template <typename Fn>
void Resolve(LibraryHandle lib, const char* name, Fn& fn) {
  AssignSymbol(fn, GetProcAddress(lib, name));
}
#else
using LibraryHandle = void*;
LibraryHandle OpenLibrary(const char* path) {
  return dlopen(path, RTLD_NOW | RTLD_LOCAL);
}
template <typename Fn>
void Resolve(LibraryHandle lib, const char* name, Fn& fn) {
  AssignSymbol(fn, dlsym(lib, name));
}
#endif

// Usual names and locations of libcrypto, most likely first.
std::vector<std::string> LibCryptoCandidates() {
#if defined(_WIN32)
#if defined(_M_ARM64)
  const std::string suffix = "arm64";
  const char* git_dir = "C:\\Program Files\\Git\\clangarm64\\bin\\";
#else
  const std::string suffix = "x64";
  const char* git_dir = "C:\\Program Files\\Git\\mingw64\\bin\\";
#endif
  const std::string dll = "libcrypto-3-" + suffix + ".dll";
  return {dll, "C:\\Program Files\\OpenSSL\\bin\\" + dll,
          "C:\\Program Files\\OpenSSL-Win64\\bin\\" + dll, git_dir + dll,
          "libcrypto-1_1-" + suffix + ".dll"};
#elif defined(__APPLE__)
  // Never the unversioned system /usr/lib/libcrypto.dylib: macOS aborts any
  // process that loads it.
  return {"/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
          "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib",
          "libcrypto.3.dylib"};
#else
  return {"libcrypto.so.3", "libcrypto.so.1.1"};
#endif
}

// Loads libcrypto from `explicit_path` if given, else from the candidates.
// Returns a LibCrypto with an empty path if nothing usable was found.
LibCrypto LoadLibCrypto(const char* explicit_path) {
  std::vector<std::string> paths;
  if (explicit_path != nullptr && *explicit_path != '\0') {
    paths.push_back(explicit_path);
  } else {
    paths = LibCryptoCandidates();
  }
  for (const std::string& path : paths) {
    LibraryHandle lib = OpenLibrary(path.c_str());
    if (lib == nullptr) continue;
    // The library stays loaded until the process exits.
    LibCrypto c;
    Resolve(lib, "OpenSSL_version", c.version);
    Resolve(lib, "EVP_MD_CTX_new", c.ctx_new);
    Resolve(lib, "EVP_MD_CTX_free", c.ctx_free);
    Resolve(lib, "EVP_MD_fetch", c.md_fetch);
    Resolve(lib, "EVP_MD_free", c.md_free);
    Resolve(lib, "EVP_get_digestbyname", c.digest_by_name);
    Resolve(lib, "EVP_DigestInit_ex", c.init);
    Resolve(lib, "EVP_DigestUpdate", c.update);
    Resolve(lib, "EVP_DigestFinal_ex", c.final_);
    Resolve(lib, "EVP_DigestFinalXOF", c.final_xof);
    if (c.version && c.ctx_new && c.ctx_free && c.digest_by_name && c.init &&
        c.update && c.final_ && c.final_xof) {
      c.path = path;
      return c;
    }
    std::fprintf(stderr, "%s lacks the needed functions; skipped\n",
                 path.c_str());
  }
  if (explicit_path != nullptr && *explicit_path != '\0') {
    std::fprintf(stderr, "cannot load libcrypto from %s\n", explicit_path);
  }
  return LibCrypto();
}

// ------------------------------------------------------------ algorithms

using HwyshaHashFn = void (*)(const uint8_t* data, size_t size, uint8_t* out);

template <class Hasher>
void HashFixed(const uint8_t* data, size_t size, uint8_t* out) {
  const typename Hasher::Digest digest = Hasher::Hash(data, size);
  std::memcpy(out, digest.data(), digest.size());
}

template <class Xof, size_t kOutBytes>
void HashXof(const uint8_t* data, size_t size, uint8_t* out) {
  Xof::Hash(data, size, out, kOutBytes);
}

struct Algorithm {
  const char* label;
  const char* openssl_name;
  size_t out_bytes;  // digest size; for SHAKE, the output length read
  bool xof;
  HwyshaHashFn hwysha;
};

// One algorithm per kernel family and rate: SHA-224/384 run the same code as
// SHA-256/512, and SHA3-224/384 and SHAKE256 sit between those listed.
const Algorithm kAlgorithms[] = {
    {"SHA-256", "SHA256", 32, false, HashFixed<hwysha::Sha256>},
    {"SHA-512", "SHA512", 64, false, HashFixed<hwysha::Sha512>},
    {"SHA3-256", "SHA3-256", 32, false, HashFixed<hwysha::Sha3_256>},
    {"SHA3-512", "SHA3-512", 64, false, HashFixed<hwysha::Sha3_512>},
    {"SHAKE128", "SHAKE128", 32, true, HashXof<hwysha::Shake128, 32>},
};

const size_t kSizes[] = {64, 256, 1024, 16384};

// OpenSSL's one-shot hash of one message, on a reused context.
struct OpenSslHasher {
  const LibCrypto* lib;
  void* ctx;
  const void* md;
  const Algorithm* algorithm;

  bool operator()(const uint8_t* data, size_t size, uint8_t* out) const {
    unsigned int out_size = 0;
    return lib->init(ctx, md, nullptr) == 1 &&
           lib->update(ctx, data, size) == 1 &&
           (algorithm->xof ? lib->final_xof(ctx, out, algorithm->out_bytes) == 1
                           : lib->final_(ctx, out, &out_size) == 1);
  }
};

// ------------------------------------------------------------ measurement

using Clock = std::chrono::steady_clock;

// Hashes `message` repeatedly for about `seconds`; returns MB/s.
template <class HashOnce>
double MeasureRound(const HashOnce& hash_once,
                    const std::vector<uint8_t>& message, double seconds) {
  uint8_t out[64];
  size_t bytes = 0;
  double elapsed = 0;
  const Clock::time_point start = Clock::now();
  while (elapsed < seconds) {
    for (int i = 0; i < 16; ++i) {
      hash_once(message.data(), message.size(), out);
      bytes += message.size();
    }
    elapsed = std::chrono::duration<double>(Clock::now() - start).count();
  }
  // Keep the result observable so the hashing is not optimized away.
  volatile uint8_t sink = out[0];
  (void)sink;
  return static_cast<double>(bytes) / elapsed / 1e6;
}

std::string FormatSize(size_t size) {
  if (size >= 1024 && size % 1024 == 0) {
    return std::to_string(size / 1024) + " KiB";
  }
  return std::to_string(size) + " B";
}

std::string FormatMBps(double mbps) {
  // Thousands separator for readability: 2127 -> "2,127".
  std::string digits = std::to_string(static_cast<long long>(mbps + 0.5));
  for (int i = static_cast<int>(digits.size()) - 3; i > 0; i -= 3) {
    digits.insert(static_cast<size_t>(i), ",");
  }
  return digits;
}

void PrintUsage() {
  std::printf(
      "usage: hwysha_bench [--libcrypto PATH] [--title TEXT] [--kernel NAME]...\n"
      "                    [ALGORITHM...]\n\n"
      "Measures hwysha and OpenSSL's libcrypto in the same process and\n"
      "prints a Markdown table of MB/s by algorithm and message size.\n\n"
      "  --libcrypto PATH  libcrypto to load (default: $HWYSHA_LIBCRYPTO,\n"
      "                    else the usual names and install locations)\n"
      "  --title TEXT      heading of the report (default: the CPU name)\n"
      "  --kernel NAME     use hwysha kernel NAME in every family that has\n"
      "                    it, e.g. Highway or scalar (default: the best)\n"
      "  ALGORITHM         measure only these: SHA-256 SHA-512 SHA3-256\n"
      "                    SHA3-512 SHAKE128 (default: all)\n");
}

bool Contains(const std::vector<std::string>& names, const char* name) {
  for (const std::string& n : names) {
    if (n == name) return true;
  }
  return false;
}

}  // namespace

int main(int argc, char** argv) {
  const char* libcrypto_path = std::getenv("HWYSHA_LIBCRYPTO");
  std::string title;
  std::vector<std::string> only;  // algorithms to measure; empty: all
  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "--libcrypto" && i + 1 < argc) {
      libcrypto_path = argv[++i];
    } else if (arg == "--title" && i + 1 < argc) {
      title = argv[++i];
    } else if (arg == "--kernel" && i + 1 < argc) {
      const char* name = argv[++i];
      bool selected = false;
      for (const hwysha::Kernel k : {hwysha::Kernel::kSha256,
                                     hwysha::Kernel::kSha512,
                                     hwysha::Kernel::kKeccak}) {
        if (Contains(hwysha::AvailableKernels(k), name)) {
          selected = hwysha::SelectKernel(k, name) || selected;
        }
      }
      if (!selected) {
        std::fprintf(stderr, "kernel not available here: %s\n", name);
        return 2;
      }
    } else if (arg[0] != '-') {
      only.push_back(arg);
    } else {
      PrintUsage();
      return arg == "-h" || arg == "--help" ? 0 : 2;
    }
  }
  for (const std::string& name : only) {
    bool known = false;
    for (const Algorithm& a : kAlgorithms) known = known || name == a.label;
    if (!known) {
      std::fprintf(stderr, "unknown algorithm: %s\n", name.c_str());
      return 2;
    }
  }

  const LibCrypto lib = LoadLibCrypto(libcrypto_path);
  const std::string cpu = CpuName();

  // ---- header
  std::printf("### %s\n\n", title.empty() ? cpu.c_str() : title.c_str());
  std::printf("- CPU: %s\n", cpu.c_str());
  std::printf("- hwysha %s, kernels: SHA-256 %s, SHA-512 %s, Keccak %s\n",
              hwysha::Version(), hwysha::KernelName(hwysha::Kernel::kSha256),
              hwysha::KernelName(hwysha::Kernel::kSha512),
              hwysha::KernelName(hwysha::Kernel::kKeccak));
  if (lib.Loaded()) {
    std::printf("- %s (%s)\n", lib.version(0), lib.path.c_str());
  } else {
    std::printf("- OpenSSL: libcrypto not found, hwysha only\n");
  }
  std::printf("\n");

  void* ctx = lib.Loaded() ? lib.ctx_new() : nullptr;

  // ---- cross-check: both libraries must agree before their speed matters
  std::vector<const void*> digests;
  {
    std::vector<uint8_t> message(1000);
    for (size_t i = 0; i < message.size(); ++i) {
      message[i] = static_cast<uint8_t>(i * 7 + 1);
    }
    for (const Algorithm& a : kAlgorithms) {
      const void* md = lib.Loaded() ? lib.Digest(a.openssl_name) : nullptr;
      digests.push_back(md);
      if (md == nullptr) {
        if (lib.Loaded()) {
          std::fprintf(stderr, "OpenSSL has no %s; column left empty\n",
                       a.openssl_name);
        }
        continue;
      }
      uint8_t ours[64] = {}, theirs[64] = {};
      a.hwysha(message.data(), message.size(), ours);
      const OpenSslHasher openssl{&lib, ctx, md, &a};
      if (!openssl(message.data(), message.size(), theirs) ||
          std::memcmp(ours, theirs, a.out_bytes) != 0) {
        std::fprintf(stderr, "error: %s digests of hwysha and OpenSSL differ\n",
                     a.label);
        return 1;
      }
    }
  }

  // ---- measurement
  std::printf(
      "| Algorithm | Message | hwysha MB/s | OpenSSL MB/s | hwysha / OpenSSL "
      "|\n");
  std::printf("|---|---:|---:|---:|---:|\n");
  std::fflush(stdout);
  constexpr int kRounds = 5;
  constexpr double kRoundSeconds = 0.1;
  for (size_t ai = 0; ai < sizeof(kAlgorithms) / sizeof(kAlgorithms[0]); ++ai) {
    const Algorithm& a = kAlgorithms[ai];
    if (!only.empty() && !Contains(only, a.label)) continue;
    const OpenSslHasher openssl{&lib, ctx, digests[ai], &a};
    for (size_t size : kSizes) {
      const std::vector<uint8_t> message(size, 0x5a);
      double ours = 0, theirs = 0;
      for (int round = 0; round < kRounds; ++round) {
        const double h = MeasureRound(a.hwysha, message, kRoundSeconds);
        if (h > ours) ours = h;
        if (openssl.md != nullptr) {
          const double o = MeasureRound(openssl, message, kRoundSeconds);
          if (o > theirs) theirs = o;
        }
      }
      if (openssl.md != nullptr) {
        std::printf("| %s | %s | %s | %s | %.2f |\n", a.label,
                    FormatSize(size).c_str(), FormatMBps(ours).c_str(),
                    FormatMBps(theirs).c_str(), ours / theirs);
      } else {
        std::printf("| %s | %s | %s | | |\n", a.label, FormatSize(size).c_str(),
                    FormatMBps(ours).c_str());
      }
      std::fflush(stdout);
    }
  }

  if (ctx != nullptr) lib.ctx_free(ctx);
  for (const void* md : digests) {
    // Fetched digests are reference counted; legacy ones must not be freed.
    if (md != nullptr && lib.md_fetch != nullptr && lib.md_free != nullptr) {
      lib.md_free(const_cast<void*>(md));
    }
  }
  return 0;
}
