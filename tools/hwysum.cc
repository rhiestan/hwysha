// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// hwysum: print SHA-2 / SHA-3 checksums of files, in the same output format
// as sha256sum and friends ("<hex digest>  <file name>").
//
//   hwysum [-a ALGORITHM] [-l BITS] [FILE...]
//   hwysum --info
//
// With no FILE, or when FILE is "-", standard input is read.

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "hwysha/hwysha.h"

#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#endif

namespace {

std::string ToHex(const uint8_t* data, size_t size) {
  static const char kDigits[] = "0123456789abcdef";
  std::string out;
  out.reserve(2 * size);
  for (size_t i = 0; i < size; ++i) {
    out += kDigits[data[i] >> 4];
    out += kDigits[data[i] & 15];
  }
  return out;
}

// Feeds the whole stream to `hasher` in 64 KiB chunks.
template <class Hasher>
bool Absorb(std::FILE* file, Hasher& hasher) {
  std::vector<uint8_t> buffer(64 * 1024);
  size_t n;
  while ((n = std::fread(buffer.data(), 1, buffer.size(), file)) != 0) {
    hasher.Update(buffer.data(), n);
  }
  return std::ferror(file) == 0;
}

template <class Hasher>
bool HashFixed(std::FILE* file, size_t /*out_bytes*/, std::string* hex) {
  Hasher hasher;
  if (!Absorb(file, hasher)) return false;
  const auto digest = hasher.Final();
  *hex = ToHex(digest.data(), digest.size());
  return true;
}

template <class Xof>
bool HashXof(std::FILE* file, size_t out_bytes, std::string* hex) {
  Xof xof;
  if (!Absorb(file, xof)) return false;
  std::vector<uint8_t> out(out_bytes);
  xof.Squeeze(out.data(), out.size());
  *hex = ToHex(out.data(), out.size());
  return true;
}

struct Algorithm {
  const char* name;
  bool (*hash)(std::FILE*, size_t, std::string*);
  size_t default_bits;  // output length; only adjustable for SHAKE
  bool is_xof;
};

const Algorithm kAlgorithms[] = {
    {"sha224", &HashFixed<hwysha::Sha224>, 224, false},
    {"sha256", &HashFixed<hwysha::Sha256>, 256, false},
    {"sha384", &HashFixed<hwysha::Sha384>, 384, false},
    {"sha512", &HashFixed<hwysha::Sha512>, 512, false},
    {"sha512-224", &HashFixed<hwysha::Sha512_224>, 224, false},
    {"sha512-256", &HashFixed<hwysha::Sha512_256>, 256, false},
    {"sha3-224", &HashFixed<hwysha::Sha3_224>, 224, false},
    {"sha3-256", &HashFixed<hwysha::Sha3_256>, 256, false},
    {"sha3-384", &HashFixed<hwysha::Sha3_384>, 384, false},
    {"sha3-512", &HashFixed<hwysha::Sha3_512>, 512, false},
    {"shake128", &HashXof<hwysha::Shake128>, 256, true},
    {"shake256", &HashXof<hwysha::Shake256>, 512, true},
};

void PrintUsage() {
  std::printf(
      "Usage: hwysum [-a ALGORITHM] [-l BITS] [FILE...]\n"
      "       hwysum --info\n\n"
      "Prints checksums in the format of sha256sum. With no FILE, or when\n"
      "FILE is -, reads standard input.\n\n"
      "  -a ALGORITHM  one of:");
  for (const Algorithm& a : kAlgorithms) std::printf(" %s", a.name);
  std::printf(
      "\n                (default: sha256)\n"
      "  -l BITS       output length for shake128/shake256 (multiple of 8)\n"
      "  --info        show version and the code paths used on this CPU\n"
      "  -h, --help    show this help\n");
}

void PrintInfo() {
  std::printf("hwysha %s\n", hwysha::Version());
  std::printf("Highway targets: %s\n", hwysha::HighwayTargets().c_str());
  const struct {
    const char* label;
    hwysha::Kernel kernel;
  } kFamilies[] = {{"SHA-256", hwysha::Kernel::kSha256},
                   {"SHA-512", hwysha::Kernel::kSha512},
                   {"Keccak ", hwysha::Kernel::kKeccak}};
  for (const auto& f : kFamilies) {
    // The active kernel, then all kernels this CPU could use.
    std::string available;
    for (const std::string& name : hwysha::AvailableKernels(f.kernel)) {
      available += available.empty() ? name : ", " + name;
    }
    std::printf("%s kernel:  %-12s (available: %s)\n", f.label,
                hwysha::KernelName(f.kernel), available.c_str());
  }
}

}  // namespace

int main(int argc, char** argv) {
  const Algorithm* algorithm = &kAlgorithms[1];  // sha256
  long bits = 0;
  std::vector<std::string> files;

  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "-h" || arg == "--help") {
      PrintUsage();
      return 0;
    } else if (arg == "--info") {
      PrintInfo();
      return 0;
    } else if (arg == "-a" && i + 1 < argc) {
      const std::string name = argv[++i];
      algorithm = nullptr;
      for (const Algorithm& a : kAlgorithms) {
        if (name == a.name) algorithm = &a;
      }
      if (algorithm == nullptr) {
        std::fprintf(stderr, "hwysum: unknown algorithm '%s'\n", name.c_str());
        return 2;
      }
    } else if (arg == "-l" && i + 1 < argc) {
      bits = std::strtol(argv[++i], nullptr, 10);
    } else if (arg.size() > 1 && arg[0] == '-') {
      std::fprintf(stderr, "hwysum: invalid option '%s'\n", arg.c_str());
      PrintUsage();
      return 2;
    } else {
      files.push_back(arg);
    }
  }

  size_t out_bits = algorithm->default_bits;
  if (bits != 0) {
    if (!algorithm->is_xof || bits < 0 || bits % 8 != 0) {
      std::fprintf(stderr,
                   "hwysum: -l requires shake128/shake256 and a positive "
                   "multiple of 8\n");
      return 2;
    }
    out_bits = static_cast<size_t>(bits);
  }
  if (files.empty()) files.push_back("-");

  int status = 0;
  for (const std::string& name : files) {
    std::FILE* file = nullptr;
    if (name == "-") {
      file = stdin;
#if defined(_WIN32)
      _setmode(_fileno(stdin), _O_BINARY);  // no CR/LF translation
#endif
    } else {
      file = std::fopen(name.c_str(), "rb");
    }
    if (file == nullptr) {
      std::fprintf(stderr, "hwysum: %s: cannot open\n", name.c_str());
      status = 1;
      continue;
    }

    std::string hex;
    const bool ok = algorithm->hash(file, out_bits / 8, &hex);
    if (file != stdin) std::fclose(file);
    if (!ok) {
      std::fprintf(stderr, "hwysum: %s: read error\n", name.c_str());
      status = 1;
      continue;
    }
    std::printf("%s  %s\n", hex.c_str(), name.c_str());
  }
  return status;
}
