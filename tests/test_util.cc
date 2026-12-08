// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

#include "test_util.h"

#include <fstream>
#include <stdexcept>

namespace hwysha_test {
namespace {

int HexValue(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  throw std::invalid_argument(std::string("invalid hex digit: ") + c);
}

std::string Trim(const std::string& s) {
  const char* kSpace = " \t\r\n";
  const size_t begin = s.find_first_not_of(kSpace);
  if (begin == std::string::npos) return std::string();
  const size_t end = s.find_last_not_of(kSpace);
  return s.substr(begin, end - begin + 1);
}

// Splits "name = value" into its parts; returns false if there is no '='.
bool SplitAssignment(const std::string& line, std::string* name,
                     std::string* value) {
  const size_t eq = line.find('=');
  if (eq == std::string::npos) return false;
  *name = Trim(line.substr(0, eq));
  *value = Trim(line.substr(eq + 1));
  return true;
}

}  // namespace

Bytes FromHex(const std::string& hex) {
  if (hex.size() % 2 != 0) throw std::invalid_argument("odd hex length");
  Bytes out(hex.size() / 2);
  for (size_t i = 0; i < out.size(); ++i) {
    out[i] = static_cast<uint8_t>(HexValue(hex[2 * i]) * 16 +
                                  HexValue(hex[2 * i + 1]));
  }
  return out;
}

std::string ToHex(const uint8_t* data, size_t size) {
  static const char kDigits[] = "0123456789abcdef";
  std::string out(2 * size, '0');
  for (size_t i = 0; i < size; ++i) {
    out[2 * i] = kDigits[data[i] >> 4];
    out[2 * i + 1] = kDigits[data[i] & 15];
  }
  return out;
}

Bytes PseudoRandomBytes(size_t size, uint64_t seed) {
  uint64_t x = seed * 0x9E3779B97F4A7C15ull + 1;
  Bytes out(size);
  for (size_t i = 0; i < size; ++i) {
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    out[i] = static_cast<uint8_t>((x * 0x2545F4914F6CDD1Dull) >> 56);
  }
  return out;
}

const std::string& RspRecord::Field(const std::string& name) const {
  const auto it = fields.find(name);
  if (it == fields.end()) throw std::out_of_range("missing field " + name);
  return it->second;
}

std::vector<RspRecord> ReadRspFile(const std::string& relative_path) {
  const std::string path =
      std::string(HWYSHA_VECTORS_DIR) + "/" + relative_path;
  std::ifstream in(path);
  if (!in) throw std::runtime_error("cannot open " + path);

  std::vector<RspRecord> records;
  std::map<std::string, std::string> section;
  RspRecord current;

  auto flush = [&]() {
    if (!current.fields.empty()) {
      current.section = section;
      records.push_back(current);
    }
    current = RspRecord();
  };

  std::string line;
  while (std::getline(in, line)) {
    line = Trim(line);
    if (line.empty()) {
      flush();
      continue;
    }
    if (line[0] == '#') continue;
    std::string name, value;
    if (line[0] == '[') {
      // Section parameter, e.g. "[L = 32]". Lines without '=' are comments.
      flush();
      if (SplitAssignment(line.substr(1, line.size() - 2), &name, &value)) {
        section[name] = value;
      }
      continue;
    }
    if (SplitAssignment(line, &name, &value)) {
      // Some files (SHAKE VariableOut) omit the blank line between records;
      // a repeated field name starts a new record.
      if (current.fields.count(name)) flush();
      current.fields[name] = value;
    }
  }
  flush();
  return records;
}

}  // namespace hwysha_test
