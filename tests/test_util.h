// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// Helpers for the test suite: hex conversion, a deterministic pseudo-random
// generator and a reader for NIST CAVP ".rsp" response files.

#ifndef HWYSHA_TESTS_TEST_UTIL_H_
#define HWYSHA_TESTS_TEST_UTIL_H_

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace hwysha_test {

using Bytes = std::vector<uint8_t>;

/// Decodes a hex string ("0a1B") into bytes. Throws on malformed input.
Bytes FromHex(const std::string& hex);

/// Encodes bytes as lowercase hex.
std::string ToHex(const uint8_t* data, size_t size);
template <class Container>
std::string ToHex(const Container& c) {
  return ToHex(c.data(), c.size());
}

/// Deterministic test data (xorshift64*); not cryptographically secure.
Bytes PseudoRandomBytes(size_t size, uint64_t seed);

/// One record of a CAVP response file.
///
/// A response file is a sequence of "[name = value]" section headers and
/// blank-line separated records of "name = value" lines, e.g.
///
///     [L = 32]
///
///     Len = 8
///     Msg = d3
///     MD = 28969c...
///
/// Each record carries a copy of the section parameters in effect.
struct RspRecord {
  std::map<std::string, std::string> fields;   // "Len" -> "8"
  std::map<std::string, std::string> section;  // "L" -> "32"

  /// Returns the field, throwing if it does not exist.
  const std::string& Field(const std::string& name) const;
  bool Has(const std::string& name) const { return fields.count(name) != 0; }
};

/// Reads `relative_path` below the test vector directory. Throws if the
/// file cannot be opened.
std::vector<RspRecord> ReadRspFile(const std::string& relative_path);

}  // namespace hwysha_test

#endif  // HWYSHA_TESTS_TEST_UTIL_H_
