// Copyright 2026 The hwysha Authors
// SPDX-License-Identifier: Apache-2.0

// cSHAKE, KMAC and TupleHash (SP 800-185): the NIST samples and further
// vectors from an independent implementation (sp800_185_vectors.inc), with
// every Keccak kernel, plus the behaviour of the API.

#include <array>
#include <cstring>
#include <string>
#include <vector>

#include "doctest.h"
#include "hwysha/hwysha.h"
#include "kernel_util.h"
#include "test_util.h"

namespace hwysha_test {
namespace {

struct CShakeVector {
  const char* comment;
  int bits;
  size_t x_len;
  const char* s;
  size_t s_size;
  const char* n;
  size_t n_size;
  size_t out_len;
  const char* expected;
};

struct KmacVector {
  const char* comment;
  int bits;
  size_t key_len;
  size_t x_len;
  const char* s;
  size_t s_size;
  size_t out_len;
  bool xof;
  const char* expected;
};

struct TupleHashVector {
  const char* comment;
  int bits;
  std::vector<size_t> element_lens;
  const char* s;
  size_t s_size;
  size_t out_len;
  bool xof;
  const char* expected;
};

#include "sp800_185_vectors.inc"

// The inputs as tools/gen_sp800_185_vectors.py describes them.
Bytes Sequence(size_t size, uint8_t start) {
  Bytes out(size);
  for (size_t i = 0; i < size; ++i) out[i] = static_cast<uint8_t>(start + i);
  return out;
}
Bytes Message(size_t size) { return Sequence(size, 0); }
Bytes Key(size_t size) { return Sequence(size, 0x40); }
Bytes Element(size_t j, size_t size) {
  return Sequence(size, static_cast<uint8_t>(0x10 * j));
}

// Absorbs `data` in chunks of `chunk` bytes.
template <class Xof>
void UpdateInChunks(Xof& xof, const Bytes& data, size_t chunk) {
  for (size_t pos = 0; pos < data.size(); pos += chunk) {
    const size_t n = data.size() - pos < chunk ? data.size() - pos : chunk;
    xof.Update(data.data() + pos, n);
  }
}

// Reads `size` bytes in pieces of 1, 13, and the rest.
template <class Xof>
Bytes SqueezeInPieces(Xof& xof, size_t size) {
  Bytes out(size);
  size_t pos = 0;
  for (size_t piece : {size_t{1}, size_t{13}, size}) {
    const size_t n = size - pos < piece ? size - pos : piece;
    xof.Squeeze(out.data() + pos, n);
    pos += n;
  }
  return out;
}

std::string_view View(const char* s, size_t size) { return {s, size}; }

// ---------------------------------------------------------------- vectors

template <size_t kBits>
void CheckCShake(const CShakeVector& v) {
  const Bytes x = Message(v.x_len);
  const std::string_view s = View(v.s, v.s_size), n = View(v.n, v.n_size);

  Bytes one_shot(v.out_len);
  hwysha::CShake<kBits>::Hash(x.data(), x.size(), one_shot.data(),
                              one_shot.size(), s, n);
  CHECK(ToHex(one_shot) == v.expected);

  hwysha::CShake<kBits> xof(s, n);
  UpdateInChunks(xof, x, 7);
  CHECK(ToHex(SqueezeInPieces(xof, v.out_len)) == v.expected);
}

template <size_t kBits>
void CheckKmac(const KmacVector& v) {
  const Bytes key = Key(v.key_len), x = Message(v.x_len);
  const std::string_view s = View(v.s, v.s_size);

  hwysha::Kmac<kBits> mac(key.data(), key.size(), s);
  UpdateInChunks(mac, x, 7);
  if (v.xof) {
    CHECK(ToHex(SqueezeInPieces(mac, v.out_len)) == v.expected);
    return;
  }
  Bytes out(v.out_len);
  mac.Final(out.data(), out.size());
  CHECK(ToHex(out) == v.expected);

  hwysha::Kmac<kBits>::Mac(key.data(), key.size(), x.data(), x.size(),
                           out.data(), out.size(), s);
  CHECK(ToHex(out) == v.expected);

  // Final() reset the object to the keyed start: verify the same message.
  mac.Update(x.data(), x.size());
  CHECK(mac.Verify(out.data(), out.size()) == (out.size() >= 4));
  out[out.size() / 2] ^= 0x01;
  mac.Update(x.data(), x.size());
  CHECK_FALSE(mac.Verify(out.data(), out.size()));
}

template <size_t kBits>
void CheckTupleHash(const TupleHashVector& v) {
  hwysha::TupleHash<kBits> h(View(v.s, v.s_size));
  for (size_t j = 0; j < v.element_lens.size(); ++j) {
    const Bytes e = Element(j, v.element_lens[j]);
    h.Add(e.data(), e.size());
  }
  if (v.xof) {
    CHECK(ToHex(SqueezeInPieces(h, v.out_len)) == v.expected);
    return;
  }
  Bytes out(v.out_len);
  h.Final(out.data(), out.size());
  CHECK(ToHex(out) == v.expected);
}

TEST_CASE("cSHAKE: SP 800-185 samples and further vectors") {
  ForEachKernel(hwysha::Kernel::kKeccak, [] {
    for (const CShakeVector& v : kCShakeVectors) {
      CAPTURE(v.comment);
      CAPTURE(v.bits);
      if (v.bits == 128) {
        CheckCShake<128>(v);
      } else {
        CheckCShake<256>(v);
      }
    }
  });
}

TEST_CASE("KMAC and KMACXOF: SP 800-185 samples and further vectors") {
  ForEachKernel(hwysha::Kernel::kKeccak, [] {
    for (const KmacVector& v : kKmacVectors) {
      CAPTURE(v.comment);
      CAPTURE(v.bits);
      if (v.bits == 128) {
        CheckKmac<128>(v);
      } else {
        CheckKmac<256>(v);
      }
    }
  });
}

TEST_CASE("TupleHash and TupleHashXOF: SP 800-185 samples and more") {
  ForEachKernel(hwysha::Kernel::kKeccak, [] {
    for (const TupleHashVector& v : kTupleHashVectors) {
      CAPTURE(v.comment);
      CAPTURE(v.bits);
      if (v.bits == 128) {
        CheckTupleHash<128>(v);
      } else {
        CheckTupleHash<256>(v);
      }
    }
  });
}

// ---------------------------------------------------------------- the API

TEST_CASE_TEMPLATE("cSHAKE with empty N and S is SHAKE", Pair,
                   std::pair<hwysha::CShake128, hwysha::Shake128>,
                   std::pair<hwysha::CShake256, hwysha::Shake256>) {
  const Bytes msg = PseudoRandomBytes(500, 1);
  Bytes expected(300), actual(300);
  Pair::second_type::Hash(msg.data(), msg.size(), expected.data(),
                          expected.size());
  Pair::first_type::Hash(msg.data(), msg.size(), actual.data(), actual.size());
  CHECK(actual == expected);

  // A non-empty S changes the output.
  Pair::first_type::Hash(msg.data(), msg.size(), actual.data(), actual.size(),
                         "S");
  CHECK(actual != expected);
}

TEST_CASE_TEMPLATE("cSHAKE: Reset() keeps S; copies are independent", Xof,
                   hwysha::CShake128, hwysha::CShake256) {
  const Bytes a = PseudoRandomBytes(300, 2), b = PseudoRandomBytes(50, 3);
  Bytes expected(64);
  Xof::Hash(a.data(), a.size(), expected.data(), expected.size(), "app");

  Xof xof("app");
  xof.Update(b.data(), b.size());
  Bytes junk(10);
  xof.Squeeze(junk.data(), junk.size());
  xof.Reset();
  xof.Update(a.data(), 100);
  Xof copy = xof;
  copy.Update(b.data(), b.size());  // must not affect `xof`
  xof.Update(a.data() + 100, a.size() - 100);
  Bytes out(64);
  xof.Squeeze(out.data(), out.size());
  CHECK(out == expected);
}

TEST_CASE_TEMPLATE("KMAC: Final() and Verify() reset to the keyed state", Mac,
                   hwysha::Kmac128, hwysha::Kmac256) {
  const Bytes key = PseudoRandomBytes(32, 4);
  const Bytes m1 = PseudoRandomBytes(200, 5), m2 = PseudoRandomBytes(10, 6);
  std::array<uint8_t, 32> t1, t2;
  Mac::Mac(key.data(), key.size(), m1.data(), m1.size(), t1.data(),
           t1.size(), "S");
  Mac::Mac(key.data(), key.size(), m2.data(), m2.size(), t2.data(),
           t2.size(), "S");

  Mac mac(key.data(), key.size(), "S");
  CHECK(mac.Update(m1.data(), m1.size()).template Final<32>() == t1);
  CHECK(mac.Update(m2.data(), m2.size()).template Final<32>() == t2);
  mac.Update(m1.data(), m1.size());
  CHECK(mac.Verify(t1.data(), t1.size()));
  mac.Update(m1.data(), m1.size());
  CHECK_FALSE(mac.Verify(t2.data(), t2.size()));
  CHECK(mac.Update(m2.data(), m2.size()).template Final<32>() == t2);

  // Reset() discards the message, not the key.
  mac.Update(m2.data(), m2.size());
  mac.Reset();
  CHECK(mac.Update(m1.data(), m1.size()).template Final<32>() == t1);

  // A copy carries the key and the message so far.
  mac.Update(m1.data(), 50);
  Mac copy = mac;
  mac.Update(m2.data(), m2.size());  // must not affect the copy
  copy.Update(m1.data() + 50, m1.size() - 50);
  CHECK(copy.template Final<32>() == t1);

  // The key as a string_view is the same key.
  const std::string key_string(key.begin(), key.end());
  Mac from_string(key_string, "S");
  CHECK(from_string.Update(m1.data(), m1.size()).template Final<32>() == t1);
}

TEST_CASE_TEMPLATE("KMAC: key, S, output length and mode all matter", Mac,
                   hwysha::Kmac128, hwysha::Kmac256) {
  const Bytes key = PseudoRandomBytes(32, 7), msg = PseudoRandomBytes(64, 8);
  auto tag = [&](const Bytes& k, std::string_view s, size_t size) {
    Bytes out(size);
    Mac::Mac(k.data(), k.size(), msg.data(), msg.size(), out.data(),
             out.size(), s);
    return out;
  };
  const Bytes base = tag(key, "S", 32);
  Bytes other_key = key;
  other_key[0] ^= 1;
  CHECK(tag(other_key, "S", 32) != base);
  CHECK(tag(key, "T", 32) != base);
  // L is part of the input: a longer tag does not start with the shorter.
  const Bytes longer = tag(key, "S", 64);
  CHECK(Bytes(longer.begin(), longer.begin() + 32) != base);
  // KMACXOF differs from KMAC.
  Mac xof(key.data(), key.size(), "S");
  xof.Update(msg.data(), msg.size());
  Bytes xof_out(32);
  xof.Squeeze(xof_out.data(), xof_out.size());
  CHECK(xof_out != base);
}

TEST_CASE("KMAC: Verify() rejects tags shorter than 32 bits") {
  const Bytes key = PseudoRandomBytes(16, 9);
  hwysha::Kmac128 mac(key.data(), key.size());
  // The correct 3-byte tag of the empty message is still rejected.
  std::array<uint8_t, 3> tag3;
  mac.Final(tag3.data(), tag3.size());
  CHECK_FALSE(mac.Verify(tag3.data(), tag3.size()));
  CHECK_FALSE(mac.Verify(nullptr, 0));
  std::array<uint8_t, 4> tag4;
  mac.Final(tag4.data(), tag4.size());
  CHECK(mac.Verify(tag4.data(), tag4.size()));
  // Long tags are compared in pieces.
  Bytes tag300(300);
  mac.Final(tag300.data(), tag300.size());
  CHECK(mac.Verify(tag300.data(), tag300.size()));
  tag300[299] ^= 0x80;
  CHECK_FALSE(mac.Verify(tag300.data(), tag300.size()));
}

TEST_CASE_TEMPLATE("TupleHash: element boundaries count", Hash,
                   hwysha::TupleHash128, hwysha::TupleHash256) {
  std::array<uint8_t, 32> a, b, c;
  Hash::Hash({"ab", "c"}, a.data(), a.size());
  Hash::Hash({"a", "bc"}, b.data(), b.size());
  Hash::Hash({"abc"}, c.data(), c.size());
  CHECK(a != b);
  CHECK(a != c);
  CHECK(b != c);

  // Add() in sequence is the same as the one-shot; Final() resets.
  Hash h;
  CHECK(h.Add("ab").Add("c").template Final<32>() == a);
  CHECK(h.Add("a").Add("bc").template Final<32>() == b);
  h.Add("junk");
  h.Reset();
  CHECK(h.Add("abc").template Final<32>() == c);

  // An empty element is an element.
  std::array<uint8_t, 32> empty_tuple, one_empty;
  Hash::Hash({}, empty_tuple.data(), empty_tuple.size());
  Hash::Hash({""}, one_empty.data(), one_empty.size());
  CHECK(empty_tuple != one_empty);
}

}  // namespace
}  // namespace hwysha_test
