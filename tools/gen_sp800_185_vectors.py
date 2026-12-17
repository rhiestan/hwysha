#!/usr/bin/env python3
# Copyright 2026 The hwysha Authors
# SPDX-License-Identifier: Apache-2.0

"""Generates tests/sp800_185_vectors.inc with PyCryptodome.

PyCryptodome (https://www.pycryptodome.org) is an implementation of
cSHAKE, KMAC and TupleHash independent of hwysha, tested against the NIST
SP 800-185 samples. It has no KMACXOF and TupleHashXOF; those are built
here from its cSHAKE and its own encoding functions, as SP 800-185
defines them.

All inputs are byte sequences, so a vector stores lengths only:
  message X:   x_len bytes 00 01 02 ... (mod 256)
  key K:       key_len bytes 40 41 42 ... (mod 256)
  element j:   bytes 10*j, 10*j+1, ... (mod 256), of the given lengths
These are exactly the inputs of the NIST samples, which come first.

Usage: python3 tools/gen_sp800_185_vectors.py > tests/sp800_185_vectors.inc
"""

from Crypto.Hash import KMAC128, KMAC256, TupleHash128, TupleHash256
from Crypto.Hash import cSHAKE128, cSHAKE256
from Crypto.Hash.cSHAKE128 import _bytepad, _encode_str, _right_encode

CSHAKE = {128: cSHAKE128, 256: cSHAKE256}
KMAC = {128: KMAC128, 256: KMAC256}
TUPLE = {128: TupleHash128, 256: TupleHash256}
RATE = {128: 168, 256: 136}


def seq(n, start):
    return bytes((start + i) % 256 for i in range(n))


def element(j, n):
    return seq(n, 0x10 * j)


def cshake(bits, x_len, s, n, out_len):
    return CSHAKE[bits]._new(seq(x_len, 0), s, n).read(out_len)


def kmac(bits, key_len, x_len, s, out_len, xof):
    """KMAC from cSHAKE (SP 800-185, 4.3); checked against PyCryptodome's
    KMAC where that accepts the parameters (key >= 16, output >= 8 bytes)."""
    key, x = seq(key_len, 0x40), seq(x_len, 0)
    h = CSHAKE[bits]._new(_bytepad(_encode_str(key), RATE[bits]), s, b"KMAC")
    h.update(x)
    h.update(_right_encode(0 if xof else 8 * out_len))
    out = h.read(out_len)
    if not xof and key_len >= 16 and out_len >= 8:
        assert out == KMAC[bits].new(key=key, data=x, mac_len=out_len,
                                     custom=s).digest()
    return out


def tuple_hash(bits, lens, s, out_len, xof):
    """TupleHash from cSHAKE (SP 800-185, 5.3); checked against
    PyCryptodome's TupleHash where that accepts the output length."""
    h = CSHAKE[bits]._new(b"", s, b"TupleHash")
    for j, n in enumerate(lens):
        h.update(_encode_str(element(j, n)))
    h.update(_right_encode(0 if xof else 8 * out_len))
    out = h.read(out_len)
    if not xof and out_len >= 8:
        t = TUPLE[bits].new(digest_bytes=out_len, custom=s)
        for j, n in enumerate(lens):
            t.update(element(j, n))
        assert out == t.digest()
    return out


EMAIL = b"Email Signature"
TAGGED = b"My Tagged Application"
TUPLE_APP = b"My Tuple App"
LONG_S = bytes(range(256)) * 2  # 512 bytes: the prefix spans blocks

# (comment, bits, x_len, S, N, out_len)
CSHAKE_VECTORS = [
    ("NIST sample #1", 128, 4, EMAIL, b"", 32),
    ("NIST sample #2", 128, 200, EMAIL, b"", 32),
    ("NIST sample #3", 256, 4, EMAIL, b"", 64),
    ("NIST sample #4", 256, 200, EMAIL, b"", 64),
    ("function name only", 128, 10, b"", b"my function", 40),
    ("function name and S", 256, 300, b"abc", b"my function", 200),
    ("S of 32 bytes: 2-byte length", 128, 0, b"S" * 32, b"", 32),
    ("S of 512 bytes: prefix spans blocks", 128, 500, LONG_S, b"", 32),
    ("S of 512 bytes: prefix spans blocks", 256, 500, LONG_S, b"", 64),
    ("S fills the first block exactly", 128, 1, b"x" * 161, b"", 32),
    ("S fills the first block exactly", 256, 1, b"x" * 129, b"", 32),
]

# (comment, bits, key_len, x_len, S, out_len, xof)
KMAC_VECTORS = [
    ("NIST sample #1", 128, 32, 4, b"", 32, False),
    ("NIST sample #2", 128, 32, 4, TAGGED, 32, False),
    ("NIST sample #3", 128, 32, 200, TAGGED, 32, False),
    ("NIST sample #4", 256, 32, 4, TAGGED, 64, False),
    ("NIST sample #5", 256, 32, 200, b"", 64, False),
    ("NIST sample #6", 256, 32, 200, TAGGED, 64, False),
    ("NIST KMACXOF sample #1", 128, 32, 4, b"", 32, True),
    ("NIST KMACXOF sample #2", 128, 32, 4, TAGGED, 32, True),
    ("NIST KMACXOF sample #3", 128, 32, 200, TAGGED, 32, True),
    ("NIST KMACXOF sample #4", 256, 32, 4, TAGGED, 64, True),
    ("NIST KMACXOF sample #5", 256, 32, 200, b"", 64, True),
    ("NIST KMACXOF sample #6", 256, 32, 200, TAGGED, 64, True),
    ("empty key and message", 128, 0, 0, b"", 32, False),
    ("key fills the key block exactly", 128, 163, 10, b"", 32, False),
    ("key spans two blocks", 256, 300, 10, TAGGED, 32, False),
    ("1-byte output", 128, 16, 10, b"", 1, False),
    ("L = 2048: 2-byte right_encode", 256, 32, 10, b"", 256, False),
    ("long output", 128, 32, 1000, LONG_S, 500, False),
    ("long XOF output", 256, 32, 1000, b"", 500, True),
]

# (comment, bits, element lengths, S, out_len, xof)
TUPLE_VECTORS = [
    ("NIST sample #1", 128, [3, 6], b"", 32, False),
    ("NIST sample #2", 128, [3, 6], TUPLE_APP, 32, False),
    ("NIST sample #3", 128, [3, 6, 9], TUPLE_APP, 32, False),
    ("NIST sample #4", 256, [3, 6], b"", 64, False),
    ("NIST sample #5", 256, [3, 6], TUPLE_APP, 64, False),
    ("NIST sample #6", 256, [3, 6, 9], TUPLE_APP, 64, False),
    ("NIST TupleHashXOF sample #1", 128, [3, 6], b"", 32, True),
    ("NIST TupleHashXOF sample #2", 128, [3, 6], TUPLE_APP, 32, True),
    ("NIST TupleHashXOF sample #3", 128, [3, 6, 9], TUPLE_APP, 32, True),
    ("NIST TupleHashXOF sample #4", 256, [3, 6], b"", 64, True),
    ("NIST TupleHashXOF sample #5", 256, [3, 6], TUPLE_APP, 64, True),
    ("NIST TupleHashXOF sample #6", 256, [3, 6, 9], TUPLE_APP, 64, True),
    ("empty tuple", 128, [], b"", 32, False),
    ("one empty element", 128, [0], b"", 32, False),
    ("two empty elements", 128, [0, 0], b"", 32, False),
    ("boundaries count: (3, 6)", 256, [3, 6], b"", 32, False),
    ("boundaries count: (4, 5)", 256, [4, 5], b"", 32, False),
    ("32-byte element: 2-byte length", 128, [32, 31, 33], b"", 32, False),
    ("8192-byte element: 3-byte length", 256, [8192, 1], TUPLE_APP, 64, False),
    ("many elements, long XOF output", 128, list(range(40)), b"", 300, True),
]


def c_string(b):
    """Plain text stays readable; anything else is escaped byte by byte."""
    if all(0x20 <= c < 0x7F and c not in b'"\\?' for c in b):
        return '"' + b.decode() + '"'
    return '"' + "".join("\\x%02x" % c for c in b) + '"'


def c_bytes(b):
    """A string literal plus its length (strings may contain NUL)."""
    return "%s, %d" % (c_string(b), len(b))


def main():
    print("// Generated by tools/gen_sp800_185_vectors.py with PyCryptodome;")
    print("// do not edit. See that script for how inputs are encoded.")
    print()
    print("// {comment, bits, x_len, S, S size, N, N size, out_len, expected}")
    print("const CShakeVector kCShakeVectors[] = {")
    for comment, bits, x_len, s, n, out_len in CSHAKE_VECTORS:
        out = cshake(bits, x_len, s, n, out_len)
        print('    {"%s", %d, %d, %s, %s, %d,\n     "%s"},' %
              (comment, bits, x_len, c_bytes(s), c_bytes(n), out_len,
               out.hex()))
    print("};")
    print()
    print("// {comment, bits, key_len, x_len, S, S size, out_len, xof, "
          "expected}")
    print("const KmacVector kKmacVectors[] = {")
    for comment, bits, key_len, x_len, s, out_len, xof in KMAC_VECTORS:
        out = kmac(bits, key_len, x_len, s, out_len, xof)
        print('    {"%s", %d, %d, %d, %s, %d, %s,\n     "%s"},' %
              (comment, bits, key_len, x_len, c_bytes(s), out_len,
               "true" if xof else "false", out.hex()))
    print("};")
    print()
    print("// {comment, bits, element lengths, S, S size, out_len, xof, "
          "expected}")
    print("const TupleHashVector kTupleHashVectors[] = {")
    for comment, bits, lens, s, out_len, xof in TUPLE_VECTORS:
        out = tuple_hash(bits, lens, s, out_len, xof)
        print('    {"%s", %d, {%s}, %s, %d, %s,\n     "%s"},' %
              (comment, bits, ", ".join(str(n) for n in lens), c_bytes(s),
               out_len, "true" if xof else "false", out.hex()))
    print("};")


if __name__ == "__main__":
    main()
