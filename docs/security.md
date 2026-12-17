# Security notes

## What hwysha provides

- Correct implementations of FIPS 180-4 and FIPS 202, validated against the
  complete NIST CAVP byte-oriented vectors on every supported platform, and
  of SP 800-185 (cSHAKE, KMAC, TupleHash), validated against the NIST
  samples and an independent implementation.
- **Constant-time tag check.** `Kmac::Verify()` compares the whole tag
  without early exit, and rejects tags shorter than 32 bits.
- **No data-dependent branches or memory accesses.** SHA-2 and Keccak are
  built only from additions, rotations and bitwise logic on fixed indices,
  so the time per block does not depend on the data being hashed. (The
  total time naturally depends on the message *length*.)
- **State wiping.** Hasher destructors overwrite the chaining value and
  any buffered input using volatile stores, which the optimizer may not
  remove. The temporary digest buffer in `Final()` is wiped the same way.

## What it does not provide (by design)

- **Not a password hash.** SHA-2 and SHA-3 are fast on purpose. For
  passwords use Argon2id, scrypt or bcrypt.
- **Plain hashes are not MACs.** `SHA-256(key || message)` is vulnerable
  to length-extension attacks for SHA-2 (not for SHA-3). Use KMAC
  (included) or HMAC (RFC 2104; hwysha does not include HMAC yet).
- **No protection against physical side channels** (power analysis,
  fault injection).
- **Stack residue.** The kernels' message schedule (`W[]`) lives on the stack
  and is not wiped, as in OpenSSL and most other libraries. Wiping it
  would cost several percent of throughput.

## Algorithm choice

| Need | Recommended |
|------|-------------|
| General purpose, broad interoperability | SHA-256 |
| 64-bit CPUs without SHA-NI, longer digest | SHA-512 or SHA-512/256 |
| Immunity to length extension | SHA-512/256, SHA3-256 |
| Variable-length output, key derivation from a seed | SHAKE256, or cSHAKE256 with a customization string per use |
| Message authentication code, keyed PRF | KMAC256 (key of at least 32 bytes) |
| Hash of several fields or a transcript | TupleHash256 |

SHA-224 and SHA3-224 provide only 112 bits of collision resistance.

## Reporting vulnerabilities

Please report security issues privately via GitHub's
"Report a vulnerability" (Security tab) rather than a public issue.
