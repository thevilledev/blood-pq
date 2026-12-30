# Security notes

What the ML-KEM, ML-DSA and X-Wing packages protect against, what they do not, and what has
actually been checked. Read this before relying on any of them for anything.

## Status

**Unaudited. Do not use it in production.**

- No independent review has been done.
- Constant-time execution of the compiled packages has not been verified.
- Blood is pre-alpha (pinned to 0.0.28). Its compiler and standard library, including the SHA-3
  and X25519 code these packages rely on, are themselves unaudited.
- X-Wing is specified in an Internet-Draft, not a finished standard.
- There is no validation of any kind: no FIPS 140, no CAVP certificate.

## What has been checked

Correctness, by comparison with standard vector suites and independent implementations:

- **NIST ACVP** (`usnistgov/ACVP-Server` v1.1.0.40):
  - `ML-KEM-keyGen-FIPS203`: 75 run, 75 passed, 0 skipped (ML-KEM-512/768/1024).
  - `ML-KEM-encapDecap-FIPS203`: 165 run, 165 passed, 0 skipped (encap, decap, encapsKeyCheck,
    decapsKeyCheck across ML-KEM-512/768/1024).
  - `ML-DSA-keyGen-FIPS204`: 75 run, 75 passed, 0 skipped (ML-DSA-44/65/87).
  - `ML-DSA-sigGen-FIPS204`: 90 run, 90 passed, 270 skipped (deterministic and hedged pure
    external interface across ML-DSA-44/65/87; skipped groups are HashML-DSA pre-hash and
    internal/external-mu interfaces).
  - `ML-DSA-sigVer-FIPS204`: 45 run, 45 passed, 135 skipped (pure external interface across
    ML-DSA-44/65/87; skipped groups are HashML-DSA pre-hash and internal/external-mu
    interfaces).
- **Wycheproof** (`C2SP/wycheproof` `testvectors_v1`):
  - ML-KEM-512/768/1024: 1,701 run, 1,701 passed, 0 skipped.
  - ML-DSA-44/65/87 (`sign_seed`, `sign_noseed`, `verify`): 1,093 run, 1,093 passed, 69 skipped
    (379 run, 379 passed, 27 skipped for ML-DSA-87; skipped vectors use the internal
    external-mu interface without `msg`).
  - X25519 and X-Wing: 1,554 run, 1,554 passed, 0 skipped.
- **Independent implementation agreement:**
  - `mlkem`: Go `crypto/mlkem`, `kyber-py`, and OpenSSL.
  - `mldsa`: `dilithium-py 1.5.1` on 300 random inputs (60 keyGen, 60 deterministic sigGen,
    60 hedged sigGen, 120 sigVer including 1-bit flipped rejections and the 33-byte context
    `COMPSIG-MLDSA87-ECDSA-P384-SHA512`) across ML-DSA-44, ML-DSA-65 and ML-DSA-87.
  - `xwing`: X-Wing draft first vector and both Go `crypto/hpke` vectors.

[testing.md](testing.md) describes each of these and how to repeat it.

### Targeted ML-KEM regression checks

For [issue #2](https://github.com/thevilledev/blood-pq/issues/2), all three parameter sets
were checked in Linux x86-64 release builds under Docker emulation on macOS arm64
with Blood 0.0.28 and Clang 18.1.3.

- The original stack probe found no complete 512-byte `mu` pattern before encapsulation,
  after encapsulation or after decapsulation. The probe cannot rule out partial copies.
- A reproduction of the reported Valgrind procedure used Blood's Memcheck shim with the
  message and secret portions of the decapsulation key marked undefined. Memcheck 3.22.0
  flagged the bit counts in `sample_poly_cbd`. After the [bounded sums](design.md#sampling)
  switched to `wrapping_add`, each run reported zero errors. The reporter's original
  Valgrind driver was unavailable.

These results cover the fixed inputs in [PR #4](https://github.com/thevilledev/blood-pq/pull/4).
They do not establish constant-time execution or complete erasure.

## What has not been checked

- **Compiled-code constant-time verification.** The workspace has no automated `binsec` or
  `ctgrind` checks.
- **HashML-DSA and internal/external-mu ML-DSA interfaces** are not implemented and their ACVP
  and Wycheproof vectors are skipped.
- X-Wing has no Wycheproof vectors of its own. The X-Wing checks there are built from the
  X25519 vectors and cover that half of the scheme, not the whole.
- The X-Wing draft's text was not available while `xwing` was written. Its first test vector
  was reproduced from its known shared secret; its other vectors were not compared.
- The stack and Memcheck regressions on other targets.
- Fault attacks, power analysis and other physical attacks. Nothing here defends against them.

## Timing

The source is written so that nothing secret decides a branch, a table index, a loop count or
the operand of a division instruction:

- Reduction modulo q and Compress use a multiply and a shift, never `/` or `%`. This is the
  leak behind the KyberSlash attacks on Kyber implementations.
- Corrections after reduction are masked, using `std.crypto.ct_mask_u64`.
- Noise sampling only adds and subtracts bits.
- Decapsulation computes both the real and the stand-in secret, compares ciphertexts without
  an early exit, and selects with `std.crypto.ct_copy_if`.
- In `mldsa`, reduction modulo `q = 8380417` uses Solinas reduction and masked correction;
  `Power2Round`, `Decompose`, `MakeHint` and `UseHint` use reciprocal multiplication and bit
  masks, never `/` or `%`.
- In `mldsa` signing, the number of rejection-sampling attempts varies (as FIPS 204 specifies),
  and each attempt evaluates all four rejection conditions (`||z||_inf`, `||r0||_inf`,
  `||ct0||_inf`, and hint count) and combines them before checking whether to retry, avoiding
  secret-dependent early exits that would leak which condition failed. If `kappa + l > 65535`,
  signing fails closed with `Error.SigningExhausted` rather than wrapping the 16-bit nonce.
- In `mldsa` key generation, `rej_bounded_poly` (FIPS 204 Algorithm 31) branches only on
  whether a uniform SHAKE256 nibble is rejected (`>= 15` for `eta = 2`, or `>= 9` for
  `eta = 4`). Because the SHAKE256 output nibbles are uniform and independent, the rejection
  predicate is statistically independent of the accepted secret coefficients; the accepted
  nibble-to-coefficient mapping (`mod5_under15` and `fq_from_i32`) is branchless.

The loops and branches that remain depend on public values: the parameter set, lengths, the
rejection sampling of the public matrix from the public seed, and the number of ML-DSA signing
attempts.

Blood can emit overflow checks even when the arithmetic is in range. The Valgrind report
identified checks involving secret operands in ML-KEM's `fq_sub` and `compress`. Both now
use `@overflow(wrap)`. The [input bounds](design.md#dividing-by-q-without-dividing) ensure
the results fit. A compiler can still turn masked arithmetic into a branch, so the source
alone cannot guarantee constant-time execution.

## Input checking

FIPS 203 §7 requires checks on everything that arrives from outside, and `mlkem` runs them on
every call. An encapsulation key must be the right length for the set and hold only numbers
below q, or the call fails with `BadEncapsKey`. A decapsulation key must be the right length
and its stored hash must match its stored encapsulation key, or the call fails with
`BadDecapsKey`. A ciphertext must be the right length, or the call fails with `BadCiphertext`.

These errors depend only on public properties of the inputs.

The decapsulation key check catches truncation and accidental damage. It cannot tell whether
the secret part of an imported key is the right one for its public part.

## Wrong ciphertexts

A ciphertext of the right length never makes `decapsulate` fail. If it was not produced by an
honest `encapsulate` to the matching key, the result is a stand-in secret derived from the
key's hidden value `z` and the ciphertext. It is unpredictable to anyone without the key and
is the same each time for the same ciphertext.

This is deliberate. An error would tell an attacker which of their modified ciphertexts
decrypt cleanly, which is enough to recover the key over many tries.

For the caller it means: **a returned secret is not evidence that the ciphertext was
genuine.** Use the secret with an authenticated cipher or a key-confirmation step, and treat a
failure there as the sign of a bad ciphertext.

## Randomness

`keygen` draws 64 bytes and `encapsulate` draws 32 from `std.sys.Random`, the operating
system's generator, and fail if it returns fewer. The security of every key and every shared
secret rests on those bytes.

`mlkem_core` has no host capabilities. Its `keygen_from_seed` and `encapsulate_deterministic`
take the bytes from the caller. Use unpredictable seeds and fresh, uniformly random `m`
values. The full `mlkem` package delegates its deterministic calls to this same code.

## Wiping

The packages wipe the long-lived secret working values they hold by name: seeds, ML-KEM noise
vectors, decrypted messages, ML-DSA `s1`, `s2`, `t0`, `y`, every rejected `z` vector, `r0`,
`cs1`, `cs2`, `ct0`, `rho_prime`, `K`, and hash outputs that contain key material.

ML-KEM adds the message to the ciphertext polynomial one bit at a time during encapsulation
and re-encryption. This avoids creating the 512-byte `mu` array reported in issue #2.
Decryption packs the message directly into the hash input, which is wiped after re-encryption.

Wiping is best effort. The compiler can still create copies in registers, stack frames and
other temporaries that the code has no name for.

What a function returns is yours to wipe: the `decaps_key` vector, the `shared_secret` array,
the ML-DSA `seed` array, and any expanded secret key or seed you supplied.
[mlkem.md](mlkem.md#wiping-secrets) and [mldsa.md](mldsa.md#wiping-secrets) show how.

## X-Wing

X-Wing's shared secret is meant to stay secret if either ML-KEM-768 or X25519 does. In this
package the ML-KEM half is `mlkem_core`, so everything above applies to it. The X25519 half is
Blood's standard library; this package has not examined that code, though it passes every
Wycheproof X25519 vector. The two secrets are hashed together with the one-time X25519 public
key, the receiver's X25519 public key and a fixed label.

A wrong ciphertext gives a wrong secret and no error, exactly as with ML-KEM. Damage to
either half of the ciphertext changes the result.

Low-order X25519 points are refused, in an encapsulation key (`BadEncapsKey`) and in a
ciphertext (`BadCiphertext`). There are a handful of them, all public, and each sends every
secret to the same all-zero result, so accepting one would leave the X25519 half contributing
nothing. Because the result is zero whatever the secret, the error reveals nothing about a
key. The draft's pseudocode has no such check; honest parties never notice the difference.

The 32-byte decapsulation key is expanded into both key pairs on every call. Those working
copies are wiped, within the limits described under [Wiping](#wiping).

## What these schemes do not give you

- **Authentication.** Nothing proves who published an encapsulation key or who sent a
  ciphertext. Sign or pin the key.
- **Forward secrecy by itself.** Anyone who later obtains a decapsulation key can recover
  every secret ever encapsulated to it. Use fresh key pairs per session if that matters.
- **A hedge against ML-KEM being broken, if you use `mlkem` alone.** The lattice problems
  behind it are far younger than elliptic curves. That hedge is what `xwing` is for.

## Reporting a problem

Open an issue on the repository, or contact the maintainer privately if the problem should not
be public yet.
