# Security notes

What the `mlkem` and `xwing` packages protect against, what they do not, and what has
actually been checked. Read this before relying on either for anything.

## Status

**Unaudited. Do not use it in production.**

- No independent person has reviewed this code.
- No tool has examined the compiled code for timing leaks.
- Blood is pre-alpha. Its compiler and standard library, including the SHA-3 and X25519 code
  these packages rely on, are themselves unaudited.
- X-Wing is specified in an Internet-Draft, not a finished standard.
- There is no validation of any kind: no FIPS 140, no CAVP certificate.

## What has been checked

Correctness, by comparison with other implementations. `mlkem` reproduces the accumulated
ML-KEM-768 vector in Go's test suite and matches a Python transcription of FIPS 203 that
agrees with kyber-py and OpenSSL. `xwing` reproduces the first vector of the X-Wing draft and
both X-Wing vectors shipped with Go. All 3,255 checks built from the Wycheproof vectors pass,
including the ones that target malformed keys, the rejection path and low-order points.

[testing.md](testing.md) describes each of these and how to repeat it.

## What has not been checked

- NIST's ACVP vectors have not been run.
- X-Wing has no Wycheproof vectors of its own. The X-Wing checks there are built from the
  X25519 vectors and cover that half of the scheme, not the whole.
- The X-Wing draft's text was not available while this was written. Its first test vector was
  reproduced from its known shared secret; its other vectors were not compared, and the
  statements here about the draft's pseudocode are from memory of it.
- The timing of the compiled code. See [Timing](#timing).
- Platforms other than Linux x86-64.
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

The loops and branches that remain depend on public values: the parameter set, lengths, and
the rejection sampling of the public matrix from the public seed.

**This is a property of the source, not a measured property of the program.** A compiler may
turn masked arithmetic back into a branch, and no tool has checked that Blood's does not.
Blood also checks arithmetic for overflow and array indices for range. The indices here are
public and the overflow checks never fire, so neither should leak, but that too is reasoning
and not measurement.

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

`keygen_from_seed` and `encapsulate_deterministic` take the bytes from the caller. A seed or
`m` that is predictable, or reused, gives no security.

## Wiping

The package wipes the long-lived secret working values it holds by name: seeds, the noise
vectors, the decrypted message, and hash outputs that contain key material.

It does not, and cannot, wipe everything. Blood passes arrays by value, so secret polynomials
are copied into callee frames and temporaries that the code has no name for. Treat wiping here
as best effort.

What a function returns is yours to wipe: the `decaps_key` vector, the `shared_secret` array,
and any seed you supplied. [mlkem.md](mlkem.md#wiping-secrets) shows how.

## X-Wing

X-Wing's shared secret is meant to stay secret if either ML-KEM-768 or X25519 does. In this
package the ML-KEM half is `mlkem`, so everything above applies to it. The X25519 half is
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
