# mldsa API reference

Everything is in the `mldsa` namespace. Blood has no imports: once the package is added to
your project, write `mldsa.keygen(...)` and so on.

This package implements pure ML-DSA from [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
(Algorithms 1 to 3 and 6 to 40). HashML-DSA (pre-hash ML-DSA, Algorithms 4 and 5) is not
implemented.

## At a glance

```blood
pub enum ParamSet { Mldsa44, Mldsa65, Mldsa87 }

pub fn keygen(set: ParamSet) -> KeyPair needs { std.sys.Random } fails { std.os.Errno }
pub fn keygen_from_seed(set: ParamSet, seed: [u8; 32]) -> KeyPair
pub fn expand_seed(set: ParamSet, seed: [u8; 32]) -> std.crypto.Secret<Vec<u8>>

pub fn sign(
    set: ParamSet,
    seed: std.crypto.Secret<[u8; 32]>,
    message: [u8],
    context: [u8],
) -> Vec<u8> needs { std.sys.Random } fails { Error, std.os.Errno }
pub fn sign_with_randomness(
    set: ParamSet,
    seed: std.crypto.Secret<[u8; 32]>,
    message: [u8],
    context: [u8],
    rnd: [u8; 32],
) -> Vec<u8> fails { Error }
pub fn sign_deterministic_unsafe_no_hedge(
    set: ParamSet,
    seed: std.crypto.Secret<[u8; 32]>,
    message: [u8],
    context: [u8],
) -> Vec<u8> fails { Error }
pub fn sign_expanded_with_randomness(
    set: ParamSet,
    secret_key: [u8],
    message: [u8],
    context: [u8],
    rnd: [u8; 32],
) -> Vec<u8> fails { Error }

pub fn verify(
    set: ParamSet,
    public_key: [u8],
    message: [u8],
    signature: [u8],
    context: [u8],
) fails { Error }

pub fn check_public_key(set: ParamSet, public_key: [u8]) fails { Error }
```

## How the pieces fit

1. **The signer** calls `keygen` and gets a `KeyPair`. They publish `public_key` and keep
   the 32-byte `seed` secret.
2. **To sign**, the signer calls `sign(set, seed, message, context)`. Signing is hedged by
   default: it draws 32 fresh random bytes from `std.sys.Random` on every call.
3. **The verifier** calls `verify(set, public_key, message, signature, context)`. It returns
   without error if the signature is valid, and fails with `Error` otherwise.

## `ParamSet`

```blood
pub enum ParamSet { Mldsa44, Mldsa65, Mldsa87 }
```

Every function takes `ParamSet` first. Keys and signatures of one parameter set are refused
by another.

| Method | `.Mldsa44` | `.Mldsa65` | `.Mldsa87` |
| --- | --- | --- | --- |
| `set.name()` | `"ML-DSA-44"` | `"ML-DSA-65"` | `"ML-DSA-87"` |
| `set.public_key_len()` | 1312 | 1952 | 2592 |
| `set.secret_key_len()` | 2560 | 4032 | 4896 |
| `set.signature_len()` | 2420 | 3309 | 4627 |

## `keygen` and `keygen_from_seed`

```blood
pub fn keygen(set: ParamSet) -> KeyPair needs { std.sys.Random } fails { std.os.Errno }
pub fn keygen_from_seed(set: ParamSet, seed: [u8; 32]) -> KeyPair

pub linear struct KeyPair {
    pub seed: std.crypto.Secret<[u8; 32]>   // secret: linear wrapper, must be wiped
    pub public_key: Vec<u8>                 // public
}

pub fn KeyPair.wipe(move kp: KeyPair)
```

`keygen` draws a 32-byte seed `xi` from `std.sys.Random` and derives `public_key` (FIPS 204
Algorithm 1). `keygen_from_seed` derives the same `KeyPair` deterministically from a caller-
supplied 32-byte seed (Algorithm 6).

The 32-byte seed is the storage form. `expand_seed` produces the FIPS 204 `skEncode` byte
string (2560, 4032 or 4896 bytes) when needed for interoperability or test vectors.

## `sign` and its variants

- `sign(set, seed, message, context)` — hedged pure signing (FIPS 204 Algorithm 2). Draws
  32 bytes of randomness from `std.sys.Random` on every call. Fails with `Error.BadContext`
  if `context.len() > 255`, or `std.os.Errno` if system randomness fails.
- `sign_with_randomness(set, seed, message, context, rnd)` — hedged pure signing with caller-
  supplied 32-byte `rnd`, for known-answer tests and protocols that derive `rnd`.
- `sign_deterministic_unsafe_no_hedge(set, seed, message, context)` — deterministic pure
  signing (`rnd = [0u8; 32]`). Named explicitly so it is not chosen by accident; deterministic
  signing has no hedge against fault attacks or side channels on repeated messages.
- `sign_expanded_with_randomness(set, secret_key, message, context, rnd)` — signs using an
  expanded FIPS 204 secret key (`skEncode`), primarily for ACVP and Wycheproof test vectors.
  Validates length and coefficient ranges of `s1` and `s2`, failing with `Error.BadSecretKey`
  if malformed.

All signing functions accept a `context` of 0 to 255 bytes (`MAX_CONTEXT_LEN`). Pass `[]`
for an empty context.

## `verify` and `check_public_key`

```blood
pub fn verify(
    set: ParamSet,
    public_key: [u8],
    message: [u8],
    signature: [u8],
    context: [u8],
) fails { Error }

pub fn check_public_key(set: ParamSet, public_key: [u8]) fails { Error }
```

`verify` implements FIPS 204 Algorithm 3 and Algorithm 8 (`ML-DSA.Verify_internal`). It
rejects:

- wrong public key length (`Error.BadPublicKey`),
- context longer than 255 bytes (`Error.BadContext`),
- wrong signature length (`Error.BadSignature`),
- malformed hint vectors (non-monotonic counters, out-of-range indices, non-zero padding, or
  more than `omega` hints) (`Error.BadSignature`),
- out-of-range `z` coefficients (`||z||_inf >= gamma1 - beta`) (`Error.BadSignature`),
- mismatched challenge hash `c_tilde` (`Error.BadSignature`).

`check_public_key` validates the public key length for `set` (`Error.BadPublicKey`). In FIPS
204, every 10-bit `t1` coefficient in `pkEncode` is valid, so length is the complete check.

## `Error`

```blood
pub enum Error { BadPublicKey, BadSecretKey, BadSignature, BadContext, SigningExhausted }
```

`Error` derives `Copy`, `Eq` and `Show`.

## Constants

- `SEED_LEN` is 32, the byte length of the secret seed `xi`.
- `RND_LEN` is 32, the byte length of the signing hedge `rnd`.
- `MAX_CONTEXT_LEN` is 255, the maximum length of `context`.

## Wiping secrets

`KeyPair` is a `linear struct` wrapping `seed` in `std.crypto.Secret<[u8; 32]>`, and
`expand_seed` returns `std.crypto.Secret<Vec<u8>>`. Blood requires callers to consume these
values on every exit path. Defer the wipe immediately after key generation so it also
runs if signing or verification fails.

```blood
let keys = mldsa.keygen(.Mldsa87)?
defer keys.wipe()
// ... sign with keys.seed ...
```

Internally, `mldsa` wipes its working copies of `seed`, `s1`, `s2`, `t0`, `y`, `z` (including
every rejected `z` attempt), `r0`, `cs1`, `cs2`, `ct0`, `rho_prime`, `K`, and expanded secret
keys. See [security.md](security.md#wiping) for the limits of best-effort wiping in Blood.
