# Design

This page describes the design of ML-KEM and X-Wing. Read it before changing anything under
`mlkem_core/src`, `mlkem/src` or `xwing/src`.

Everything up to [X-Wing](#x-wing) is about ML-KEM. [Speed](#speed) and
[What was left out](#what-was-left-out) close the page.

## Goals

In order:

1. **Correct.** The output is byte-for-byte what FIPS 203 specifies.
2. **Readable against the standard.** Someone with the PDF open can check each function
   against the algorithm it implements.
3. **No obvious side channels.** No branch, table index or division instruction depends on a
   secret.
4. **Fast enough.** Well under a millisecond per operation. Speed beyond that was traded for
   the first three.

## Following the standard

Each file covers one part of FIPS 203, and each function's comment names the algorithm it
implements. Variable names are the standard's (`rho`, `sigma`, `t_hat`, `s_hat`, `y_hat`, `e1`,
`e2`, `mu`, `u`, `v`, `w`), with `_hat` marking a value in transformed form.

From the bottom layer up:

- `field.blood` is arithmetic modulo q, with Compress and Decompress (§4.2.1).
- `ntt.blood` is the transform, its inverse, multiplication and the two constant tables
  (§4.3, Algorithms 9 to 12).
- `encoding.blood` is ByteEncode and ByteDecode (§4.2.1, Algorithms 5 and 6).
- `sampling.blood` is SampleNTT, SamplePolyCBD and the PRF (§4.2.2, Algorithms 7 and 8).
- `kpke.blood` is K-PKE key generation, encryption and decryption (§5, Algorithms 13 to 15).
- `mlkem.blood` is the KEM, the input checks and the public API (§6 and §7, Algorithms 16
  to 21).

These files live in `mlkem_core/src`. Only `mlkem.blood` exposes public items. The
`mlkem` package adds `keygen` and `encapsulate` with system randomness and forwards the
deterministic calls. It keeps its original public types so existing callers need no new
dependency or changes to their error handling.

## One API for three sizes

The three parameter sets differ in four small numbers (FIPS 203 Table 2). Written as
(k, η₁, dᵤ, dᵥ), they are (2, 3, 10, 4) for ML-KEM-512, (3, 2, 10, 4) for ML-KEM-768 and
(4, 2, 11, 5) for ML-KEM-1024; η₂ is 2 in all three. The code carries them in a `Params`
struct and is written once:

- A polynomial is `[u16; 256]`.
- A vector is `[[u16; 256]; 4]` and the matrix is four of those. Only the first `k` entries are
  used. One fixed type serves every set, at the cost of a few kilobytes of unused stack for the
  smaller ones.
- Loops run to `p.k`; byte widths come from `p.du` and `p.dv`.

The alternative was three near-identical copies with fixed-size arrays, one per set. That gives
types like `[u8; 1184]` for keys and no heap use, but triples the public API and the code to
review. This package chose one copy.

The consequence shows in the public API: key and ciphertext lengths depend on a runtime value,
so they are `Vec<u8>` and byte slices, checked for length on entry. Each call allocates the
vectors it returns and nothing else: two for a key pair, one for a ciphertext, none to
decapsulate. All working space is on the stack, and a test holds each call to that budget.

## Numbers modulo q

ML-KEM works with integers modulo q = 3329. A coefficient is stored as a `u16` that is always
in `0..q`: every function in `field.blood` takes values in that range and returns values in that
range. There is no lazy reduction and no Montgomery form.

That costs a reduction after every addition and multiplication. It buys a simple invariant
that the tests can state ("everything is below q") and code that reads like the mathematics:

```blood
let t = fq_mul(zeta, f[j + len])
f[j + len] = fq_sub(f[j], t)
f[j] = fq_add(f[j], t)
```

## Dividing by q without dividing

Reducing modulo q and the Compress function both divide by q. A division instruction can take
a different amount of time for different inputs, and here the inputs are secret; this exact
leak broke real Kyber implementations (the "KyberSlash" attacks). So `div_rem_q` multiplies
instead:

```text
quotient ≈ (x * floor(2^40 / q)) >> 40
```

For any `x` below 2^32 this estimate is the true quotient or one less. The reason: replacing
`2^40 / q` by its floor makes the estimate smaller by less than `x / 2^40`, which is below 1.
So the remainder it leaves is in `0..2q`, and one masked subtraction of q brings it into
range and fixes the quotient. No input comes near 2^32: the largest is `3328^2`, about 2^23.4.

The masked subtraction takes no branch. `rest - q` wraps around exactly when `rest` is below q,
which sets its top bit; that bit is stretched into a mask that adds q back.

`fq_sub` and `compress` also use `@overflow(wrap)` to suppress overflow checks on secret
operands. Their results fit without wrapping. For reduced inputs, `a + q - b` lies between
1 and `2q - 1`. The largest compression numerator is `(3328 << 11) + 1664`, below 2^23.

The tests compare `div_rem_q` with `/` and `%` on every 16-bit input, around multiples of q
across the whole 32-bit range, and on random inputs.

## The transform

`ntt` and `ntt_inverse` are Algorithms 9 and 10 with one change of bookkeeping. The standard
keeps a running index `i` into the table of powers of 17 and loops `while len >= 2`. Here the
loops are counted:

```blood
for layer in 0..7 {
    let len = 128 >> layer
    for block in 0..(1 << layer) {
        let zeta = ZETAS[(1 << layer) + block]
```

Layer `l` has `2^l` blocks, and the standard's `i` has reached `2^l` when the layer starts, so
`i` is `2^l + block`. The inverse walks the same layers backwards with `i = 2^(l+1) - 1 - block`.
Counted loops make it plain that the loop shape depends on nothing secret.

`ZETAS[i]` is `17^BitRev7(i)` and `GAMMAS[i]` is `17^(2·BitRev7(i)+1)`, both modulo q. The
tables are printed by `tools/vectors.py --tables`, and a test recomputes every entry from 17.

`multiply_ntts` is Algorithms 11 and 12 together: 128 products of degree-one polynomials, each
modulo `X² − GAMMAS[i]`. A test checks it against multiplying the polynomials term by term
modulo `X^256 + 1`.

## Encoding

`byte_encode` and `byte_decode` are Algorithms 5 and 6 for any width `d`. The standard describes
them bit by bit; the code keeps a small buffer of pending bits and moves whole bytes, which
gives the same output several times faster. Loop counts depend only on `d`.

The secret message uses a one-bit encoding. In Algorithm 14, `add_message` reads each
bit lowest first, decompresses it to 0 or 1665 and adds it to the corresponding coefficient
of `v`. In Algorithm 15, `read_message` packs the compressed coefficients straight into
the first 32 bytes of the hash input. Neither path builds an array of the message bits or
the expanded polynomial `mu`.

Twelve-bit values can be as large as 4095, and the standard says to reduce them modulo q when
decoding. `byte_decode` reduces every value; for the narrower widths that changes nothing.

The check on an encapsulation key (§7.2) is written the way the standard words it: decode,
encode again, and compare with the input. They are equal exactly when every number was already
below q.

## Sampling

`sample_ntt` (Algorithm 7) reads SHAKE128 output one 168-byte block at a time, takes two
12-bit numbers from every three bytes, and keeps the ones below q until it has 256. How many
it rejects depends on the seed `rho`, which is public: it is part of the encapsulation key.

`sample_poly_cbd` (Algorithm 8) counts two groups of `eta` bits and subtracts the counts.
Each count is at most 3. Using `wrapping_add` for these two sums avoids overflow checks
on secret bits while keeping the checks on the public index arithmetic.

`sample_noise` is the pair the standard always uses together: SHAKE256 over a seed and a
counter byte, fed to `sample_poly_cbd`.

## Decapsulation and the swap

`decaps_internal` (Algorithm 18) decrypts the ciphertext to a message, then encrypts that
message again and compares the result with the ciphertext it was given. If they differ, the
ciphertext was not made honestly, and the function must return a stand-in secret, `J(z ‖ c)`,
without revealing that it did so.

The code computes both candidate secrets every time. It ORs together the byte differences of
the two ciphertexts, turns "all zero" into a single bit with `std.crypto.ct_is_zero_u64`, and
copies the real secret over the stand-in under that bit with `std.crypto.ct_copy_if`. Both
paths do the same work.

## X-Wing

`xwing/src/xwing.blood` implements X-Wing using `mlkem_core` and the
standard library's X25519, SHAKE256 and SHA3-256. It follows the pseudocode of
draft-connolly-cfrg-xwing-kem function by function: `expand` is the draft's
`expandDecapsulationKey`, `combine` its `Combiner`, `encaps_key` the public half of
`GenerateKeyPair`, `encapsulate_deterministic` its `EncapsulateDerand`, and `decapsulate` its
`Decapsulate`.

Choices worth knowing about:

- **The decapsulation key is the 32-byte seed**, as the draft specifies, and it is expanded on
  every call. `decapsulate` therefore runs an ML-KEM-768 key generation and an X25519 base
  multiplication before it does its real work, about half its running time. Keeping an
  expanded key would avoid that, at the cost of a second key type holding 2.4 kilobytes of
  secrets. Left out for now.
- **Fixed-size arrays in the API.** X-Wing has one size, so keys and ciphertexts are
  `[u8; 1216]`, `[u8; 1120]` and `[u8; 32]`, and the compiler checks lengths. Underneath, the
  calls into `mlkem_core` still return vectors.
- **Low-order X25519 points are refused**, which is the one place the package is stricter than
  the draft's pseudocode. Key agreement goes through `std.crypto.x25519_shared`, which fails
  when the result is all zeros; `encapsulate` reports that as `BadEncapsKey` and `decapsulate`
  as `BadCiphertext`. Those points are public knowledge and give zero for every secret, so
  the error says nothing about a key. Go's implementation makes the same choice. Public keys
  are still made with the plain `std.crypto.x25519`, since the base point is not one of them.
- **`decapsulate` has that one error and no other.** The ML-KEM decapsulation inside it can
  only refuse a key or ciphertext that is not well-formed, and here the key was just generated
  and the length is fixed by the type. The code still has to give that case a value, and uses
  zeros.
- **Randomness is drawn by `xwing`**, 64 bytes per encapsulation. It supplies the
  ML-KEM randomness to `mlkem_core`, which needs no host access.

## ML-DSA

`mldsa` mirrors `mlkem`'s layered layout for FIPS 204 (Algorithms 1 to 3 and 6 to 40):

- `field.blood`: branchless arithmetic modulo `q = 8380417` using Solinas reduction
  (`2^23 - q = 8191`) and masked corrections; no `/` or `%`.
- `ntt.blood`: NTT, inverse NTT, pointwise multiplication, and the 256-entry `ZETAS` table
  (`1753^BitRev8(i) mod q`) (Algorithms 41 to 45).
- `rounding.blood`: `Power2Round`, `Decompose`, `HighBits`, `LowBits`, `MakeHint`, and
  `UseHint` (Algorithms 35 to 40) using reciprocal multiplication and bit masks.
- `encoding.blood`: `SimpleBitPack`, `BitPack`, `SimpleBitUnpack`, `BitUnpack`, `pkEncode`,
  `pkDecode`, `HintBitPack`, `HintBitUnpack`, and `w1Encode` (Algorithms 16 to 28).
- `sampling.blood`: `SampleInBall`, `RejNTTPoly`, `RejBoundedPoly`, `ExpandA`, `ExpandS`, and
  `ExpandMask` (Algorithms 29 to 34).
- `sign.blood`: `ParamSet` parameters (Table 1 and Table 2), `skEncode`/`skDecode`,
  `ML-DSA.KeyGen_internal` (Algorithm 6), `ML-DSA.Sign_internal` (Algorithm 7), and
  `ML-DSA.Verify_internal` (Algorithm 8).
- `mldsa.blood`: the only file with `pub` items; implements `ML-DSA.KeyGen` (Algorithm 1),
  `ML-DSA.Sign` (Algorithm 2), `ML-DSA.Verify` (Algorithm 3), and `check_public_key`.

## Speed

Measured in `--release` builds:

- **ML-KEM and X-Wing** (2.8 GHz Xeon VM): ML-KEM takes roughly 0.1 to 0.25 ms per operation;
  X-Wing takes roughly 0.2 ms (encaps key), 0.3 ms (encapsulate) and 0.4 ms (decapsulate).
- **ML-DSA-87** (`Intel(R) Xeon(R) Processor`, 2 vCPU, x86_64, Linux 6.8.0-1060-aws, Ubuntu
  22.04, Blood 0.0.25 `--release`, 1,000 iterations with 64-byte message and 33-byte context
  `COMPSIG-MLDSA87-ECDSA-P384-SHA512`, measured via `/usr/bin/time -v`):
  - `keygen_from_seed`: 0.18 ms/op (0.18 s total), peak RSS 2,176 KiB.
  - `sign_with_randomness`: 1.17 ms/op (1.17 s total), peak RSS 2,176 KiB.
  - `verify`: 0.22 ms/op (0.22 s total), peak RSS 2,048 KiB.

What a faster implementation would do, and this one does not:

- **Lazy reduction.** Let coefficients grow for several steps and reduce once.
- **Montgomery or Plantard multiplication** in place of the multiply-and-shift division.
- **Vector instructions** for the transform and for SHAKE.
- **Caching.** Parse a key once into its polynomials and matrix and reuse them. Here every
  call starts from bytes, so encapsulating many times to one key repeats the matrix expansion.

Each of these adds an invariant that is harder to check than "everything is below q".

## What was left out

- **Fixed-size, allocation-free API.** See [One API for three sizes](#one-api-for-three-sizes).
- **Parsed key types.** Keys are bytes in and bytes out.
- **The pairwise consistency test** FIPS 203 §7.1 suggests for keys that were generated
  elsewhere and imported. `check_decaps_key` does the length and hash checks only.
