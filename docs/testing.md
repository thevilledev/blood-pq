# Testing

What the tests check, where their expected values come from, and how to run each part.
[security.md](security.md#what-has-not-been-checked) lists what has *not* been checked.

## Running the tests

From the repository root:

```sh
blood test --skip-tag slow       # everything but the long accumulated tests, about 2 s
blood test --release             # everything, optimized build, about 15 s
blood test                       # everything, unoptimized, about a minute
blood test -k "refused"          # only tests whose name contains the text
```

There are 83 tests: 55 for `mlkem`, 16 for `xwing`, 8 for the two examples and 4 for the
Wycheproof runner. Tests sit next to the code they cover, in `*_tests.blood`. Results are
cached, so a second run with nothing changed finishes at once.

A test written `test "name" (seed: u64) { ... }` runs eight times, with seeds 0 to 7, and
uses the seed to pick different inputs each time.

The tests tagged `slow` run 10,000 rounds per ML-KEM parameter set. They take a few seconds
each in a release build and around half a minute each otherwise, so use `--release` for the
full suite.

## What the tests check

### mlkem

The strongest evidence is agreement with other implementations. Ten thousand rounds of key
generation, encapsulation and decapsulation for ML-KEM-768, hashed together, give the hash
checked into Go's `crypto/mlkem` tests. The same ten thousand rounds for ML-KEM-512 and
ML-KEM-1024, and fixed vectors for all three sizes, match a Python transcription of FIPS 203
that itself agrees with kyber-py and OpenSSL.

Bad inputs are refused: wrong lengths, keys of another size, encapsulation keys holding
numbers that are not below q, and decapsulation keys damaged in storage. A damaged ciphertext
gives a different secret and no error, which is what the standard requires.

Each internal layer is tested on its own against a plain statement of what it should compute:
arithmetic modulo q against `/` and `%` on every 16-bit input, the transform against schoolbook
polynomial multiplication, the encodings round-tripped at every width, and the samplers
against the reference.

One test holds each call to its heap budget: key generation allocates the two keys it
returns, encapsulation the one ciphertext, and decapsulation nothing.

### xwing

The package reproduces three published vectors: the first test vector of the X-Wing draft and
both X-Wing vectors shipped with Go's `crypto/hpke`. A thousand accumulated rounds match a
Python transcription of the draft.

Other tests check the structure. Each half of a key and of a ciphertext is exactly what
`mlkem` and X25519 produce separately, damage to either half changes the secret, and a
malformed ML-KEM half or a low-order X25519 point is refused.

## Where expected values come from

Blood is the only place the real implementation lives, so every expected value comes from
somewhere else. `tools/fips203.py` is FIPS 203 transcribed as directly as possible onto
Python integers, and `tools/xwing.py` does the same for the X-Wing draft, with its own X25519
from RFC 7748.

The two vector scripts first check those transcriptions against everything available, then
print the values the Blood tests contain:

```sh
pip install kyber-py cryptography       # both optional; each adds a cross-check
python3 tools/vectors.py                # ML-KEM cross-checks, then vectors (under a minute)
python3 tools/vectors.py --tables       # the ZETAS and GAMMAS tables in ntt.blood
python3 tools/vectors.py --long         # the 10,000-round hashes (about half an hour)
python3 tools/xwing_vectors.py          # the same for X-Wing (about 10 s)
python3 tools/xwing_vectors.py --long   # plus its 1,000-round hash (about 2 minutes)
```

`vectors.py` checks against Go's accumulated ML-KEM-768 vector, kyber-py on all three sizes
and OpenSSL on ML-KEM-768 and ML-KEM-1024. `xwing_vectors.py` checks against the two X-Wing
vectors in Go's test data and the draft's first vector.

Inputs are derived from labels with SHAKE256, so the output is the same on every run. If you
add a vector, add it to the script and copy its output into the test. Do not paste in a value
the Blood code produced.

Keys and ciphertexts are a kilobyte or more, so the tests compare SHA3-256 hashes of them.

## Wycheproof

[Wycheproof](https://github.com/C2SP/wycheproof) is a public collection of test vectors aimed
at known implementation mistakes. The vectors are not kept in this repository. Fetch them and
point the runner at the folder:

```sh
git clone --depth 1 https://github.com/C2SP/wycheproof ../wycheproof
blood run --release wycheproof.main -- ../wycheproof/testvectors_v1
```

```text
ok    mlkem_512_keygen_seed_test.json: 100 passed
ok    mlkem_512_encaps_test.json: 261 passed
...
ok    x25519_test.json against X25519: 518 passed
ok    x25519_test.json as the X25519 half of an X-Wing key: 518 passed
ok    x25519_test.json as the X25519 half of an X-Wing ciphertext: 518 passed
3255 vectors checked in 15 runs: all passed
```

It takes about ten seconds. It exits 0 when everything passes, 1 on any failure (naming the
`tcId` of the first few), and 2 if a file is missing or not what it expects. The counts are
for Wycheproof revision `ee7b4f7e6119`, the one Go 1.27 tests against; a newer one may have
more.

### What runs

All twelve ML-KEM files run against `mlkem`, four for each size, 1,701 vectors in total. They
cover key generation from a seed, encapsulation, decapsulation from a seed, and decapsulation
from a stored key that may be damaged. A vector marked valid must give exactly the keys,
ciphertext or secret it lists; most of the valid decapsulation vectors are ciphertexts nobody
made honestly, where the right answer is the secret ML-KEM derives on its rejection path. A
vector marked invalid must be refused.

The 518 X25519 vectors run three times. First against the standard library's X25519, which
X-Wing is built on: the plain function must give the listed result, and the checked one must
refuse the low-order points.

Wycheproof has no X-Wing vectors, so the other two runs splice each X25519 vector into
X-Wing. With the vector's point as the X25519 half of an encapsulation key, `encapsulate`
must refuse the 31 low-order points, and for the rest its shared secret must equal the hash
of the ML-KEM secret and the vector's X25519 result, worked out apart from the package. With
the point as the X25519 half of a ciphertext, `decapsulate` must refuse exactly those 31.

These two runs cover the X25519 half of X-Wing and the way it enters the shared secret. They
do not test the scheme end to end; that rests on the three published vectors.

### Checking the runner

A runner that cannot fail proves nothing. `wycheproof/main_tests.blood` feeds it small files
with wrong answers in them and checks that it reports each one.

It was also tried against broken code. With the low-order check, the encapsulation key check,
the decapsulation key check or the rejection path removed, the run fails on the vectors that
target that mistake. If you change the runner, break the code on purpose once and watch it
fail.
