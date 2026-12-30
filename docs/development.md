# Developer guide

How to build and change the code in this repository. For running and understanding the tests,
see [testing.md](testing.md).

## Setup

1. Install Blood 0.0.28, the version `workspace.blood` pins. Blood needs Clang 16 or newer.

   ```sh
   curl -fsSLO https://raw.githubusercontent.com/anomalyco/blood/v0.0.28/tools/install/install.sh
   sh install.sh --version 0.0.28
   export PATH="$HOME/.blood/bin:$PATH"
   ```

2. Clone and test.

   ```sh
   git clone https://github.com/thevilledev/blood-pq && cd blood-pq
   blood pkg fetch
   blood test --skip-tag slow
   ```

Python is needed only to regenerate test vectors, not to build or test.

## Everyday commands

Run these from the repository root. They cover every package and both examples together.

```sh
blood check                              # type and ownership check, no tests
blood lint                               # lints
blood test --skip-tag slow               # the quick tests, about 2 s
blood test --release                     # every test, about 15 s

blood run hybrid_session.main            # the X-Wing example
blood run sealed_note.main               # the ML-KEM example

blood show --sig mlkem.decapsulate       # one signature
blood map --sig 'xwing.*'                # everything public in a package
```

Before committing, run `blood check && blood lint && blood test --release`.

## Layout

```text
workspace.blood               groups the packages and examples; pins the compiler
mlkem/                        public API with system randomness, depends on mlkem_core
  src/mlkem.blood             keygen, encapsulate and the original deterministic API
  src/api_tests.blood         API compatibility, input errors and fresh randomness
mlkem_core/
  package.blood               deterministic ML-KEM, no host capabilities
  src/
    mlkem.blood               public API; the KEM and its input checks
    kpke.blood                K-PKE, the encryption scheme inside the KEM
    sampling.blood            SampleNTT, SamplePolyCBD
    encoding.blood            ByteEncode, ByteDecode
    ntt.blood                 the transform, multiplication, constant tables
    field.blood               arithmetic modulo q, Compress, Decompress
    *_tests.blood             one test file per source file
mldsa/
  package.blood               the package manifest (name: mldsa, sources in src/)
  src/
    mldsa.blood               public API; pure ML-DSA KeyGen, Sign, Verify
    sign.blood                KeyGen_internal, Sign_internal, Verify_internal, skEncode/Decode
    sampling.blood            SampleInBall, RejNTTPoly, RejBoundedPoly, ExpandA/S/Mask
    encoding.blood            BitPack/Unpack, pkEncode/Decode, HintBitPack/Unpack, w1Encode
    rounding.blood            Power2Round, Decompose, HighBits, LowBits, MakeHint, UseHint
    ntt.blood                 NTT, inverse NTT, pointwise multiplication, ZETAS table
    field.blood               arithmetic modulo q = 8380417 (Solinas reduction)
    *_tests.blood             one test file per source file
xwing/
  package.blood               the package manifest (name: xwing, depends on mlkem_core)
  src/xwing.blood             the whole scheme
  src/xwing_tests.blood
acvp/                         runs NIST ACVP vectors for mlkem and mldsa; a tool, not a library
  main.blood                  the command line: suites and summary
  vectors.blood               ML-KEM and ML-DSA ACVP vector checks
wycheproof/                   runs the Wycheproof vectors; a tool, not a library
  main.blood                  the command line: which files, and the summary
  vectors.blood               what each kind of vector asks
examples/hybrid-session/      a separate package that depends on xwing by path
examples/sealed-note/         a separate package that depends on mlkem by path
tools/
  test_mlkem_packages.sh      check the three ML-KEM and X-Wing installs from HEAD
  fips203.py                  FIPS 203 transcribed onto Python integers
  vectors.py                  cross-checks fips203.py and prints the mlkem test vectors
  xwing.py                    the X-Wing draft transcribed onto Python, on top of fips203.py
  xwing_vectors.py            cross-checks xwing.py and prints the xwing test vectors
docs/                         this guide, API references, design and security notes
```

Files under `mlkem_core/src` share private functions in the `mlkem_core` namespace.
Only `mlkem.blood` declares public items. Both `xwing` and `mlkem` use that public API.
[design.md](design.md) maps each file to its section of the standard.

## Conventions

- **Follow the standard's names.** `rho`, `sigma`, `t_hat`, `u`, `v`, `w` and so on, and name
  the algorithm number in the function's doc comment.
- **Every coefficient stays in `0..q`.** A function that takes or returns a polynomial keeps
  that promise. If you add one, add a test that feeds it the value 3328 everywhere.
- **Nothing secret in a branch, an index, a loop bound, `/` or `%`.** Use `div_rem_q` and the
  `std.crypto.ct_*` helpers. Public values (lengths, the parameter set, the matrix seed) are
  fine.
- **Wipe named secrets** with `std.mem.volatile_zero_slice` before they go out of scope.
- **Doc comments use `///`** and say what a function is for in plain words.
- **Private methods are private to their file** in Blood 0.0.23, so helpers shared across
  files are plain functions (`params_of(set)`), not methods.

## Changing the arithmetic

`field.blood` and `ntt.blood` are where a subtle mistake would hide. If you change them:

1. State the new invariant in the file's header and in [design.md](design.md).
2. Keep or extend the tests that compare against `/` and `%` over every input, and the test
   that runs the largest coefficients through every operation.
3. Run `blood test --release`. The accumulated tests exercise 120,000 operations and will
   catch nearly any arithmetic error. Then run [Wycheproof](testing.md#wycheproof).

## Packaging and host access

Blood checks host access for every function in a fetched package, even those a caller
never uses. Keep all deterministic ML-KEM operations in `mlkem_core` with `caps: []`.
The `mlkem` and `xwing` packages each draw their own random bytes and need a direct
`--caps Random` grant. Neither needs a transitive grant.

Both packages depend on `mlkem_core` by name with `Dep { name: "mlkem_core" }`. Blood
resolves the bare name to a workspace sibling locally and to the same repository at the
same commit when fetched. A fetched package cannot use a path dependency.

Run `tools/test_mlkem_packages.sh` after committing to exercise the Git installation
path from a local clone. It uses three temporary projects outside this workspace.

## Adding a package

The repository is a workspace meant to hold several post-quantum packages.

1. Run `blood new <name> --lib` at the repository root, and add the folder to `members` in
   `workspace.blood`.
2. Depend on a sibling by name, as `xwing` does with `Dep { name: "mlkem_core" }`.
3. Put its reference and vector script under `tools/` and its API reference under `docs/`.
4. Add it to the list at the top of the README, and an example under `examples/`.

Users add each package separately, with its own `--path`.

## Releasing

There is no central registry; a release is a Git tag. One tag covers every package in the
repository.

1. Set `version` in each package manifest, including `mlkem_core/package.blood`.
2. `blood check && blood lint && blood test --release`.
3. Tag and push: `git tag v0.1.0 && git push --tags`.

Users then run the commands in the README's quick start.

## Ideas for later

- Run NIST's ACVP vectors.
- Check the compiled code for timing leaks with a tool.
- An expanded X-Wing decapsulation key, so `decapsulate` does not regenerate both key pairs.
- ML-DSA signatures as a sibling package.
- A fixed-size, allocation-free API for callers that need one.
- Parsed key types, so repeated use of one key does not re-expand the matrix.
