# blood-pq

Post-quantum key exchange and signatures for the [Blood](https://github.com/anomalyco/blood)
programming language, written in Blood.

- **[`xwing`](xwing)** is X-Wing, a hybrid of ML-KEM-768 and X25519
  ([draft-connolly-cfrg-xwing-kem](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)).
  The secret stays safe as long as either of the two holds. Start here for key exchange: it is
  the cautious choice while ML-KEM is young, and it has no parameters to pick.
- **[`mlkem`](mlkem)** is ML-KEM-512, ML-KEM-768 and ML-KEM-1024
  ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)), the key-encapsulation mechanism
  NIST standardised in 2024 and formerly called Kyber. Use it when something requires plain
  ML-KEM. **[`mlkem_core`](mlkem_core)** provides the deterministic operations without
  requiring any host capabilities.
- **[`mldsa`](mldsa)** is pure ML-DSA-44, ML-DSA-65 and ML-DSA-87
  ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)), the lattice-based digital signature
  scheme formerly called Dilithium. HashML-DSA is not included.

Blood's standard library has none of these in a release yet.

> [!WARNING]
> **Unaudited. Do not use it in production.** Constant-time execution has not been verified.
> Blood itself is pre-alpha.
> [docs/security.md](docs/security.md) says exactly what has and has not been checked.

## Using X-Wing

You need Blood 0.0.28 ([install instructions](https://github.com/anomalyco/blood#get-started)).

X-Wing draws its own random bytes. Only `xwing` needs the `Random` grant. Its dependency
`mlkem_core` needs none.

```sh
blood pkg add https://github.com/thevilledev/blood-pq.git --branch main --path xwing --name xwing --caps Random
```

These instructions use the current branch because the package split is unreleased.
To pin a specific commit, replace `--branch main` with `--rev` and its full SHA. If upgrading
from `v0.1.0`, remove the old `["xwing", "mlkem"]` grant.

```blood
namespace app

pub fn main() -> u8 needs { std.sys.Random, std.sys.Stdio } {
    try {
        // The receiver makes a key and publishes the encapsulation key.
        let decaps_key = xwing.generate_decaps_key()?
        let encaps_key = xwing.encaps_key(decaps_key)

        // The sender uses it to make a shared secret, and a ciphertext to send back.
        let sent = xwing.encapsulate(encaps_key)?

        // The receiver recovers the same secret from the ciphertext.
        let received = xwing.decapsulate(decaps_key, sent.ciphertext)?

        std.sys.Stdio.write_out("same secret on both sides: ${received == sent.shared_secret}\n")?
        0
    } catch {
        xwing.Error.BadEncapsKey | xwing.Error.BadCiphertext => 1,
        std.os.Errno { .. } => 1,
        std.sys.IoError { .. } => 1,
    }
}
```

[docs/xwing.md](docs/xwing.md) is the full reference.

## Using ML-KEM

```sh
blood pkg add https://github.com/thevilledev/blood-pq.git --branch main --path mlkem --name mlkem --caps Random
```

`mlkem` needs `--caps Random` for `keygen` and `encapsulate`. If you supply your own
randomness or only check keys or decapsulate, use [`mlkem_core`](docs/mlkem.md#supplying-the-randomness-yourself)
instead. It needs no grants.

```sh
blood pkg add https://github.com/thevilledev/blood-pq.git --branch main --path mlkem_core --name mlkem_core
```

The following example uses `mlkem` with system randomness.

```blood
namespace app

pub fn main() -> u8 needs { std.sys.Random, std.sys.Stdio } {
    try {
        let set = mlkem.ParamSet.Mlkem768

        // Bob makes a key pair and publishes the encapsulation key.
        let bob = mlkem.keygen(set)?

        // Alice uses it to make a shared secret, and a ciphertext to send to Bob.
        let sent = mlkem.encapsulate(set, bob.encaps_key)?

        // Bob recovers the same secret from the ciphertext.
        let received = mlkem.decapsulate(set, bob.decaps_key, sent.ciphertext)?

        std.sys.Stdio.write_out("same secret on both sides: ${received == sent.shared_secret}\n")?
        0
    } catch {
        mlkem.Error.BadEncapsKey | mlkem.Error.BadDecapsKey | mlkem.Error.BadCiphertext => 1,
        std.os.Errno { .. } => 1,
        std.sys.IoError { .. } => 1,
    }
}
```

[docs/mlkem.md](docs/mlkem.md) is the full reference.

## Using ML-DSA

```sh
blood pkg add github:thevilledev/blood-pq@v0.2.0 --path mldsa --name mldsa --caps Random
```

```blood
namespace app

pub fn main() -> u8 needs { std.sys.Random, std.sys.Stdio } {
    try {
        let set = mldsa.ParamSet.Mldsa87
        let keys = mldsa.keygen(set)?
        let msg = std.bytes.of_str("hello")
        let sig = mldsa.sign(set, keys.seed, msg, [])?
        mldsa.verify(set, keys.public_key, msg, sig, [])?
        keys.wipe()
        std.sys.Stdio.write_out("signature verified\n")?
        0
    } catch {
        mldsa.Error.BadPublicKey | mldsa.Error.BadSecretKey | mldsa.Error.BadSignature | mldsa.Error.BadContext | mldsa.Error.SigningExhausted => 1,
        std.os.Errno { .. } => 1,
        std.sys.IoError { .. } => 1,
    }
}
```

[docs/mldsa.md](docs/mldsa.md) is the full reference.

## Two things to know first

**A wrong ciphertext is not an error.** If a ciphertext was damaged or forged, `decapsulate`
still returns 32 bytes; they just match nothing the sender has. These schemes are designed
that way. You find out when the key fails to decrypt anything, so always use the secret with
an authenticated cipher, as the [examples](#examples) do.

**Know who you are talking to.** Neither scheme proves who published an encapsulation key.
Sign or pin the key, or someone in the middle can substitute their own.

## Sizes

X-Wing has one size: a 32-byte decapsulation key, a 1216-byte encapsulation key, a 1120-byte
ciphertext and a 32-byte shared secret.

ML-KEM has three. Use ML-KEM-768 unless you have a reason not to: it is what TLS, SSH and most
other deployments settled on, and the one inside X-Wing.

| | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
| --- | --- | --- | --- |
| `ParamSet` | `.Mlkem512` | `.Mlkem768` | `.Mlkem1024` |
| Comparable to | AES-128 | AES-192 | AES-256 |
| Encapsulation key | 800 bytes | 1184 bytes | 1568 bytes |
| Decapsulation key | 1632 bytes | 2400 bytes | 3168 bytes |
| Ciphertext | 768 bytes | 1088 bytes | 1568 bytes |
| Shared secret | 32 bytes | 32 bytes | 32 bytes |

"Comparable to" is NIST's security category for each set.

ML-DSA also has three sizes. The 32-byte seed is the secret storage form:

| | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| --- | --- | --- | --- |
| `ParamSet` | `.Mldsa44` | `.Mldsa65` | `.Mldsa87` |
| Public key | 1312 bytes | 1952 bytes | 2592 bytes |
| Secret seed (stored) | 32 bytes | 32 bytes | 32 bytes |
| Expanded secret key | 2560 bytes | 4032 bytes | 4896 bytes |
| Signature | 2420 bytes | 3309 bytes | 4627 bytes |

## The API at a glance

`xwing` has one size, so keys and ciphertexts are arrays:

```blood
xwing.generate_decaps_key() -> [u8; 32]
xwing.encaps_key(decaps_key) -> [u8; 1216]
xwing.encapsulate(encaps_key) -> Encapsulation          // .ciphertext, .shared_secret
xwing.decapsulate(decaps_key, ciphertext) -> [u8; 32]
```

`mlkem` takes the parameter set first, and its keys and ciphertexts are byte vectors:

```blood
mlkem.keygen(set) -> KeyPair                            // .encaps_key, .decaps_key
mlkem.encapsulate(set, encaps_key) -> Encapsulation     // .ciphertext, .shared_secret
mlkem.decapsulate(set, decaps_key, ciphertext) -> [u8; 32]
```

Each package also has deterministic variants for tests, and `mlkem` can check a key without
using it. The two references cover those.

## Examples

```sh
git clone https://github.com/thevilledev/blood-pq && cd blood-pq
blood run hybrid_session.main
blood run sealed_note.main
```

[`examples/hybrid-session`](examples/hybrid-session/main.blood) opens an encrypted session
between a client and a server with X-Wing: one ciphertext from the client, two cipher keys
derived with HKDF-SHA-256 (one per direction), then a request and a reply under
ChaCha20-Poly1305.

```text
1. The server makes a key and publishes the encapsulation key.
   Encapsulation key: 819920622a36da68320338195d844bb1... (1216 bytes)
   Decapsulation key: kept secret (32 bytes)
2. The client encapsulates to it and sends the ciphertext.
   Ciphertext:        41c532facfea2b5cc8438b7eab8bd3af... (1120 bytes)
3. Both sides derive the session keys.
   The keys match: true
4. The client sends a request.
   On the wire:       3ff2ecbd189a6a4dc5abab12aa2cb235... (29 bytes)
   The server reads: GET /forecast
5. The server replies.
   The client reads: Sunny, light wind from the west.
6. A message cannot be played back to the side that sent it.
   The client rejects its own request: true
7. A ciphertext changed in transit gives the server different keys.
   The server rejects the request: true
```

[`examples/sealed-note`](examples/sealed-note/main.blood) uses ML-KEM directly to send a
private note to someone knowing only their encapsulation key, and shows the wrong key, a
tampered ciphertext and a malformed key each being rejected.

The keys are random, so the hex differs on every run.

## How it is tested

`blood test --release` runs the workspace tests, including both ML-KEM packages and
the examples. Both `mlkem` and `mldsa` pass NIST ACVP vectors (450 run, 450 passed; 405
ML-DSA pre-hash/internal-interface vectors skipped) and
[Wycheproof](https://github.com/C2SP/wycheproof) vectors (4,348 run, 4,348 passed; 69 ML-DSA
external-mu vectors skipped). `mldsa` also agrees byte-for-byte with `dilithium-py 1.5.1` on
300 random inputs across all three sizes.

[docs/testing.md](docs/testing.md) has the details and how to run each part.

## Limits

- No independent review has been done.
- X-Wing is still an Internet-Draft. A later revision could change the scheme.
- It is written for clarity, not speed. In `--release` builds, ML-KEM takes roughly 0.1 to
  0.25 ms, X-Wing 0.2 to 0.4 ms, and ML-DSA-87 roughly 0.18 ms (keygen), 1.17 ms (sign) and
  0.22 ms (verify). [docs/design.md](docs/design.md#speed) explains the trade.
- HashML-DSA (pre-hash ML-DSA) is not implemented.
- It is not wired into Blood's TLS, whose list of key-exchange groups is fixed in `pkg/tls`.

## Where to go next

- To use a package: [docs/xwing.md](docs/xwing.md), [docs/mlkem.md](docs/mlkem.md) or
  [docs/mldsa.md](docs/mldsa.md).
- To decide whether to trust it: [docs/security.md](docs/security.md) and
  [docs/testing.md](docs/testing.md).
- To understand the code: [docs/design.md](docs/design.md).
- To change it: [docs/development.md](docs/development.md).

## License

[MIT](LICENSE).
