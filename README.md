# blood-pq

Post-quantum key exchange for the [Blood](https://github.com/anomalyco/blood) programming
language, written in Blood.

Two packages live here. Both let two parties agree on a 32-byte secret over an open channel,
in a way designed to hold against an attacker with a large quantum computer.

- **[`xwing`](xwing)** is X-Wing, a hybrid of ML-KEM-768 and X25519
  ([draft-connolly-cfrg-xwing-kem](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)).
  The secret stays safe as long as either of the two holds. Start here: it is the cautious
  choice while ML-KEM is young, and it has no parameters to pick.
- **[`mlkem`](mlkem)** is ML-KEM-512, ML-KEM-768 and ML-KEM-1024
  ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)), the mechanism NIST standardised in
  2024 and formerly called Kyber. Use it when something requires plain ML-KEM.

Blood's standard library has neither in a release yet.

> [!WARNING]
> **Unaudited. Do not use it in production.** Nobody independent has reviewed this code, and no
> tool has checked the compiled code for timing leaks. Blood itself is pre-alpha.
> [docs/security.md](docs/security.md) says exactly what has and has not been checked.

## Using X-Wing

You need Blood 0.0.23 ([install instructions](https://github.com/anomalyco/blood#get-started)).

X-Wing uses `mlkem` underneath, and both draw random bytes from the system. Blood wants your
project to approve that for each of them. Add this line to your `package.blood`, inside
`Package { ... }`:

```blood
    grants: [Grant { via: ["xwing", "mlkem"], caps: [.Random] }]
```

Then add the package:

```sh
blood pkg add github:thevilledev/blood-pq@v0.1.0 --path xwing --name xwing --caps Random
```

`@v0.1.0` is a Git tag; a full 40-character commit SHA works in its place. If the `grants`
line is missing, `blood pkg add` stops and prints it for you.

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
blood pkg add github:thevilledev/blood-pq@v0.1.0 --path mlkem --name mlkem --caps Random
```

`--caps Random` lets the package ask the system for random bytes. It is required.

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

`blood test` runs 83 tests. Both packages reproduce published test vectors, from Go's
`crypto/mlkem` and `crypto/hpke` and from the X-Wing draft, and match a Python transcription
of their specification; the ML-KEM one is itself checked against kyber-py and OpenSSL. All
3,255 checks built from the [Wycheproof](https://github.com/C2SP/wycheproof) vectors pass too.

[docs/testing.md](docs/testing.md) has the details and how to run each part.

## Limits

- It is unaudited, as the warning above says.
- X-Wing is still an Internet-Draft. A later revision could change the scheme.
- It is written for clarity, not speed. An ML-KEM operation takes roughly 0.1 to 0.25 ms and
  an X-Wing operation 0.2 to 0.4 ms in a release build, several times slower than a tuned
  implementation. [docs/design.md](docs/design.md#speed) explains the trade.
- There are no signatures: ML-DSA is not here.
- It is not wired into Blood's TLS, whose list of key-exchange groups is fixed in `pkg/tls`.

## Where to go next

- To use a package: [docs/xwing.md](docs/xwing.md) or [docs/mlkem.md](docs/mlkem.md).
- To decide whether to trust it: [docs/security.md](docs/security.md) and
  [docs/testing.md](docs/testing.md).
- To understand the code: [docs/design.md](docs/design.md).
- To change it: [docs/development.md](docs/development.md).

## License

[MIT](LICENSE).
