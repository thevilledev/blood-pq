# xwing API reference

Everything is in the `xwing` namespace. Blood has no imports: once the package is added to
your project, write `xwing.encapsulate(...)` and so on.

## At a glance

```blood
pub fn generate_decaps_key() -> [u8; 32] needs { std.sys.Random } fails { std.os.Errno }
pub fn encaps_key(decaps_key: [u8; 32]) -> [u8; 1216]

pub fn encapsulate(encaps_key: [u8; 1216]) -> Encapsulation
    needs { std.sys.Random } fails { Error, std.os.Errno }
pub fn encapsulate_deterministic(encaps_key: [u8; 1216], eseed: [u8; 64]) -> Encapsulation
    fails { Error }

pub fn decapsulate(decaps_key: [u8; 32], ciphertext: [u8; 1120]) -> [u8; 32] fails { Error }
```

The rest of this page explains each of these, then covers
[storing and wiping keys](#storing-and-wiping-keys), [how the scheme is built](#how-it-is-built)
and [working with other implementations](#working-with-other-implementations).

## What X-Wing is

X-Wing is a hybrid key-encapsulation mechanism, specified in
[draft-connolly-cfrg-xwing-kem](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/).
It runs ML-KEM-768 and X25519 side by side and hashes their two secrets into one. The result is
safe as long as either of them holds: ML-KEM-768 against a quantum computer, X25519 in case
ML-KEM turns out to have a weakness.

Use it where you would use ML-KEM-768 and have no reason to avoid the extra 32 bytes each way.
It is one fixed scheme with no parameters to choose.

## How the pieces fit

1. **The receiver** calls `generate_decaps_key` and keeps the 32 bytes secret. They publish
   `encaps_key(decaps_key)`.
2. **The sender** calls `encapsulate` with that encapsulation key. They get a 32-byte
   `shared_secret` to keep and a `ciphertext` to send.
3. **The receiver** calls `decapsulate` with their decapsulation key and the ciphertext, and
   gets the same 32 bytes.

Sizes are fixed, so keys and ciphertexts are arrays and the compiler checks their lengths.

## `generate_decaps_key`

```blood
pub fn generate_decaps_key() -> [u8; 32] needs { std.sys.Random } fails { std.os.Errno }
```

A new decapsulation key: 32 bytes from the system's random source. Fails only if the system
gives no random bytes.

Any 32 bytes from a cryptographic random source are a valid decapsulation key, so a key you
generated elsewhere can be used as it is.

## `encaps_key`

```blood
pub fn encaps_key(decaps_key: [u8; 32]) -> [u8; 1216]
```

The encapsulation key that belongs to a decapsulation key. It is public: send it to whoever
should encapsulate to you. The same decapsulation key always gives the same encapsulation key.

## `encapsulate`

```blood
pub fn encapsulate(encaps_key: [u8; 1216]) -> Encapsulation
    needs { std.sys.Random } fails { Error, std.os.Errno }

pub struct Encapsulation {
    pub ciphertext: [u8; 1120]      // public: send it
    pub shared_secret: [u8; 32]     // secret: keep it
}
```

Makes a fresh shared secret and the ciphertext that carries it to the owner of `encaps_key`.
Every call gives a different secret and ciphertext.

Fails with `Error.BadEncapsKey` if the ML-KEM part of the key is not well-formed or its X25519
part is a [low-order point](#low-order-points). Passing that check does not mean the key
belongs to who you think it does.

```blood
let sent = xwing.encapsulate(their_encaps_key)?
send(sent.ciphertext)
use_key(sent.shared_secret)
```

## `encapsulate_deterministic`

```blood
pub fn encapsulate_deterministic(encaps_key: [u8; 1216], eseed: [u8; 64]) -> Encapsulation
    fails { Error }
```

`encapsulate` with its 64 random bytes supplied by the caller: the first 32 go to ML-KEM-768
and the last 32 become the one-time X25519 secret. The same inputs always give the same
output, which is what known-answer tests need. The draft calls this `EncapsulateDerand`.

Outside tests, `eseed` must be secret, uniformly random and never reused.

## `decapsulate`

```blood
pub fn decapsulate(decaps_key: [u8; 32], ciphertext: [u8; 1120]) -> [u8; 32] fails { Error }
```

Recovers the shared secret from a ciphertext.

**A wrong ciphertext is not an error.** A ciphertext that was damaged, forged, or made for a
different key returns 32 bytes that look random, are the same every time for that key and
ciphertext, and match nothing the sender holds. So do not treat a result as proof the
ciphertext was genuine. The proof comes when the secret decrypts and authenticates something:

```blood
let secret = xwing.decapsulate(decaps_key, ciphertext)?
// A wrong secret makes this fail with AeadOpenError.BadTag.
std.crypto.chacha20_poly1305_open(secret, nonce, aad, sealed, mut out)?
```

It fails with `Error.BadCiphertext` in one case only: the X25519 part of the ciphertext is a
[low-order point](#low-order-points).

Each call re-derives both key pairs from the 32-byte key, which is about half the cost of the
call. [design.md](design.md#x-wing) says why.

## `Error`

```blood
pub enum Error { BadEncapsKey, BadCiphertext }
```

- `BadEncapsKey`: no honest key generation produced this encapsulation key. Its ML-KEM-768
  part holds a number that is not below q, or its X25519 part is a low-order point.
- `BadCiphertext`: the X25519 part of the ciphertext is a low-order point.

Both are facts about public bytes. Neither reveals anything about a secret, so it is safe to
tell the other side which one occurred.

### Low-order points

A handful of X25519 values, all publicly known, send every secret to the same all-zero result.
A key or ciphertext carrying one would make the X25519 half of the hybrid contribute nothing,
and no honest party produces one. The package refuses them, as Go's implementation does.

The draft's pseudocode applies X25519 without this check. For every input an honest party
produces the two behave identically; the only difference is that these inputs get an error
here and a shared secret there.

## Constants

The four sizes, in bytes:

```blood
pub const DECAPS_KEY_LEN: u64 = 32
pub const ENCAPS_KEY_LEN: u64 = 1216      // 1184 of ML-KEM-768, then 32 of X25519
pub const CIPHERTEXT_LEN: u64 = 1120      // 1088 of ML-KEM-768, then 32 of X25519
pub const SHARED_SECRET_LEN: u64 = 32
```

## Storing and wiping keys

The decapsulation key is 32 bytes and cannot be malformed: store it as it is. Wipe it, and any
shared secret, with `std.mem.volatile_zero` when you are done:

```blood
let decaps_key = xwing.generate_decaps_key()?
let secret = xwing.decapsulate(decaps_key, ciphertext)?
// ... use them ...
std.mem.volatile_zero(mut secret)
std.mem.volatile_zero(mut decaps_key)
```

## How it is built

```text
decapsulation key (32 bytes)
  └─ SHAKE256 → 96 bytes
       ├─ 64 bytes → ML-KEM-768 key pair
       └─ 32 bytes → X25519 secret → X25519 public key

encapsulation key = ML-KEM-768 encapsulation key ‖ X25519 public key
ciphertext        = ML-KEM-768 ciphertext        ‖ one-time X25519 public key
shared secret     = SHA3-256( ML-KEM secret ‖ X25519 secret ‖
                              one-time X25519 public key ‖ X25519 public key ‖ label )
```

The label is the six bytes `\.//^\`. The ML-KEM half comes from the [`mlkem_core`](mlkem.md#supplying-the-randomness-yourself) package
in this repository; X25519, SHAKE256 and SHA3-256 come from Blood's standard library.

## Working with other implementations

Keys, ciphertexts and shared secrets are the byte strings the draft defines. The package
reproduces the first test vector of the draft and both X-Wing vectors shipped with Go's
`crypto/hpke`, where the scheme is the KEM named MLKEM768-X25519 (HPKE KEM 0x647a).

An implementation that follows the draft's pseudocode to the letter accepts
[low-order points](#low-order-points) and this package does not. That cannot affect two honest
parties.

The specification is still an Internet-Draft. If a later revision changes the scheme, this
package will have to follow.
