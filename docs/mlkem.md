# mlkem API reference

The full API lives in `mlkem`. The [`mlkem_core` package](#supplying-the-randomness-yourself)
offers the same deterministic operations without any host access.

## At a glance

```blood
pub enum ParamSet { Mlkem512, Mlkem768, Mlkem1024 }

pub fn keygen(set: ParamSet) -> KeyPair needs { std.sys.Random } fails { std.os.Errno }
pub fn keygen_from_seed(set: ParamSet, seed: [u8; 64]) -> KeyPair

pub fn encapsulate(set: ParamSet, encaps_key: [u8]) -> Encapsulation
    needs { std.sys.Random } fails { Error, std.os.Errno }
pub fn encapsulate_deterministic(set: ParamSet, encaps_key: [u8], m: [u8; 32]) -> Encapsulation
    fails { Error }

pub fn decapsulate(set: ParamSet, decaps_key: [u8], ciphertext: [u8]) -> [u8; 32] fails { Error }

pub fn check_encaps_key(set: ParamSet, encaps_key: [u8]) fails { Error }
pub fn check_decaps_key(set: ParamSet, decaps_key: [u8]) fails { Error }
```

The rest of this page explains each of these, then covers
[storing keys](#storing-keys), [wiping secrets](#wiping-secrets) and
[working with other implementations](#working-with-other-implementations).

## How the pieces fit

A key-encapsulation mechanism has three steps and two parties.

1. **The receiver** calls `keygen` and gets a `KeyPair`. They publish `encaps_key` and keep
   `decaps_key` secret.
2. **The sender** calls `encapsulate` with the receiver's `encaps_key`. They get a 32-byte
   `shared_secret` to keep and a `ciphertext` to send.
3. **The receiver** calls `decapsulate` with their `decaps_key` and the `ciphertext`, and gets
   the same 32 bytes.

The shared secret is uniformly random and can key a cipher directly. Deriving the cipher key
through a KDF with a label, as [the example](../examples/sealed-note/main.blood) does, keeps
keys for different purposes apart.

## `ParamSet`

```blood
pub enum ParamSet { Mlkem512, Mlkem768, Mlkem1024 }
```

Which size of ML-KEM to use. Every function takes it first. Both sides must use the same one;
keys and ciphertexts of one set are refused by another.

Each set knows its name and its sizes in bytes:

| Method | `.Mlkem512` | `.Mlkem768` | `.Mlkem1024` |
| --- | --- | --- | --- |
| `set.name()` | `"ML-KEM-512"` | `"ML-KEM-768"` | `"ML-KEM-1024"` |
| `set.encaps_key_len()` | 800 | 1184 | 1568 |
| `set.decaps_key_len()` | 1632 | 2400 | 3168 |
| `set.ciphertext_len()` | 768 | 1088 | 1568 |

ML-KEM-768 is the usual choice. ML-KEM-512 is smaller with a thinner security margin;
ML-KEM-1024 is larger with a wider one.

## `keygen`

```blood
pub fn keygen(set: ParamSet) -> KeyPair needs { std.sys.Random } fails { std.os.Errno }

pub struct KeyPair {
    pub encaps_key: Vec<u8>   // public
    pub decaps_key: Vec<u8>   // secret
}
```

Makes a new key pair from the system's random source. Fails only if the system gives no
random bytes.

```blood
let keys = mlkem.keygen(.Mlkem768)?
publish(keys.encaps_key)
```

## `keygen_from_seed`

```blood
pub fn keygen_from_seed(set: ParamSet, seed: [u8; 64]) -> KeyPair
```

Makes the key pair that belongs to a 64-byte seed. The same seed and set always give the same
keys, so the seed alone is enough to [store a key](#storing-keys).

The seed must be 64 bytes from a cryptographic random source, used for nothing else. Anyone
who learns it has the decapsulation key. It is the value FIPS 203 calls `d || z`.

## `encapsulate`

```blood
pub fn encapsulate(set: ParamSet, encaps_key: [u8]) -> Encapsulation
    needs { std.sys.Random } fails { Error, std.os.Errno }

pub struct Encapsulation {
    pub ciphertext: Vec<u8>         // public: send it
    pub shared_secret: [u8; 32]     // secret: keep it
}
```

Makes a fresh shared secret and the ciphertext that carries it to the owner of `encaps_key`.
Every call gives a different secret and ciphertext.

Fails with `Error.BadEncapsKey` if the key is not well-formed for `set`. Passing that check
does not mean the key belongs to who you think it does.

```blood
let sent = mlkem.encapsulate(.Mlkem768, their_encaps_key)?
send(sent.ciphertext)
use_key(sent.shared_secret)
```

## `encapsulate_deterministic`

```blood
pub fn encapsulate_deterministic(set: ParamSet, encaps_key: [u8], m: [u8; 32]) -> Encapsulation
    fails { Error }
```

`encapsulate` with its 32 random bytes supplied by the caller. The same inputs always give the
same output, which is what known-answer tests need.

Outside tests, `m` must be secret, uniformly random and never reused. Use `encapsulate` unless
a protocol tells you how to derive `m`.

## `decapsulate`

```blood
pub fn decapsulate(set: ParamSet, decaps_key: [u8], ciphertext: [u8]) -> [u8; 32] fails { Error }
```

Recovers the shared secret from a ciphertext.

It fails only when an input is not well-formed: `Error.BadDecapsKey` or `Error.BadCiphertext`.
A ciphertext of the right length that was damaged, forged, or made for a different key **does
not fail**. It returns 32 bytes that look random, are the same every time for that key and
ciphertext, and match nothing the sender holds. The standard calls this implicit rejection; it
denies an attacker a yes-or-no answer about their forgeries.

So do not treat a successful return as proof the ciphertext was genuine. The proof comes when
the secret decrypts and authenticates something:

```blood
let secret = mlkem.decapsulate(.Mlkem768, keys.decaps_key, ciphertext)?
// A wrong secret makes this fail with AeadOpenError.BadTag.
std.crypto.chacha20_poly1305_open(secret, nonce, aad, sealed, mut out)?
```

## `check_encaps_key` and `check_decaps_key`

```blood
pub fn check_encaps_key(set: ParamSet, encaps_key: [u8]) fails { Error }
pub fn check_decaps_key(set: ParamSet, decaps_key: [u8]) fails { Error }
```

The checks FIPS 203 §7 requires on keys, on their own. `encapsulate` and `decapsulate` already
run them on every call; call these yourself to reject a key early, for example when it arrives
or when it is loaded from disk.

- `check_encaps_key` checks the length and that every 12-bit number in the key is below q.
- `check_decaps_key` checks the length and that the hash stored in the key matches the
  encapsulation key stored in it. This catches truncation and most accidental damage. It does
  not vouch for the secret part of the key.

## `Error`

```blood
pub enum Error { BadEncapsKey, BadDecapsKey, BadCiphertext }
```

Each variant means an input is not well-formed for the parameter set. None is produced by a
ciphertext that is merely wrong, and none reveals anything about a secret.

- `BadEncapsKey`: the encapsulation key is the wrong length, or holds a number that is not
  below q.
- `BadDecapsKey`: the decapsulation key is the wrong length, or its stored hash does not match
  its stored encapsulation key.
- `BadCiphertext`: the ciphertext is the wrong length.

`Error` derives `Copy`, `Eq` and `Show`.

## Constants

`SEED_LEN` is 64, the bytes in the seed `keygen_from_seed` takes. `SHARED_SECRET_LEN` is 32,
the bytes in the shared secret for every parameter set.

## Storing keys

There are two ways to keep a decapsulation key.

**Keep the seed (recommended).** Make 64 random bytes, store them, and call
`keygen_from_seed` whenever the key is needed. The seed is small and cannot be malformed.
Key generation costs about as much as one decapsulation.

**Keep the expanded key.** Store `decaps_key` as returned. `decapsulate` checks it on every
use and fails with `BadDecapsKey` if it was truncated or damaged.

The encapsulation key is public: store and send it as it is. A copy of it also sits inside the
decapsulation key.

## Wiping secrets

Arrays are wiped with `std.mem.volatile_zero`, vectors with `std.crypto.Wipe.wipe_in_place`:

```blood
let keys = mlkem.keygen(.Mlkem768)?
let secret = mlkem.decapsulate(.Mlkem768, keys.decaps_key, ciphertext)?
// ... use them ...
std.mem.volatile_zero(mut secret)
std.crypto.Wipe.wipe_in_place(mut keys.decaps_key)
```

The package wipes its own working copies of secrets where it can.
[security.md](security.md#wiping) says how far that goes.

## Supplying the randomness yourself

`keygen` and `encapsulate` are the two functions that draw random bytes. Each has a twin that
takes the bytes from the caller, for known-answer tests and for protocols that derive them.

For deterministic use, depend on `mlkem_core` alone. In this workspace, the dependency is
`Dep { name: "mlkem_core" }`, even for a package with `caps: []`. For a Git dependency, use
the [installation command](../README.md#using-ml-kem). The old `v0.1.0` tag predates this split.

```blood
// seed: [u8; 64] and m: [u8; 32], both secret and from a cryptographic random source
let keys = mlkem_core.keygen_from_seed(.Mlkem768, seed)
let sent = mlkem_core.encapsulate_deterministic(.Mlkem768, keys.encaps_key, m)?
let secret = mlkem_core.decapsulate(.Mlkem768, keys.decaps_key, sent.ciphertext)?
```

Use a fresh, uniformly random `m` for every encapsulation. The core also exposes
`check_encaps_key`, `check_decaps_key`, the size constants and the methods on `ParamSet`.
Types such as `mlkem_core.ParamSet` and `mlkem_core.Error` belong to the core namespace.
Existing callers can keep using the full `mlkem` API and its types with `--caps Random`.

## Working with other implementations

Keys, ciphertexts and shared secrets are the byte strings FIPS 203 defines, so they interoperate
with any conforming implementation. The reference the tests are built on has exchanged keys
and ciphertexts with OpenSSL (ML-KEM-768 and ML-KEM-1024) and kyber-py (all three sizes).

The 64-byte seed is `d || z`, the format OpenSSL and Go use for a "seed" private key.
