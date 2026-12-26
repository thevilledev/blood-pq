"""X-Wing, transcribed from draft-connolly-cfrg-xwing-kem onto Python.

X-Wing is a hybrid KEM: ML-KEM-768 and X25519 run side by side, and SHA3-256
combines their two secrets. This is the reference the Blood tests are checked
against. It builds on `fips203.py`, is not constant-time, and must not be used
for real keys.
"""

import hashlib

import fips203
from fips203 import MLKEM768

LABEL = bytes.fromhex("5c2e2f2f5e5c")  # the ASCII drawing \./ /^\

SEED_LEN = 32
ENCAPS_KEY_LEN = 1184 + 32
CIPHERTEXT_LEN = 1088 + 32

# X25519, from RFC 7748 §5.
P = 2**255 - 19
BASE = (9).to_bytes(32, "little")


def x25519(k: bytes, u: bytes) -> bytes:
    scalar = int.from_bytes(k, "little") & ~7 & ~(128 << 248) | (64 << 248)
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        bit = (scalar >> t) & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * a % P, c * b % P
        x3, z3 = (da + cb) ** 2 % P, x1 * (da - cb) ** 2 % P
        x2, z2 = aa * bb % P, e * (aa + 121665 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def expand_decaps_key(sk: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """Returns (ML-KEM decapsulation key, X25519 secret, ML-KEM encapsulation key, X25519 public key)."""
    expanded = hashlib.shake_256(sk).digest(96)
    pk_m, sk_m = fips203.keygen_internal(MLKEM768, expanded[:32], expanded[32:64])
    sk_x = expanded[64:96]
    return sk_m, sk_x, pk_m, x25519(sk_x, BASE)


def combiner(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + LABEL).digest()


def encaps_key(sk: bytes) -> bytes:
    _, _, pk_m, pk_x = expand_decaps_key(sk)
    return pk_m + pk_x


def x25519_shared(k: bytes, u: bytes) -> bytes:
    """X25519 that refuses low-order points, as the Blood package does.

    Every such point gives an all-zero result whatever the secret. The draft's
    pseudocode has no such check; for honest inputs the two never differ.
    """
    shared = x25519(k, u)
    if shared == bytes(32):
        raise ValueError("low-order X25519 point")
    return shared


def encapsulate_derand(pk: bytes, eseed: bytes) -> tuple[bytes, bytes]:
    """Returns (shared secret, ciphertext)."""
    pk_m, pk_x = pk[:1184], pk[1184:]
    ek_x = eseed[32:64]
    ct_x = x25519(ek_x, BASE)
    ss_x = x25519_shared(ek_x, pk_x)
    ss_m, ct_m = fips203.encaps_internal(MLKEM768, pk_m, eseed[:32])
    return combiner(ss_m, ss_x, ct_x, pk_x), ct_m + ct_x


def decapsulate(ct: bytes, sk: bytes) -> bytes:
    sk_m, sk_x, _, pk_x = expand_decaps_key(sk)
    ct_m, ct_x = ct[:1088], ct[1088:]
    ss_m = fips203.decaps_internal(MLKEM768, sk_m, ct_m)
    ss_x = x25519_shared(sk_x, ct_x)
    return combiner(ss_m, ss_x, ct_x, pk_x)
