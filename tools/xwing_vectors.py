#!/usr/bin/env python3
"""Prints the known answers the Blood X-Wing tests are checked against.

    python3 tools/xwing_vectors.py          # vectors, after cross-checking the reference
    python3 tools/xwing_vectors.py --long   # also the 1,000-round hash (a few minutes)

The answers come from `xwing.py`, a transcription of the X-Wing draft. Before
printing anything this script checks that transcription against:

  * the two X-Wing vectors shipped with Go's crypto/hpke tests
  * the first test vector of the X-Wing draft
  * RFC 7748's X25519 vector, and OpenSSL's X25519 through `cryptography`

A disagreement stops the script; a missing library is reported and skipped.
"""

import hashlib
import sys

import xwing

# From testdata/hpke-pq.json in Go's crypto/hpke (KEM 0x647a). The file names
# them skRm, ikmE, pkRm, enc and shared_secret; keys and ciphertexts are
# reduced to their SHA3-256 hashes here.
GO_VECTORS = [
    {
        "sk": "b3f98b03126a431ccecc62ae0f68e102c2d8e1cc7b21ba85d821d8e31761e0f8",
        "eseed": "a3a869097e0241158eca5dc6c9e695f9e0d2ee5db51c09c435aab69d56509a43"
        "d94ff76d7d47cf79ecf75394261236cec024bd849cc782e14f7f0738af83daed",
        "pk_hash": "9341ea5055dd2d881a61b7057f9ea202115cf01665472c4b122337cb2b707990",
        "ct_hash": "98372be612bddfe5ae19a4ded0d53bdb7d1040f626f4fb3d971d775d2e702bf7",
        "ss": "b90cf181d95351d1091569487caaf6c3434eeb181a2c4c04631980ce139afa67",
    },
    {
        "sk": "977e67dd1cb3cbe7d2ba07816bd3d3d00f9b57a1c69426a628f4a1ca5ecb49fc",
        "eseed": "2c8f82e0c5ce6aa2ae57c5b99b57076c32ef7b3e18a24b82836bc98d9745c9d5"
        "113b4ca12df3c92f78b06c473dedd42822408ebcc3cf82838eb793c6272659ce",
        "pk_hash": "e7e851fc7e31a6fc39ab94b041ee71242d6a47ddbcefef2d537ce921d6b09477",
        "ct_hash": "3a58575185a1be51c51d68e71e2da6dcbb0579b600bfb0d14473b0f33153cf54",
        "ss": "123e5d533b9b848e8a99543aa042a9a28cbae017a3d7730c5b6adcb23dfbc27f",
    },
]

# The draft draws its inputs from SHAKE128 of the empty string: 32 bytes of
# decapsulation key, then 64 of encapsulation randomness. This is the shared
# secret of its first vector.
DRAFT_VECTOR_1_SS = "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384"


def sha3(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def answers(sk: bytes, eseed: bytes) -> dict:
    pk = xwing.encaps_key(sk)
    ss, ct = xwing.encapsulate_derand(pk, eseed)
    assert xwing.decapsulate(ct, sk) == ss
    # One flipped bit in each half of the ciphertext.
    in_mlkem = bytes([ct[0] ^ 1]) + ct[1:]
    in_x25519 = ct[:-1] + bytes([ct[-1] ^ 1])
    return {
        "sk": sk.hex(),
        "eseed": eseed.hex(),
        "pk_hash": sha3(pk),
        "ct_hash": sha3(ct),
        "ss": ss.hex(),
        "ss after flip in ML-KEM part": xwing.decapsulate(in_mlkem, sk).hex(),
        "ss after flip in X25519 part": xwing.decapsulate(in_x25519, sk).hex(),
    }


def accumulated(rounds: int) -> str:
    """Rounds of key derivation, encapsulation, decapsulation and decapsulation
    of a random ciphertext, inputs from one SHAKE128 stream, outputs hashed."""
    per_round = 32 + 64 + xwing.CIPHERTEXT_LEN
    stream = hashlib.shake_128(b"").digest(rounds * per_round)
    out = hashlib.shake_128()
    for n in range(rounds):
        chunk = stream[n * per_round : (n + 1) * per_round]
        sk, eseed, random_ct = chunk[:32], chunk[32:96], chunk[96:]
        pk = xwing.encaps_key(sk)
        ss, ct = xwing.encapsulate_derand(pk, eseed)
        assert xwing.decapsulate(ct, sk) == ss
        out.update(pk + ct + ss + xwing.decapsulate(random_ct, sk))
    return out.digest(32).hex()


def cross_check() -> None:
    k = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
    u = bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
    assert xwing.x25519(k, u).hex() == "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    print("# X25519 agrees with RFC 7748")

    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

        for n in range(20):
            a, b = (hashlib.shake_256(f"blood-pq/xwing/check/{n}/{side}".encode()).digest(32) for side in "ab")
            public = xwing.x25519(b, xwing.BASE)
            theirs = X25519PrivateKey.from_private_bytes(a).exchange(X25519PublicKey.from_public_bytes(public))
            assert theirs == xwing.x25519(a, public)
        print("# X25519 agrees with OpenSSL")
    except ImportError:
        print("# cryptography not installed: skipped")

    for want in GO_VECTORS:
        got = answers(bytes.fromhex(want["sk"]), bytes.fromhex(want["eseed"]))
        for field in ("pk_hash", "ct_hash", "ss"):
            assert got[field] == want[field], f"Go vector: {field}"
    print("# agrees with both X-Wing vectors in Go's crypto/hpke")

    stream = hashlib.shake_128(b"").digest(96)
    assert answers(stream[:32], stream[32:])["ss"] == DRAFT_VECTOR_1_SS, "draft vector"
    print("# agrees with the X-Wing draft's first test vector")


def print_vectors() -> None:
    stream = hashlib.shake_128(b"").digest(96)
    named = [("The draft's first vector", stream[:32], stream[32:])]
    named += [(f"Go crypto/hpke vector {n + 1}", bytes.fromhex(v["sk"]), bytes.fromhex(v["eseed"])) for n, v in enumerate(GO_VECTORS)]
    for name, sk, eseed in named:
        print(f"\n## {name}")
        for field, value in answers(sk, eseed).items():
            print(f"{field:<30}{value}")
    print(f"\naccumulated, 100 rounds    {accumulated(100)}")


if __name__ == "__main__":
    cross_check()
    print_vectors()
    if "--long" in sys.argv:
        print(f"accumulated, 1000 rounds   {accumulated(1000)}", flush=True)
