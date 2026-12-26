#!/usr/bin/env python3
"""Prints the known answers the Blood tests are checked against.

    python3 tools/vectors.py            # vectors, after cross-checking the reference
    python3 tools/vectors.py --tables   # the constant tables in mlkem/src/ntt.blood
    python3 tools/vectors.py --long     # the 10,000-round hashes (about half an hour)

The answers come from `fips203.py`, a transcription of the standard. Before
printing anything this script checks that transcription against every other
implementation it can find:

  * kyber-py (`pip install kyber-py`), all three parameter sets
  * OpenSSL through `cryptography`, ML-KEM-768 and ML-KEM-1024
  * the "accumulated" ML-KEM-768 hash published in Go's crypto/mlkem tests

A missing library is reported and skipped; a disagreement stops the script.
Inputs are derived from labels with SHAKE256, so the output never changes.
"""

import hashlib
import sys

import fips203
from fips203 import ALL, MLKEM768

# From TestAccumulated in Go's crypto/mlkem (100 iterations, ML-KEM-768).
GO_ACCUMULATED_768_100 = "1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415"


def labelled(label: str, n: int) -> bytes:
    return hashlib.shake_256(("blood-pq/mlkem/" + label).encode()).digest(n)


def sha3(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def accumulated(p: fips203.Params, rounds: int) -> str:
    """The test from Go's crypto/mlkem, for any parameter set.

    Runs `rounds` rounds of keygen, encapsulation, decapsulation and
    decapsulation of a random ciphertext, with every input drawn from one
    SHAKE128 stream, and hashes all the outputs together.
    """
    per_round = 64 + 32 + p.ct_len
    stream = hashlib.shake_128(b"").digest(rounds * per_round)
    out = hashlib.shake_128()
    for n in range(rounds):
        chunk = stream[n * per_round : (n + 1) * per_round]
        seed, m, random_ct = chunk[:64], chunk[64:96], chunk[96:]
        ek, dk = fips203.keygen_internal(p, seed[:32], seed[32:])
        out.update(ek)
        key, ct = fips203.encaps_internal(p, ek, m)
        out.update(ct + key)
        assert fips203.decaps_internal(p, dk, ct) == key
        out.update(fips203.decaps_internal(p, dk, random_ct))
    return out.digest(32).hex()


def cross_check() -> None:
    assert accumulated(MLKEM768, 100) == GO_ACCUMULATED_768_100, "Go accumulated vector"
    print("# agrees with Go's accumulated ML-KEM-768 vector")

    try:
        from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024

        for p, other in zip(ALL, [ML_KEM_512, ML_KEM_768, ML_KEM_1024]):
            for trial in range(10):
                d, z, m = (labelled(f"check/{p.name}/{trial}/{part}", 32) for part in "dzm")
                ek, dk = fips203.keygen_internal(p, d, z)
                key, ct = fips203.encaps_internal(p, ek, m)
                bad = bytes([ct[0] ^ 1]) + ct[1:]
                assert (ek, dk) == other._keygen_internal(d, z), "kyber-py keygen"
                assert (key, ct) == other._encaps_internal(ek, m), "kyber-py encaps"
                assert other.decaps(dk, ct) == key == fips203.decaps_internal(p, dk, ct)
                assert other.decaps(dk, bad) == fips203.decaps_internal(p, dk, bad) != key
        print("# agrees with kyber-py on ML-KEM-512, ML-KEM-768 and ML-KEM-1024")
    except ImportError:
        print("# kyber-py not installed: skipped")

    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem as openssl

        classes = {"ML-KEM-768": openssl.MLKEM768PrivateKey, "ML-KEM-1024": openssl.MLKEM1024PrivateKey}
        for p in ALL:
            if p.name not in classes:
                continue
            for trial in range(10):
                d, z, m = (labelled(f"check/{p.name}/{trial}/{part}", 32) for part in "dzm")
                ek, dk = fips203.keygen_internal(p, d, z)
                key, ct = fips203.encaps_internal(p, ek, m)
                theirs = classes[p.name].from_seed_bytes(d + z)
                assert theirs.public_key().public_bytes_raw() == ek, "OpenSSL keygen"
                assert theirs.decapsulate(ct) == key, "OpenSSL decaps"
                their_key, their_ct = theirs.public_key().encapsulate()
                assert fips203.decaps_internal(p, dk, their_ct) == their_key, "OpenSSL encaps"
        print("# agrees with OpenSSL on ML-KEM-768 and ML-KEM-1024")
    except ImportError:
        print("# cryptography with ML-KEM not installed: skipped")


def print_vectors() -> None:
    for p in ALL:
        print(f"\n## {p.name}")
        for n in range(2):
            seed, m = labelled(f"{p.name}/{n}/seed", 64), labelled(f"{p.name}/{n}/m", 32)
            ek, dk = fips203.keygen_internal(p, seed[:32], seed[32:])
            key, ct = fips203.encaps_internal(p, ek, m)
            bad = bytes([ct[0] ^ 1]) + ct[1:]
            print(f"seed            {seed.hex()}")
            print(f"m               {m.hex()}")
            print(f"sha3-256(ek)    {sha3(ek)}")
            print(f"sha3-256(dk)    {sha3(dk)}")
            print(f"sha3-256(ct)    {sha3(ct)}")
            print(f"shared secret   {key.hex()}")
            print(f"after bit flip  {fips203.decaps_internal(p, dk, bad).hex()}")
            print()
        print(f"accumulated, 100 rounds   {accumulated(p, 100)}")

    print("\n## Encapsulation keys that must be refused (ML-KEM-768)")
    seed = labelled("ML-KEM-768/0/seed", 64)
    ek, _ = fips203.keygen_internal(MLKEM768, seed[:32], seed[32:])
    # Overwrite the first two 12-bit numbers. 0xd01 is q; 0xfff is the largest.
    for name, first3 in [("first number is q", bytes([0x01, 0x0D, 0x00])), ("first two are 4095", bytes([0xFF, 0xFF, 0xFF]))]:
        forged = first3 + ek[3:]
        assert not fips203.ek_is_valid(MLKEM768, forged)
        print(f"{name}: bytes 0..3 = {first3.hex()}")


def print_building_blocks() -> None:
    """Answers for the private pieces, each hashed in its 12-bit encoding."""
    print("\n## Building blocks")
    encoded = lambda f: sha3(fips203.byte_encode(12, f))
    rho, sigma = labelled("rho", 32), labelled("sigma", 32)
    print(f"rho             {rho.hex()}")
    print(f"sigma           {sigma.hex()}")
    a_hat = fips203.sample_ntt(rho + bytes([1, 2]))
    print(f"sample_ntt(rho, 1, 2)          {encoded(a_hat)}")
    noise = {eta: fips203.sample_poly_cbd(eta, fips203.PRF(eta, sigma, 5)) for eta in (2, 3)}
    for eta, f in noise.items():
        print(f"sample_noise({eta}, sigma, 5)       {encoded(f)}")
    f_hat = fips203.ntt(noise[3])
    print(f"ntt(noise 3)                   {encoded(f_hat)}")
    print(f"multiply_ntts(a_hat, f_hat)    {encoded(fips203.multiply_ntts(a_hat, f_hat))}")
    print(f"ntt_inverse(a_hat)             {encoded(fips203.ntt_inverse(a_hat))}")
    for d in (1, 4, 5, 10, 11):
        packed = fips203.byte_encode(d, [fips203.compress(d, x) for x in a_hat])
        print(f"compress and encode, d = {d:<2}    {sha3(packed)}")


def print_tables() -> None:
    print(f"Q_RECIPROCAL = floor(2^40 / q) = {(1 << 40) // fips203.Q}")
    print(f"INVERSE_OF_128 = {pow(128, -1, fips203.Q)}")
    for name, values in [("ZETAS", fips203.ZETAS), ("GAMMAS", fips203.GAMMAS)]:
        rows = [", ".join(f"{x:4d}" for x in values[i : i + 16]) for i in range(0, 128, 16)]
        rows[0] = f"{values[0]}u16".rjust(4) + rows[0][4:]
        print(f"priv const {name}: [u16; 128] = [\n    " + ",\n    ".join(rows) + ",\n]")


if __name__ == "__main__":
    if "--tables" in sys.argv:
        print_tables()
    elif "--long" in sys.argv:
        # About half an hour. The ML-KEM-768 line is Go's default TestAccumulated value.
        for p in ALL:
            print(f"{p.name} accumulated, 10000 rounds   {accumulated(p, 10000)}", flush=True)
    else:
        cross_check()
        print_vectors()
        print_building_blocks()
