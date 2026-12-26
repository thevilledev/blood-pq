"""ML-KEM, transcribed from FIPS 203 onto Python integers.

This is the reference the Blood tests are checked against. It follows the
standard's algorithm numbers and names, favours being easy to compare with the
text over speed, and is not constant-time. Do not use it for real keys.
"""

import hashlib
from dataclasses import dataclass

Q = 3329
N = 256


@dataclass(frozen=True)
class Params:
    name: str
    k: int
    eta1: int
    eta2: int
    du: int
    dv: int

    @property
    def ek_len(self) -> int:
        return 384 * self.k + 32

    @property
    def dk_len(self) -> int:
        return 768 * self.k + 96

    @property
    def ct_len(self) -> int:
        return 32 * (self.du * self.k + self.dv)


MLKEM512 = Params("ML-KEM-512", k=2, eta1=3, eta2=2, du=10, dv=4)
MLKEM768 = Params("ML-KEM-768", k=3, eta1=2, eta2=2, du=10, dv=4)
MLKEM1024 = Params("ML-KEM-1024", k=4, eta1=2, eta2=2, du=11, dv=5)
ALL = [MLKEM512, MLKEM768, MLKEM1024]


# §4.1 hash functions
def H(s: bytes) -> bytes:
    return hashlib.sha3_256(s).digest()


def J(s: bytes) -> bytes:
    return hashlib.shake_256(s).digest(32)


def G(s: bytes) -> tuple[bytes, bytes]:
    digest = hashlib.sha3_512(s).digest()
    return digest[:32], digest[32:]


def PRF(eta: int, s: bytes, b: int) -> bytes:
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


# §4.2.1 conversion and compression
def bits_of(data: bytes) -> list[int]:
    return [(byte >> j) & 1 for byte in data for j in range(8)]


def bytes_of(bits: list[int]) -> bytes:
    return bytes(sum(bits[8 * i + j] << j for j in range(8)) for i in range(len(bits) // 8))


def compress(d: int, x: int) -> int:
    return ((x << d) + Q // 2) // Q % (1 << d)


def decompress(d: int, y: int) -> int:
    return (y * Q + (1 << (d - 1))) >> d


def byte_encode(d: int, f: list[int]) -> bytes:
    """Algorithm 5."""
    return bytes_of([(a >> j) & 1 for a in f for j in range(d)])


def byte_decode(d: int, data: bytes) -> list[int]:
    """Algorithm 6."""
    bits = bits_of(data)
    m = Q if d == 12 else 1 << d
    return [sum(bits[i * d + j] << j for j in range(d)) % m for i in range(N)]


# §4.2.2 sampling
def sample_ntt(seed: bytes) -> list[int]:
    """Algorithm 7."""
    stream = hashlib.shake_128(seed).digest(3 * 1024)
    a, pos = [], 0
    while len(a) < N:
        c0, c1, c2 = stream[pos : pos + 3]
        pos += 3
        d1 = c0 + 256 * (c1 % 16)
        d2 = c1 // 16 + 16 * c2
        if d1 < Q:
            a.append(d1)
        if d2 < Q and len(a) < N:
            a.append(d2)
    return a


def sample_poly_cbd(eta: int, data: bytes) -> list[int]:
    """Algorithm 8."""
    b = bits_of(data)
    return [
        (sum(b[2 * i * eta + j] for j in range(eta)) - sum(b[2 * i * eta + eta + j] for j in range(eta))) % Q
        for i in range(N)
    ]


# §4.3 the number-theoretic transform
def bitrev7(i: int) -> int:
    return int(f"{i:07b}"[::-1], 2)


ZETAS = [pow(17, bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * bitrev7(i) + 1, Q) for i in range(128)]


def ntt(f: list[int]) -> list[int]:
    """Algorithm 9."""
    f, i, length = list(f), 1, 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def ntt_inverse(f: list[int]) -> list[int]:
    """Algorithm 10."""
    f, i, length = list(f), 127, 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [a * 3303 % Q for a in f]


def multiply_ntts(f: list[int], g: list[int]) -> list[int]:
    """Algorithms 11 and 12."""
    h = [0] * N
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def add(f: list[int], g: list[int]) -> list[int]:
    return [(a + b) % Q for a, b in zip(f, g)]


def sub(f: list[int], g: list[int]) -> list[int]:
    return [(a - b) % Q for a, b in zip(f, g)]


def dot(u: list[list[int]], v: list[list[int]]) -> list[int]:
    total = [0] * N
    for a, b in zip(u, v):
        total = add(total, multiply_ntts(a, b))
    return total


# §5 K-PKE
def kpke_keygen(p: Params, d: bytes) -> tuple[bytes, bytes]:
    """Algorithm 13."""
    rho, sigma = G(d + bytes([p.k]))
    a_hat = [[sample_ntt(rho + bytes([j, i])) for j in range(p.k)] for i in range(p.k)]
    s = [sample_poly_cbd(p.eta1, PRF(p.eta1, sigma, n)) for n in range(p.k)]
    e = [sample_poly_cbd(p.eta1, PRF(p.eta1, sigma, p.k + n)) for n in range(p.k)]
    s_hat = [ntt(f) for f in s]
    e_hat = [ntt(f) for f in e]
    t_hat = [add(dot(a_hat[i], s_hat), e_hat[i]) for i in range(p.k)]
    ek = b"".join(byte_encode(12, f) for f in t_hat) + rho
    dk = b"".join(byte_encode(12, f) for f in s_hat)
    return ek, dk


def kpke_encrypt(p: Params, ek: bytes, m: bytes, r: bytes) -> bytes:
    """Algorithm 14."""
    t_hat = [byte_decode(12, ek[384 * i : 384 * (i + 1)]) for i in range(p.k)]
    rho = ek[384 * p.k :]
    a_hat = [[sample_ntt(rho + bytes([j, i])) for j in range(p.k)] for i in range(p.k)]
    y = [sample_poly_cbd(p.eta1, PRF(p.eta1, r, n)) for n in range(p.k)]
    e1 = [sample_poly_cbd(p.eta2, PRF(p.eta2, r, p.k + n)) for n in range(p.k)]
    e2 = sample_poly_cbd(p.eta2, PRF(p.eta2, r, 2 * p.k))
    y_hat = [ntt(f) for f in y]
    # Row i of the transposed matrix is column i of the matrix.
    u = [add(ntt_inverse(dot([a_hat[j][i] for j in range(p.k)], y_hat)), e1[i]) for i in range(p.k)]
    mu = [decompress(1, bit) for bit in byte_decode(1, m)]
    v = add(add(ntt_inverse(dot(t_hat, y_hat)), e2), mu)
    c1 = b"".join(byte_encode(p.du, [compress(p.du, a) for a in f]) for f in u)
    c2 = byte_encode(p.dv, [compress(p.dv, a) for a in v])
    return c1 + c2


def kpke_decrypt(p: Params, dk: bytes, c: bytes) -> bytes:
    """Algorithm 15."""
    c1, c2 = c[: 32 * p.du * p.k], c[32 * p.du * p.k :]
    step = 32 * p.du
    u = [[decompress(p.du, a) for a in byte_decode(p.du, c1[step * i : step * (i + 1)])] for i in range(p.k)]
    v = [decompress(p.dv, a) for a in byte_decode(p.dv, c2)]
    s_hat = [byte_decode(12, dk[384 * i : 384 * (i + 1)]) for i in range(p.k)]
    w = sub(v, ntt_inverse(dot(s_hat, [ntt(f) for f in u])))
    return byte_encode(1, [compress(1, a) for a in w])


# §6 ML-KEM internal algorithms
def keygen_internal(p: Params, d: bytes, z: bytes) -> tuple[bytes, bytes]:
    """Algorithm 16."""
    ek, dk_pke = kpke_keygen(p, d)
    return ek, dk_pke + ek + H(ek) + z


def encaps_internal(p: Params, ek: bytes, m: bytes) -> tuple[bytes, bytes]:
    """Algorithm 17. Returns (shared secret, ciphertext)."""
    key, r = G(m + H(ek))
    return key, kpke_encrypt(p, ek, m, r)


def decaps_internal(p: Params, dk: bytes, c: bytes) -> bytes:
    """Algorithm 18."""
    k = p.k
    dk_pke, ek = dk[: 384 * k], dk[384 * k : 768 * k + 32]
    h, z = dk[768 * k + 32 : 768 * k + 64], dk[768 * k + 64 :]
    m = kpke_decrypt(p, dk_pke, c)
    key, r = G(m + h)
    return key if c == kpke_encrypt(p, ek, m, r) else J(z + c)


# §7 input checks
def ek_is_valid(p: Params, ek: bytes) -> bool:
    """The length and modulus checks of §7.2."""
    if len(ek) != p.ek_len:
        return False
    return all(byte_encode(12, byte_decode(12, ek[384 * i : 384 * (i + 1)])) == ek[384 * i : 384 * (i + 1)] for i in range(p.k))


def dk_is_valid(p: Params, dk: bytes) -> bool:
    """The length and hash checks of §7.3."""
    k = p.k
    return len(dk) == p.dk_len and H(dk[384 * k : 768 * k + 32]) == dk[768 * k + 32 : 768 * k + 64]
