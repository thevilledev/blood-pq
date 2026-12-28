# composite reference

SSH composite signature algorithm `ssh-mldsa87-p384` (`draft-ietf-sshm-composite-sigs-04` §4.1–§4.2).

No independent review has been done.

## Construction

`composite` combines FIPS 204 ML-DSA-87 (`mldsa`) and NIST P-384 ECDSA with SHA-384 (`p384`):

- **Message representative `M'`** (130 bytes, §4.2.1–§4.2.2.2):
  `M' = "CompositeAlgorithmSignatures2025" (32 B) || "COMPSIG-MLDSA87-ECDSA-P384-SHA512" (33 B) || 0x00 (1 B) || SHA512(M) (64 B)`.
- **ML-DSA-87 signature** (4627 bytes, §4.2.2.2):
  `ML-DSA-87.Sign(mldsa_seed, M', ctx="COMPSIG-MLDSA87-ECDSA-P384-SHA512")`, hedged with 32 bytes from `std.sys.Random`.
- **ECDSA-P384 signature** (§4.2.2.2):
  `ECDSA-P384.Sign(d, SHA-384(M'))` using deterministic RFC 6979 nonces, encoded as canonical SSH `mpint r || mpint s`.
- **Wire public key** (exact 2717 bytes, §4.1.2.1 & §4.1.3):
  `string "ssh-mldsa87-p384" || string (byte[2592] mldsa_pk || string Q)` where `Q` is validated as a 97-byte uncompressed P-384 point (`0x04 || X || Y`).
- **Wire signature** (4661–4757 bytes, §4.2.2.3):
  `string "ssh-mldsa87-p384" || string (byte[4627] mldsa_sig || mpint r || mpint s)`.
- **Agent / inner private key** (§4.1.4):
  `string "ssh-mldsa87-p384" || string composite_public_key || string (byte[32] mldsa_seed || mpint d)`. On decode, both `d * G == Q` and `ML-DSA-87.KeyGen_internal(mldsa_seed).pk == mldsa_pk` are verified (`KEY-6`).

## Security properties

- **Key separation (`SIG-7`)**: `composite.generate()` creates fresh ML-DSA-87 and P-384 keys exclusively for composite use; no constructor accepts an existing standalone `p384.PrivateKey` or `mldsa.KeyPair`.
- **Secret handling**: `PrivateKey` is a `linear struct` holding `std.crypto.Secret<[u8; 32]>` and `p384.PrivateKey`. It requires `.wipe()`, redacts `Show` as `<REDACTED>`, and compares in constant time.
- **Unconditional dual verification (`SIG-4`)**: `verify` always evaluates BOTH `mldsa.verify` and `p384.verify_ssh_rs` (no short-circuit) and fails with a single `Error.InvalidSignature` without revealing which component or encoding check failed.
- **Capabilities**: `caps: [.Random, .Fs]`. `.Fs` is inherited solely from `p384` -> Blood `pkg/tls` (`TrustStore.system()`); `composite` never calls `std.sys.Fs`.

## OpenSSH 10.7 offline interoperability

`tools/openssh_sshsig_interop.py` tests bidirectional `ssh-keygen -Y sign` and `ssh-keygen -Y verify` (`PROTOCOL.sshsig`) against OpenSSH 10.7 (`V_10_7_P1`) for both `ssh-mldsa87-p384` and `ecdsa-sha2-nistp384`, plus loading an OpenSSH-generated `ssh-mldsa87-p384` private key via `composite.decode_private_key`:

```sh
python3 tools/openssh_sshsig_interop.py --ssh-keygen /path/to/openssh-10.7/ssh-keygen
```

All keys, messages, and signature files are created in a temporary directory and removed on exit.
