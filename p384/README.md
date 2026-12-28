# p384

NIST P-384 (`secp384r1`) ECDH and ECDSA with SHA-384 for Blood 0.0.25.

No independent review has been done.

## Overview

`p384` is a thin adapter over Blood v0.0.25's `pkg/tls` P-384 primitives (pinned in `package.lock` at `refs/tags/v0.0.25`, commit `427981f4d5a53da52eaa1f70b75170bd23c2de46`). It adds:

- Mandatory local scalar pre-validation (`tls.p384_scalar_valid`) before every call to `tls.p384_public_into`, `tls.p384_shared`, and `tls.ecdsa_p384_sign` so `ec_scalar_accepted` can never trap.
- Strict uncompressed SEC 1 point validation (`0x04 || X || Y`, 97 bytes only). Compressed (`0x02`/`0x03`), hybrid (`0x06`/`0x07`), infinity, off-curve, and out-of-range points are rejected with `Error.BadPoint`.
- Linear `PrivateKey` and `SharedSecret` wrappers backed by `tls.Secret48` with explicit `.wipe()`, redacted `Show` (`<REDACTED>`), and constant-time equality (`std.crypto.ct_eq_fixed`).
- Strict ASN.1 DER `Ecdsa-Sig-Value` (RFC 3279 §2.2.3) and SSH `(mpint r, mpint s)` / `ecdsa-sha2-nistp384` public key and signature blob encodings (RFC 5656 §3.1, RFC 4251 §5).

See [docs/p384.md](../docs/p384.md) for full specification references, nonce policy, and security notes.
