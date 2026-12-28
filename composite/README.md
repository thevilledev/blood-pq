# composite

SSH composite signature algorithm `ssh-mldsa87-p384` (`draft-ietf-sshm-composite-sigs-04`) for Blood 0.0.25.

No independent review has been done.

## Overview

Combines FIPS 204 ML-DSA-87 (`mldsa`) and NIST P-384 ECDSA-SHA384 (`p384`) into a single composite SSH key and signature algorithm:

- Pre-hash message representative `M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA87-ECDSA-P384-SHA512" || 0x00 || SHA512(M)` (130 bytes).
- ML-DSA-87 component signs `M'` with context `"COMPSIG-MLDSA87-ECDSA-P384-SHA512"` (4627 bytes, hedged with `std.sys.Random`).
- ECDSA-P384 component signs `SHA-384(M')` with deterministic RFC 6979 nonces.
- Component keys are generated fresh for composite use only and are never shared with standalone ML-DSA or P-384 keys.
- Verification always checks BOTH component signatures and returns a single typed error (`Error.InvalidSignature`) without revealing which component failed.

See [docs/composite.md](../docs/composite.md) for full specification references and OpenSSH 10.7 interoperability instructions.
