# Post-quantum signers (experimental)

**Experimental, unaudited, not for production.** This module is not covered by the OtterSec audit, is not part of `all`, and may change or disappear without notice.

`PqcSigner` is independent of `SolanaSigner`: it signs `message` exactly as given. Domain framing, such as Vector's `"vector:" || digest`, is the caller's job.

| Feature         | Signer            | Library             | Signature   | Public key  |
| --------------- | ----------------- | ------------------- | ----------- | ----------- |
| `pqc_mldsa44`   | `MlDsa44Signer`   | `fips204` 0.5  | 2,420 bytes | 1,312 bytes |
| `pqc_falcon512` | `Falcon512Signer` | `fn-dsa` 0.3.0 | 666 bytes   | 897 bytes   |
| `pqc_all`       | both              |                |             |             |

Each signer is built with `generate()` (returns the 32-byte seed once, for the caller to store), `from_seed`, or `from_bytes` (a 32-byte seed or the full secret key: 2,560 bytes for ML-DSA-44, 1,281 for Falcon-512).

## Caveats

- **ML-DSA-44** signs with an empty FIPS 204 context. Keys are zeroized on drop.
- **Falcon-512 uses `fn-dsa` 0.3's original-Falcon mode** (`HASH_ID_ORIGINAL_FALCON`, no domain context), which Vector accounts verify. Upstream treats it as obsolescent and 0.4 removed it, so the dependency is pinned to `=0.3.0`. Keys are zeroized on drop.
- **Key input leaves one unzeroized copy.** `fips204`'s `PrivateKey::try_from_bytes` takes its input by value and has no by-reference constructor, so ML-DSA-44 `from_bytes` with a full secret key leaves a stack copy the `Zeroizing` wrapper cannot reach.
- **The Falcon-512 seed format is `fn-dsa`-specific.** The 32-byte seed is `fn-dsa` 0.3's keygen seed; another Falcon implementation derives a different key from the same bytes. A golden test catches drift. The mapping also depends on `fn-dsa`'s `shake256x4` cargo feature: with it on anywhere in the dependency graph, the same seed expands to a different key, silently. The seed is only portable across builds with `fn-dsa/shake256x4` off; the 1,281-byte secret key is the feature-independent backup format.
- Falcon-512 signatures are emitted in the padded format (header `0x39`, 666 bytes) that Vector accounts verify.
