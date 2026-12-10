# Post-quantum signers (experimental)

**Experimental, unaudited, not for production.** This module is not covered by the OtterSec audit, is not part of `all`, and may change or disappear without notice.

`PqcSigner` is independent of `SolanaSigner`: it signs `message` exactly as given. Domain framing, such as Vector's `"vector:" || digest`, is the caller's job.

| Feature         | Signer            | Library             | Signature   | Public key  |
| --------------- | ----------------- | ------------------- | ----------- | ----------- |
| `pqc_mldsa44`   | `MlDsa44Signer`   | `fips204` 0.5       | 2,420 bytes | 1,312 bytes |
| `pqc_falcon512` | `Falcon512Signer` | `falcon-rust` 0.3.1 | 666 bytes   | 897 bytes   |
| `pqc_all`       | both              |                     |             |             |

Each signer is built with `generate()` (returns the 32-byte seed once, for the caller to store), `from_seed`, or `from_bytes` (a 32-byte seed or the full secret key: 2,560 bytes for ML-DSA-44, 1,281 for Falcon-512).

## Caveats

- **ML-DSA-44** signs with an empty FIPS 204 context. Keys are zeroized on drop.
- **Falcon-512 signing is not constant-time.** `falcon-rust` is a pure-Rust implementation whose sampler and arithmetic may leak timing. Its secret key is not zeroized on drop.
- **Key input leaves one unzeroized copy.** `fips204`'s `PrivateKey::try_from_bytes` and `falcon-rust`'s `SecretKey::generate_from_seed` take their input by value and neither has a by-reference constructor, so ML-DSA-44 `from_bytes` with a full secret key and Falcon-512 `from_seed` leave a stack copy the `Zeroizing` wrapper cannot reach.
- **The Falcon-512 seed format is `falcon-rust`-specific.** Another Falcon implementation derives a different key from the same 32 bytes; keep the full 1,281-byte secret key if you need portability.
- Falcon-512 signatures are emitted in the padded format (header `0x39`, zero-padded to 666 bytes) that Vector accounts verify.
