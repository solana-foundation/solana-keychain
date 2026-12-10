# Post-quantum signers (experimental)

**Experimental, unaudited, not for production.** This module is not covered by the OtterSec audit, is not part of `all`, and may change or disappear without notice.

`PqcSigner` is independent of `SolanaSigner`: it signs `message` exactly as given. Domain framing, such as Vector's `"vector:" || digest`, is the caller's job.

Enable one of the opt-in features (`memory_pqc`, `aws_kms_pqc`, `gcp_kms_pqc`), or `pqc_all` for all of them.

## In-memory (`memory_pqc`)

`MemoryPqcSigner` takes the scheme at construction:

```rust
use solana_keychain::{MemoryPqcSigner, PqcScheme, PqcSigner};

let signer = MemoryPqcSigner::from_bytes(PqcScheme::Falcon512, &key_bytes)?;
let signature = signer.sign_pqc(message).await?;
```

| `PqcScheme` | Signer            | Library        | Signature   | Public key  | Full secret key |
| ----------- | ----------------- | -------------- | ----------- | ----------- | --------------- |
| `MlDsa44`   | `MlDsa44Signer`   | `fips204` 0.5  | 2,420 bytes | 1,312 bytes | 2,560 bytes     |
| `Falcon512` | `Falcon512Signer` | `fn-dsa` 0.3.0 | 666 bytes   | 897 bytes   | 1,281 bytes     |

Constructors: `generate(scheme)` (returns the 32-byte seed once, for the caller to store), `from_seed(scheme, seed)`, or `from_bytes(scheme, bytes)` (a 32-byte seed or the full secret key). The per-scheme signers are also public with the same constructors minus the scheme.

## KMS-backed ML-DSA-44 (`aws_kms_pqc`, `gcp_kms_pqc`)

Both KMS signers implement `PqcSigner` for ML-DSA-44 keys only, sign raw messages with an empty FIPS 204 context, and locally verify every returned 2,420-byte signature with `fips204` before returning (a mismatch fails with `SignerError::SigningFailed`).

| Feature       | Signer            | Config                  | Key algorithm / spec                | Raw message limit |
| ------------- | ----------------- | ----------------------- | ----------------------------------- | ----------------- |
| `aws_kms_pqc` | `AwsKmsPqcSigner` | `AwsKmsPqcSignerConfig` | `ML_DSA_44` / `ML_DSA_SHAKE_256`    | 4,096 bytes       |
| `gcp_kms_pqc` | `GcpKmsPqcSigner` | `GcpKmsPqcSignerConfig` | `PQ_SIGN_ML_DSA_44`                 | 65,536 bytes      |

- **Public key provisioning**: `from_config` (and `from_client`) accepts an optional pinned `public_key: Option<[u8; 1312]>`. When `None`, the signer fetches and validates the public key from KMS at startup (AWS `GetPublicKey` SubjectPublicKeyInfo DER with RFC 9881 OID `2.16.840.1.101.3.4.3.17`; GCP `GetPublicKey` with `PublicKeyFormat::NistPqc`). When `Some`, no network call is made on construction and every signature is verified against the pinned key. Sync `with_client` takes a pinned `[u8; 1312]`.
- **Health check**: Both signers expose an inherent `pub async fn is_available(&self) -> bool` checking key metadata/algorithm and matching `GetPublicKey` output against the signer's public key.
- **Pure ML-DSA only**: Messages exceeding the provider's raw message limit are rejected before calling KMS (`EXTERNAL_MU` is not supported).
- **Integration tests**: Live KMS tests live in `rust/src/tests/test_aws_kms_pqc_integration.rs` (`AWS_KMS_PQC_KEY_ID`, optional `AWS_KMS_PQC_REGION`) and `rust/src/tests/test_gcp_kms_pqc_integration.rs` (`GCP_KMS_PQC_KEY_NAME`) behind the `integration-tests` feature.

## Caveats

- **ML-DSA-44** signs with an empty FIPS 204 context. Keys are zeroized on drop.
- **Falcon-512 uses `fn-dsa` 0.3's original-Falcon mode** (`HASH_ID_ORIGINAL_FALCON`, no domain context), which Vector accounts verify. Upstream treats it as obsolescent and 0.4 removed it, so the dependency is pinned to `=0.3.0`. Keys are zeroized on drop.
- **Key input leaves one unzeroized copy.** `fips204`'s `PrivateKey::try_from_bytes` takes its input by value and has no by-reference constructor, so ML-DSA-44 `from_bytes` with a full secret key leaves a stack copy the `Zeroizing` wrapper cannot reach.
- **The Falcon-512 seed format is `fn-dsa`-specific.** The 32-byte seed is `fn-dsa` 0.3's keygen seed; another Falcon implementation derives a different key from the same bytes. A golden test catches drift. The mapping also depends on `fn-dsa`'s `shake256x4` cargo feature: with it on anywhere in the dependency graph, the same seed expands to a different key, silently. The seed is only portable across builds with `fn-dsa/shake256x4` off; the 1,281-byte secret key is the feature-independent backup format.
- Falcon-512 signatures are emitted in the padded format (header `0x39`, 666 bytes) that Vector accounts verify.
