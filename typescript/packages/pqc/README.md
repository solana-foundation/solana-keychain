# @solana/keychain-pqc

In-memory post-quantum signers (ML-DSA-44 and Falcon-512) and AWS KMS and GCP Cloud KMS ML-DSA-44 signers for TypeScript.

**Experimental, unaudited, for testing only. Not for production.** This package is not covered by the OtterSec audit, is not part of the `@solana/keychain` umbrella or `@solana/keychain-kit-plugin`, and may change or disappear without notice.

`PqcSigner` is independent of `SolanaSigner`: it signs `message` exactly as given. Domain framing, such as Vector's `"vector:" || digest`, is the caller's job. It mirrors the Rust `memory_pqc` feature: see [the Rust PQC README](../../../rust/src/pqc/README.md).

## Installation

```bash
pnpm add @solana/keychain-pqc
```

It uses `SignerError` from `@solana/keychain-core`, so it shares core's `@solana/*` peer dependencies. pnpm and npm install them for you.

The KMS signers need their SDK installed alongside: `@aws-sdk/client-kms` for `@solana/keychain-pqc/aws-kms`, `google-auth-library` for `@solana/keychain-pqc/gcp-kms`.

## Usage

```typescript
import {
    createMemoryPqcSignerFromBytes,
    createMemoryPqcSignerFromSeed,
    generateMemoryPqcSigner,
} from '@solana/keychain-pqc';

// Generate a key. The seed and full secret key are returned once, for you to store.
const { signer, seed, secretKey } = generateMemoryPqcSigner('MlDsa44');

// Restore it later from the seed, or from either the seed or the full secret key.
const fromSeed = createMemoryPqcSignerFromSeed('MlDsa44', seed);
const fromBytes = createMemoryPqcSignerFromBytes('MlDsa44', secretKey);

// The caller frames the message; the signer signs the bytes as given.
const framed = new Uint8Array([...new TextEncoder().encode('vector:'), ...digest]);
const signature = await signer.signPqc(framed);
const publicKey = signer.pqcPublicKey();
```

`signature` and `publicKey` are `{ scheme, bytes }`. Constructors are synchronous and throw a `SignerError` on invalid input; `signPqc` is async.

| Scheme        | Library (`@noble/post-quantum`) | Seed     | Secret key  | Public key  | Signature   |
| ------------- | ------------------------------- | -------- | ----------- | ----------- | ----------- |
| `'MlDsa44'`   | `ml_dsa44`                      | 32 bytes | 2,560 bytes | 1,312 bytes | 2,420 bytes |
| `'Falcon512'` | `falcon512padded`               | 48 bytes | 1,281 bytes | 897 bytes   | 666 bytes   |

Each size is also exported as a constant, such as `MLDSA44_SEED_LEN` and `FALCON512_SIGNATURE_LEN`.

### AWS KMS (ML-DSA-44)

```typescript
import { createAwsKmsPqcSigner } from '@solana/keychain-pqc/aws-kms';

const signer = createAwsKmsPqcSigner({
    keyId: 'arn:aws:kms:us-east-1:123456789012:key/...',
    publicKey, // the key's raw 1,312-byte ML-DSA-44 public key
    region: 'us-east-1',
});
const signature = await signer.signPqc(framed);
```

The public key is pinned, so construction makes no network call. A message of up to 4,096 bytes is sent as `RAW`; a longer one is sent as `EXTERNAL_MU`, with the FIPS 204 mu computed locally. Either way the signature is verified over the full message under the pinned public key before it is returned. Without `credentials`, the AWS SDK's default credential chain is used.

GetPublicKey returns a 1,334-byte DER SubjectPublicKeyInfo. The raw key is the 1,312 bytes after its 22-byte header:

```typescript
const { PublicKey } = await new KMSClient({ region }).send(new GetPublicKeyCommand({ KeyId: keyId }));
const publicKey = PublicKey!.slice(22);
```

Both KMS signers have `isAvailable()`, which resolves `true` only when KMS reports an ML-DSA-44 signing key whose public key matches the signer's. On AWS it needs `kms:DescribeKey` and `kms:GetPublicKey`.

### GCP Cloud KMS (ML-DSA-44)

```typescript
import { createGcpKmsPqcSigner } from '@solana/keychain-pqc/gcp-kms';

const signer = await createGcpKmsPqcSigner({
    keyName: 'projects/my-project/locations/us-east1/keyRings/my-ring/cryptoKeys/my-key/cryptoKeyVersions/1',
});
const signature = await signer.signPqc(framed);
```

The key version must use `PQ_SIGN_ML_DSA_44`. Credentials come from `google-auth-library`'s Application Default Credentials. Creation calls GetPublicKey and rejects any other key with `SIGNER_INVALID_PUBLIC_KEY`; pass the 1,312-byte key as `publicKey` to skip that call. A malformed `keyName` fails with `SIGNER_CONFIG_ERROR`.

Messages are limited to 64 KiB (65,536 bytes); a longer one fails with `SIGNER_SIGNING_FAILED` before KMS is called. Each signature is verified under the key before it is returned. A non-2xx response fails with `SIGNER_REMOTE_API_ERROR`.

## Cross-language keys

Keys move between this package and the Rust `memory_pqc` signer, and signatures from each verify in the other.

- **ML-DSA-44:** the 32-byte seed derives the same key in both.
- **Falcon-512:** the seed is not portable. Rust uses a 32-byte `fn-dsa` 0.3 seed and this package uses `@noble/post-quantum`'s 48-byte seed; the two derive different keys. A 32-byte Falcon-512 seed is rejected with `SIGNER_INVALID_PRIVATE_KEY`.
- **Secret key:** the full secret key (2,560 bytes for ML-DSA-44, 1,281 bytes for Falcon-512) is the format to move a key between implementations. Pass it to `createMemoryPqcSignerFromBytes`.

Golden vectors from each implementation live in [`src/__tests__/vectors/`](./src/__tests__/vectors).

## Caveats

- **Falcon-512 is the original NIST round-3 Falcon** in the padded format (header `0x39`, 666 bytes), which Vector accounts verify. It is not FN-DSA (FIPS 206).
- **ML-DSA-44** signs with an empty FIPS 204 context.
- **Signatures are randomized.** Signing the same message twice gives different bytes: check a signature by verifying it, not by comparing bytes.
- **No zeroization.** JavaScript cannot wipe key memory; treat the whole process memory as sensitive. Rust zeroizes keys on drop.
- **Not constant-time.** `@noble/post-quantum` is pure JavaScript.
- **`@noble/post-quantum` is pinned to `0.7.1`.** A Falcon-512 seed expands to a key through that implementation's keygen, so another version may derive a different key from the same seed. Store the 1,281-byte secret key if the key has to outlive this package version.
- **Imported secret keys are checked before use.** The key must sign a probe message, and the signature must verify under the key's own public key. `@noble/post-quantum` validates a Falcon-512 key's basis when it signs, so a malformed one fails here. A key that fails is rejected with `SIGNER_INVALID_PRIVATE_KEY`. The ML-DSA-44 check is not complete: a key corrupted only in its `t0` part can pass.
- **Every signature is verified under the signer's own public key before it is returned.** One that does not verify fails with `SIGNER_SIGNING_FAILED`, which is how a corrupted key that passed import shows up.
- **Errors are redacted** `SignerError`s from `@solana/keychain-core` (`SIGNER_INVALID_PRIVATE_KEY`, `SIGNER_INVALID_PUBLIC_KEY`, `SIGNER_SIGNING_FAILED`, `SIGNER_CONFIG_ERROR`, `SIGNER_REMOTE_API_ERROR`) and never carry key material.
