# solana-keychain (Kotlin)

**Solana transaction signing for Kotlin on JVM and Android**

The Kotlin implementation of the `solana-keychain` signer contract. Calls block,
as in Go. Ed25519 signing comes from [BouncyCastle](https://www.bouncycastle.org/),
because the JDK cannot derive a public key from a seed. Signatures are verified
in house under ZIP-215, as in Go, TypeScript and Rust.

## Supported Backends

| Backend | Use Case | Package | Status |
| --- | --- | --- | --- |
| **Memory** | Local keypairs, development, testing | `com.solana.keychain.memory` | ✅ Available |

## Installation

No artifact is published yet. Build from this directory with JDK 17 and
Gradle 9.7.1 (the version `kotlin-ci.yml` pins):

```bash
gradle installDist   # jar and BouncyCastle under build/install/solana-keychain/lib
```

## Quick Start

### Memory Signer

```kotlin
import com.solana.keychain.memory.MemorySigner

// A base58 64-byte key or a "[1,2,...]" byte array.
val signer = MemorySigner.fromPrivateKeyString("[41,99,180,88,51,57,48,80,61,63,219,75,176,49,116,254,...]")
// Also: MemorySigner.fromBytes(seedOrKeypair), MemorySigner.fromKeypairFile("id.json")

println(signer.address)
```

### Sign a message

```kotlin
val signature: ByteArray = signer.signMessage("Hello Solana!".toByteArray())
```

### Sign a transaction

`signTransaction` takes wire bytes of a legacy or v0 transaction:

```kotlin
val signed = signer.signTransaction(wireBytes)
signed.encodedTransaction // base64 wire transaction
signed.signature          // this signer's signature
signed.isComplete         // are all required signatures present?
```

## Errors

Every failure is a `SignerError`. Its `message` and `toString()` carry only the
code's fixed generic message; the detail stays in `detail`. Match on `code`:

| Code | Raised when |
| --- | --- |
| `SIGNER_INVALID_PRIVATE_KEY` | A key is not 32 or 64 bytes, a 64-byte key's public half does not match its seed, or a string or file does not decode to 64 bytes |
| `SIGNER_IO_ERROR` | A keypair file cannot be read |
| `SIGNER_SERIALIZATION_ERROR` | A transaction is truncated, has trailing bytes, a non-canonical length, an unsupported version, fewer account keys or more signatures than its header requires, or a remote response exceeds 1 MiB |
| `SIGNER_SIGNING_FAILED` | The signer is not a required signer of the transaction, a signature fails verification against the signer's public key, or a remote signer returns a signature of the wrong length or a transaction missing the signer's signature |
| `SIGNER_CONFIG_ERROR` | A remote signer request is not HTTPS |
| `SIGNER_HTTP_ERROR` | A remote request fails, is redirected, or its response body cannot be read in time |
| `SIGNER_REMOTE_API_ERROR` | A remote API answers with an error status. The detail carries the status, never the response body |

## Security

The Kotlin implementation is **not audited**. Audit status is tracked in
[audits/AUDIT_STATUS.md](../audits/AUDIT_STATUS.md).

Decoded key bytes are zeroed after parsing, but the JVM may copy them, and the
signer holds its seed for its lifetime. Treat process memory as sensitive.

## Contributing

```bash
just kotlin-build   # gradle installDist
just kotlin-test    # unit tests
just kotlin-fmt     # spotlessApply (ktlint)
just kotlin-check   # spotlessCheck + unit tests
```

The golden wire-format vectors in `MemorySignerTest.kt` are frozen and must
never be regenerated to make the suite pass.
