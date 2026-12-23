# solana-keychain

**Flexible, framework-agnostic Solana transaction signing for Rust applications**

`solana-keychain` provides a unified interface for signing Solana transactions with multiple backend implementations. Whether you need local keypairs for development, enterprise vault integration, or managed wallet services, this library offers a consistent API across all signing methods.

## Features

- **Unified Interface**: one `SolanaSigner` base trait for all backends, plus one capability trait per backend (`TransactionSigner`, `ModifyingSigner` or `SendingSigner`)
- **Async-First**: Built with `async/await` for modern Rust applications
- **Modular**: Feature flags for zero-cost backend selection
- **Type-Safe**: Compile-time guarantees and error handling
- **Minimal Dependencies**: Only include what you use

## Supported Backends

| Backend | Use Case | Feature Flag |
|---------|----------|--------------|
| **Memory** | Local keypairs, development, testing | `memory` (default) |
| **Vault** | Enterprise key management with HashiCorp Vault | `vault` |
| **Privy** | Embedded wallets with Privy infrastructure | `privy` |
| **Turnkey** | Non-custodial key management via Turnkey | `turnkey` |
| **AWS KMS** | AWS Key Management Service with EdDSA (Ed25519) signing | `aws_kms` |
| **Fireblocks** | Fireblocks institutional custody platform | `fireblocks` |
| **GCP KMS** | Google Cloud Key Management Service with Ed25519 signing | `gcp_kms` |
| **Dfns** | Dfns wallet infrastructure with Ed25519 signing | `dfns` |
| **Para** | MPC wallets with Para infrastructure | `para` |
| **CDP** | Coinbase Developer Platform managed wallet infrastructure | `cdp` |
| **Crossmint** | Crossmint managed wallets (`smart` and `mpc`) | `crossmint` |
| **Openfort** | Openfort backend wallets with TEE-stored keys | `openfort` |
| **Utila** | Utila MPC wallets and automated co-signer flow | `utila` |
| **Fordefi** | Fordefi institutional MPC custody with black-box and native Solana signing | `fordefi` |
| **Ledger** | Ledger hardware wallet over USB-HID; the key never leaves the device and every signature is confirmed on-screen | `ledger` |

## Installation

```toml
[dependencies]
# Basic usage (memory signer only)
solana-keychain = "2.0"

# With CDP support
solana-keychain = { version = "2.0", features = ["cdp"] }

# With Vault support
solana-keychain = { version = "2.0", features = ["vault"] }

# With Crossmint support
solana-keychain = { version = "2.0", features = ["crossmint"] }

# With Openfort support
solana-keychain = { version = "2.0", features = ["openfort"] }

# With Utila support
solana-keychain = { version = "2.0", features = ["utila"] }

# All backends except Ledger, which is opt-in via `ledger`
solana-keychain = { version = "2.0", features = ["all"] }
```

### Solana SDK version

The Solana SDK line is selected by a mutually-exclusive feature (exactly one is required):

| Feature | Solana SDK | Notes |
| --- | --- | --- |
| `sdk-v3` | `solana-sdk` 3.x | |
| `sdk-v4` | `solana-sdk` 4.x | Default |
| `sdk-v5` | `solana-sdk` 5.x | |

```toml
# Use the Solana 4.x SDK line with all backends
solana-keychain = { version = "2.0", default-features = false, features = ["all", "sdk-v4"] }
```

## Quick Start

### Memory Signer (Local Development)

```rust
use solana_keychain::{MemorySigner, SolanaSigner};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create signer from private key
    let signer = MemorySigner::from_private_key_string(
        "[41,99,180,88,51,57,48,80,61,63,219,75,176,49,116,254...]"
    )?;

    // Get public key
    let pubkey = signer.pubkey();
    println!("Public key: {}", pubkey);

    // Sign a message
    let message = b"Hello Solana!";
    let signature = signer.sign_message(message).await?;
    println!("Signature: {}", signature);

    Ok(())
}
```

**Note:** CDP's `sign_message` API only accepts UTF-8 messages. Non-UTF-8 byte payloads will return an error.

**Note:** CDP resolves address lookup tables against a specific network, so `CdpSignerConfig::network` (`"solana"` or `"solana-devnet"`) is required to sign a transaction that references one.

### AWS KMS Signer

```rust
use solana_keychain::{AwsKmsSigner, SolanaSigner};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create signer using AWS KMS
    // Credentials are loaded from the AWS default credential chain
    let signer = AwsKmsSigner::new(
        "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012".to_string(),
        "YourSolanaPublicKeyBase58".to_string(),
        Some("us-east-1".to_string()), // Optional region
    ).await?;

    // Sign a message
    let message = b"Hello Solana!";
    let signature = signer.sign_message(message).await?;
    println!("Signature: {}", signature);

    Ok(())
}
```

### CDP Signer (Coinbase Developer Platform)

```rust
use solana_keychain::{CdpSigner, SolanaSigner};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create signer using CDP managed wallet infrastructure
    // API keys are created at https://portal.cdp.coinbase.com
    let signer = CdpSigner::new(
        std::env::var("CDP_API_KEY_ID")?,   // CDP API key ID
        std::env::var("CDP_API_KEY_SECRET")?,    // Base64 Ed25519 key
        std::env::var("CDP_WALLET_SECRET")?,  // Base64-encoded wallet secret
        std::env::var("CDP_SOLANA_ADDRESS")?, // Solana account address
    ).await?;

    // Get public key
    let pubkey = signer.pubkey();
    println!("Public key: {}", pubkey);

    // Sign a message
    let message = b"Hello Solana!";
    let signature = signer.sign_message(message).await?;
    println!("Signature: {}", signature);

    Ok(())
}
```

**Note:** CDP's `sign_message` API only accepts UTF-8 messages. Non-UTF-8 byte payloads will return an error.

**Note:** CDP resolves address lookup tables against a specific network, so `CdpSignerConfig::network` (`"solana"` or `"solana-devnet"`) is required to sign a transaction that references one.

#### AWS Credentials

The AWS KMS signer uses the **AWS default credential provider chain**. Credentials are automatically loaded from:

1. **Environment variables**: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`
2. **Shared credentials file**: `~/.aws/credentials`
3. **IAM role** (automatic on EC2, ECS, Lambda)
4. **Web identity token** (for EKS/Kubernetes with IRSA)

| Environment | Recommended Method |
|-------------|-------------------|
| **Production on AWS** | IAM role (no explicit credentials needed) |
| **Local development** | Environment variables or `~/.aws/credentials` |
| **CI/CD pipelines** | Environment variables or OIDC |

#### Creating an AWS KMS Key

```bash
aws kms create-key \
  --key-spec ECC_NIST_EDWARDS25519 \
  --key-usage SIGN_VERIFY \
  --description "Solana signing key"
```

Required IAM permissions:
```json
{
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["kms:Sign", "kms:DescribeKey"],
        "Resource": "arn:aws:kms:*:*:key/*"
    }]
}
```

### Para Signer

```rust
use solana_keychain::{Signer, SolanaSigner};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create signer using Para's MPC wallet API
    // API key must start with "sk_", wallet ID must be a valid UUID
    let signer = Signer::from_para(
        "sk_your-api-key".to_string(),
        "your-wallet-uuid".to_string(),
        None, // defaults to https://api.getpara.com
    ).await?;

    // Sign a message
    let message = b"Hello Solana!";
    let signature = signer.sign_message(message).await?;
    println!("Signature: {}", signature);

    Ok(())
}
```

### Crossmint Signer

```rust
use solana_keychain::{CrossmintSigner, CrossmintSignerConfig, SolanaSigner};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut signer = CrossmintSigner::new(CrossmintSignerConfig {
        api_key: std::env::var("CROSSMINT_API_KEY")?,
        wallet_locator: std::env::var("CROSSMINT_WALLET_LOCATOR")?,
        signer_secret: std::env::var("CROSSMINT_SIGNER_SECRET").ok(), // optional
        signer: std::env::var("CROSSMINT_SIGNER").ok(), // optional
        api_base_url: std::env::var("CROSSMINT_API_BASE_URL").ok(), // optional
        poll_interval_ms: None,
        max_poll_attempts: None,
    })?;

    signer.init().await?;

    println!("Public key: {}", signer.pubkey());
    Ok(())
}
```

**Note:** Crossmint `sign_message` is intentionally unsupported in this signer and returns `SigningFailed`.

### Utila Signer

[Utila](https://www.utila.io/) signer for existing Solana wallets.

```rust
use solana_keychain::{Signer, SolanaSigner, UtilaSignerConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let signer = Signer::from_utila(UtilaSignerConfig {
        service_account_email: std::env::var("UTILA_SERVICE_ACCOUNT_EMAIL")?,
        service_account_private_key_pem: std::env::var("UTILA_SERVICE_ACCOUNT_PRIVATE_KEY")?,
        vault_id: std::env::var("UTILA_VAULT_ID")?,
        wallet_id: std::env::var("UTILA_WALLET_ID")?,
        network: std::env::var("UTILA_NETWORK")?,
        api_base_url: std::env::var("UTILA_API_BASE_URL").ok(),
        poll_interval_ms: None,
        max_poll_attempts: None,
        designated_signers: None,
        http_client_config: None,
    }).await?;

    println!("Public key: {}", signer.pubkey());
    Ok(())
}
```

**Note:** Utila `sign_message` is intentionally unsupported in this signer and returns `SigningFailed`. Transaction signing requests are created with `publish=false`; callers remain responsible for broadcasting.

### Openfort Signer

[Openfort backend wallet](https://www.openfort.io/docs/products/server) signer for Solana transactions.

```rust
use solana_keychain::{Signer, SolanaSigner};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create signer using an Openfort backend wallet.
    // The wallet's Solana address is fetched automatically during init.
    let signer = Signer::from_openfort(
        std::env::var("OPENFORT_SECRET_KEY")?,    // sk_test_* / sk_live_*
        std::env::var("OPENFORT_ACCOUNT_ID")?,    // acc_<uuid>
        std::env::var("OPENFORT_WALLET_SECRET")?, // base64 PKCS#8 DER or PEM
        None, // defaults to https://api.openfort.io with default timeouts
    ).await?;

    let message = b"Hello Solana!";
    let signature = signer.sign_message(message).await?;
    println!("Signature: {}", signature);

    Ok(())
}
```

## Core API

Every backend implements the `SolanaSigner` base trait, plus exactly the
capability trait matching its provider's shape:

```rust
#[async_trait]
pub trait SolanaSigner: Send + Sync {
    /// Get the public key of this signer
    fn pubkey(&self) -> Pubkey;

    /// Sign arbitrary message bytes
    async fn sign_message(&self, message: &[u8]) -> Result<Signature, SignerError>;

    /// Check if the signer is available and healthy
    async fn is_available(&self) -> bool;
}

/// Signs the caller's transaction as given; the caller broadcasts the result.
/// Accepts legacy, v0 and v1; v1 requires the `sdk-v4` or `sdk-v5` feature.
#[async_trait]
pub trait TransactionSigner: SolanaSigner {
    async fn sign_transaction(
        &self,
        tx: &mut VersionedTransaction,
    ) -> Result<SignTransactionResult, SignerError>;
}

/// The provider rewrites the transaction before signing it; continue from the
/// returned transaction, never from the bytes submitted.
#[async_trait]
pub trait ModifyingSigner: SolanaSigner {
    async fn modify_and_sign_transaction(
        &self,
        tx: &mut VersionedTransaction,
    ) -> Result<SignTransactionResult, SignerError>;
}

/// The provider signs and broadcasts server-side; the caller's transaction is
/// never mutated, and the returned signature identifies what landed.
#[async_trait]
pub trait SendingSigner: SolanaSigner {
    async fn sign_and_send_transaction(
        &self,
        tx: &VersionedTransaction,
    ) -> Result<Signature, SignerError>;
}
```

### Signer capabilities

The capability trait a backend implements says whether the provider broadcasts;
whether it can sign arbitrary bytes is fixed per backend:

| Backend | Capability trait | `sign_message` |
|---------|------------------|----------------|
| memory, vault, privy, turnkey, aws-kms, fireblocks, gcp-kms, dfns, para, openfort | `TransactionSigner` | yes |
| cdp | `TransactionSigner` | UTF-8 payloads only, otherwise `SerializationError` |
| utila | `TransactionSigner` | `SigningFailed` |
| crossmint | `SendingSigner` | `SigningFailed` |
| fordefi black box (`FordefiBlackBoxSigner`) | `TransactionSigner` | yes |
| fordefi native auto (`FordefiNativeAutoSigner`) | `SendingSigner` | yes |
| fordefi native manual (`FordefiNativeManualSigner`) | `ModifyingSigner` | yes |
| ledger | `TransactionSigner` | yes, but over the off-chain envelope (see below) |
| vector, experimental (`VectorSigner`, see [its README](src/vector/README.md)) | `ModifyingSigner` | `SigningFailed` |
| programmatic, experimental (`ProgrammaticSigner`, see [its README](src/programmatic/README.md)) | `ModifyingSigner` | `SigningFailed` |

Crossmint executes every approved transaction server-side and exposes no
sign-only API, so it is a `SendingSigner` only. It may rewrite the
transaction to sponsor gas, in which case the returned signature identifies the
transaction it landed rather than covering the caller's bytes; the caller's
transaction is never modified.

Fordefi native manual mode rewrites the caller's transaction without
broadcasting it: `modify_and_sign_transaction` replaces `tx`
with the transaction Fordefi signed, so continue from `tx` and never from the
value you built. What Fordefi changed is not diffed, so inspect the result before
you broadcast it.

Ledger is a `TransactionSigner`: the device signs the caller's transaction
exactly as given and the caller broadcasts. Its `sign_message` is the one
deviation from the raw-bytes contract the software backends share. A hardware
wallet cannot raw-ed25519-sign arbitrary bytes; it signs a *structured*
off-chain message, so the payload is wrapped in an envelope and the signature
covers the **envelope**, not the bytes passed in. A plain
`signature.verify(pubkey, message)` over the raw payload will fail. Transaction
signatures have no such caveat and verify identically to any other backend's.

To verify, rebuild the envelope with the public `ledger::ledger_offchain_envelope`:

```rust
let envelope = solana_keychain::ledger::ledger_offchain_envelope(&signer.pubkey(), message)?;
assert!(signature.verify(&signer.pubkey().to_bytes(), &envelope));
```

Note this is **not** `solana_offchain_message`'s serialization. That crate and the
Ledger Solana app implement different layouts, and the crate's envelope is
rejected by the device — it omits the application domain, the signer count and
the signer list (65 bytes for one signer), and the app requires the signing
pubkey to appear in that list. `ledger_offchain_envelope` documents the full
layout. The practical consequence for a verifier is that it must rebuild these
bytes rather than reach for the crate; the payload cap is 1130 bytes.

The unified `Signer` enum wraps all backends in one type and implements only
the base `SolanaSigner` trait. Capability access goes through
`as_transaction_signer()` / `as_modifying_signer()` / `as_sending_signer()`,
which return `None` when
the wrapped backend lacks that shape, and through the enum's own
`sign_and_send`, which routes by variant. Direct use of the concrete signer
types makes a capability mismatch a compile error instead.

### Sign and Send

Getting a transaction on chain with one call depends on the signer's shape. A
`TransactionSigner` signs and a caller-supplied closure broadcasts the
base64-encoded result:

```rust
use solana_keychain::sign_and_send;

let signature = sign_and_send(&signer, &mut tx, |encoded| async move {
    rpc_send(encoded).await
})
.await?;
```

A `SendingSigner` broadcasts through its provider: call
`sign_and_send_transaction` directly. A `ModifyingSigner` rewrites `tx` first, so
the closure has to broadcast the transaction it returned. The unified `Signer`
enum has its own `sign_and_send` method covering all three shapes; for a
broadcasting backend the closure is never called.

### Fordefi Signer

Fordefi comes as three signer types, which differ in whether Fordefi rewrites or broadcasts the transaction and in which entry point exists. `config.chain` and `config.push_mode` pick the type: `Signer::from_fordefi` builds a `FordefiBlackBoxSigner` when `chain` is `None`, a `FordefiNativeManualSigner` when `chain` is set and `push_mode` is `Manual`, and a `FordefiNativeAutoSigner` otherwise. Each type's `from_config` rejects a config meant for another.

- **`FordefiBlackBoxSigner`** (`TransactionSigner`): Signs raw bytes via EdDSA; the wire transaction is assembled locally. Fordefi never parses the transaction, so it cannot apply Solana-aware policy to it, and it does **not** broadcast: `sign_transaction` returns the signed serialized transaction, and **you** submit it to an RPC. Use with a Fordefi black box vault.
- **`FordefiNativeAutoSigner`** (`SendingSigner`, recommended): Uses Solana-specific API types. Fordefi modifies the transaction (at minimum updating the blockhash, and optionally adding priority fees) and **auto-broadcasts** it on-chain (`push_mode: "auto"`). Call `sign_and_send_transaction`, which returns the signature, the on-chain identifier; do not re-send the transaction. The current auto-broadcast request supports only transactions whose sole required signer is the configured Fordefi vault; additional required signers are rejected before submission. Use with a regular Fordefi Solana vault.
- **`FordefiNativeManualSigner`** (`ModifyingSigner`): The same native path, so Fordefi still parses the transaction, but it signs without broadcasting (`push_mode: "manual"`). `modify_and_sign_transaction` replaces your `&mut VersionedTransaction` with the transaction Fordefi signed and returns a serialized transaction for you to broadcast. Fordefi must be the fee payer and must sign before every downstream signer, which is what makes this the only native mode that supports additional required signers.

Fordefi may rewrite the message before signing it: at minimum the recent
blockhash, and it manages the Compute Budget fee instructions, so a compute-unit
limit or price you set yourself may not survive. The signature is verified against
the message Fordefi returned, not the one you submitted, and the rewrite itself is
not diffed. Inspect the replaced transaction before broadcasting if its contents
matter to you.

The configured `public_key` is the source of truth for the vault's Solana
address: construction performs no network calls, and every signature Fordefi
returns is verified against this key before being accepted.

```rust
use solana_keychain::{FordefiBlackBoxSigner, FordefiSignerConfig, SolanaSigner};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pem = std::fs::read_to_string("path/to/ecdsa-p256-key.pem")?;

    let signer = FordefiBlackBoxSigner::from_config(FordefiSignerConfig {
        access_token: std::env::var("FORDEFI_ACCESS_TOKEN")?,
        vault_id: std::env::var("FORDEFI_BB_VAULT_ID")?,
        private_key_pem: Some(pem.clone()),
        request_signer: None,
        public_key: std::env::var("FORDEFI_BB_PUBLIC_KEY")?,
        api_base_url: None,
        poll_interval_ms: None,
        max_poll_attempts: None,
        http_client_config: None,
        chain: None,
        fee: None,
        push_mode: None,
    })
    .await?;

    println!("Public key: {}", signer.pubkey());
    Ok(())
}
```

For native auto mode, set `chain` and optionally `fee`:

```rust
use solana_keychain::{
    FordefiNativeAutoSigner, FordefiSignerConfig, SolanaChainUniqueId,
    FordefiSolanaFee, FordefiPriorityLevel, SolanaSigner,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pem = std::fs::read_to_string("path/to/ecdsa-p256-key.pem")?;

    let signer = FordefiNativeAutoSigner::from_config(FordefiSignerConfig {
        access_token: std::env::var("FORDEFI_ACCESS_TOKEN")?,
        vault_id: std::env::var("FORDEFI_VAULT_ID")?,
        private_key_pem: Some(pem),
        request_signer: None,
        public_key: std::env::var("FORDEFI_PUBLIC_KEY")?,
        api_base_url: None,
        poll_interval_ms: None,
        max_poll_attempts: None,
        http_client_config: None,
        chain: Some(SolanaChainUniqueId::SolanaMainnet),
        fee: Some(FordefiSolanaFee::Priority {
            priority_level: FordefiPriorityLevel::Medium,
        }),
        push_mode: None,
    })
    .await?;

    let message = b"Hello from Fordefi!";
    let signature = signer.sign_message(message).await?;
    println!("Signature: {}", signature);

    Ok(())
}
```

For native manual mode, set `push_mode` and broadcast the result yourself:

```rust
use solana_keychain::{
    FordefiNativeManualSigner, FordefiPushMode, FordefiSignerConfig, ModifyingSigner,
    SolanaChainUniqueId,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pem = std::fs::read_to_string("path/to/ecdsa-p256-key.pem")?;

    let signer = FordefiNativeManualSigner::from_config(FordefiSignerConfig {
        access_token: std::env::var("FORDEFI_ACCESS_TOKEN")?,
        vault_id: std::env::var("FORDEFI_VAULT_ID")?,
        private_key_pem: Some(pem),
        request_signer: None,
        public_key: std::env::var("FORDEFI_PUBLIC_KEY")?,
        api_base_url: None,
        poll_interval_ms: None,
        max_poll_attempts: None,
        http_client_config: None,
        chain: Some(SolanaChainUniqueId::SolanaMainnet),
        fee: None,
        push_mode: Some(FordefiPushMode::Manual),
    })
    .await?;

    let result = signer.modify_and_sign_transaction(&mut tx).await?;
    let (encoded, signature) = result.into_signed_transaction();
    println!("Fordefi signature: {signature}");
    rpc_send(encoded).await?;

    Ok(())
}
```

`tx` now holds Fordefi's transaction, so any downstream signer signs that message
and not the one built locally. Fordefi refreshes the blockhash but does not return
its `lastValidBlockHeight`, so broadcast a manual result promptly rather than
relying on local block-height expiry detection. A single-signer result is complete
and ready to send; a multisigner result is partial, so add every downstream
signature to the replaced `tx` and serialize that rather than sending the earlier
partial encoding.

#### Custom API-request signer (KMS/HSM)

Fordefi authenticates every POST with a request-level signature over
`{path}|{timestamp}|{body}` (ECDSA P-256, SHA-256, DER, base64). By default this is
computed locally from `private_key_pem`. To keep that key in a KMS/HSM instead,
implement [`FordefiRequestSigner`] and provide it as `request_signer` instead.
The implementation must return base64 of the DER-encoded ECDSA P-256 signature
over `SHA-256(payload)` (AWS KMS `Sign` with `ECDSA_SHA_256` already returns a
DER signature — just base64-encode it).

```rust
use std::sync::Arc;
use solana_keychain::{FordefiBlackBoxSigner, FordefiRequestSigner, FordefiSignerConfig, SignerError};

struct KmsRequestSigner { /* KMS client, key id, ... */ }

#[async_trait::async_trait]
impl FordefiRequestSigner for KmsRequestSigner {
    async fn sign_request(&self, payload: &[u8]) -> Result<String, SignerError> {
        // Call your KMS to sign SHA-256(payload) with ECDSA P-256, then base64-encode
        // the returned DER signature. `payload` is `{path}|{timestamp}|{body}`.
        todo!()
    }
}

let signer = FordefiBlackBoxSigner::from_config(FordefiSignerConfig {
    access_token: std::env::var("FORDEFI_ACCESS_TOKEN")?,
    vault_id: std::env::var("FORDEFI_VAULT_ID")?,
    private_key_pem: None,
    request_signer: Some(Arc::new(KmsRequestSigner { /* ... */ })),
    public_key: std::env::var("FORDEFI_PUBLIC_KEY")?,
    api_base_url: None,
    poll_interval_ms: None,
    max_poll_attempts: None,
    http_client_config: None,
    chain: None,
    fee: None,
    push_mode: None,
})
.await?;
```

### Ledger Signer

[Ledger](https://www.ledger.com/) hardware-wallet signer over USB-HID, built on
[`solana-remote-wallet`](https://docs.rs/solana-remote-wallet). The private key
never leaves the device and every signature must be confirmed on the device
screen. Requires the `ledger` feature, a connected and unlocked device running
the Solana app (and, on Linux, Ledger's [`udev` rules](https://github.com/LedgerHQ/udev-rules)).

**Do not enable trace logging for `solana_remote_wallet` in production.** It logs
raw APDU bytes at `TRACE`, which includes transaction and message content, and
prints approval prompts to stdout.

See [the backend README](src/ledger/README.md) for timeouts, the auto-launch opt-out and
troubleshooting.

Supported devices are whatever `solana-remote-wallet` enumerates: Nano S,
Nano S Plus, Nano X, Stax, Flex and Nano Gen5. Gen5 needs `solana-remote-wallet`
>= 4.1, the first release carrying its USB product IDs; the dependency requires
`4.5.0` or later, which also pulls `solana-signature` >= 3.6 and
`solana-offchain-message` 4 into your graph. Check the resolved version with
`cargo tree -i solana-remote-wallet`. A Gen5 on a 4.0.x build does not fail
loudly, it simply never enumerates, so the backend detects an attached
Ledger-vendor device it could not enumerate and names the product id and the
version requirement rather than reporting "no Ledger device found".

Works under any of `sdk-v3`/`sdk-v4`/`sdk-v5`. The backend exchanges pubkeys and
signatures with the selected SDK as raw bytes, so `solana-remote-wallet`'s own
solana-* crates resolve alongside the selected SDK's rather than having to match
them.

```rust
use solana_keychain::{LedgerConfig, Signer, SolanaSigner};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // `LedgerConfig::default()` is the interactive case: derivation path
    // m/44'/501'/0', which matches Ledger Live's Solana accounts (the
    // 4-component m/44'/501'/0'/0' is the older Solana-CLI style and derives a
    // *different* address); the sole connected Ledger, with
    // `host_device_path` there to disambiguate when several are attached; and
    // the dashboard auto-launch on.
    // `confirm_pubkey_on_device` displays the address on-device to verify.
    let signer = Signer::from_ledger(LedgerConfig {
        confirm_pubkey_on_device: true,
        ..LedgerConfig::default()
    })
    .await?;
    println!("address: {}", signer.pubkey());
    Ok(())
}
```

If the Solana app is not open, the backend launches it for the user over the
BOLOS dashboard APDUs and waits out the USB re-enumeration, rather than failing
with "open the Solana app". Declining that prompt on-device, like declining a
signature, surfaces as `SignerError::UserRejected`.

Transactions the Solana app cannot clear-sign require **blind signing** to be
enabled in the app's settings. The same applies to off-chain messages that are
not printable ASCII: those go as format 1 (LimitedUtf8) and the app refuses them
without blind signing. Keeping payloads to printable ASCII avoids it entirely.

## Security Audit

`solana-keychain` has been audited by [OtterSec](https://osec.io) (Rust, TypeScript, Python and Go; the Ledger backend was out of scope). View the [audit report](../audits/2026-ottersec-solana-foundation-solana-keychain-audit.pdf). An earlier [Accretion](https://accretion.xyz) audit of the Rust and TypeScript implementations is also [available](../audits/2026-accretion-solana-foundation-solana-keychain-audit-A26SFR2.pdf).

Audit status, audited-through commit, and the current unaudited delta are tracked in [audits/AUDIT_STATUS.md](../audits/AUDIT_STATUS.md).

## Contributing

### Local Development

Local development and testing use [Just](https://github.com/casey/just) as a build and development tool--make sure to install it before running any commands.

```bash
just build
just test
just fmt
```

### Adding a New Signer Backend

Interested in adding a new signer backend? Check out our [guide for adding new signers](../docs/ADDING_SIGNERS.md). If you use [Claude Code](https://claude.ai/code), the repo includes an `add-signer-ci` skill that wires up the CI workflows.
