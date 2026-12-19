# solana-keychain (Go)

**Flexible, framework-agnostic Solana transaction signing for Go applications**

`solana-keychain` provides a unified interface for signing Solana transactions
with multiple backend implementations. Whether you need local keypairs for
development, enterprise vault integration, or managed wallet services, this
library offers a consistent API across all signing methods.

## Features

- **Unified interface**: one `SolanaSigner` base contract for every backend, plus a capability interface that makes each backend's transaction shape a compile-time fact
- **Context-aware**: methods take `context.Context` and block — idiomatic Go, no callbacks
- **Per-backend modules**: each backend is its own Go module, so both your build and your module graph contain only the backends you import
- **Verified wire format**: golden-vector tests pin the exact serialized transaction bytes, so serialization can never silently drift
- **Safe errors**: `SignerError` redacts sensitive detail from its message; match on stable codes with `errors.Is`
- **Minimal core**: built on [`solana-foundation/solana-go/v2`](https://github.com/solana-foundation/solana-go); heavy vendor SDKs land only in the backends that need them

## Supported Backends

| Backend | Use Case | Package | Status |
| --- | --- | --- | --- |
| **Memory** | Local keypairs, development, testing | `signers/memory` | ✅ Available |
| **Vault** | Enterprise key management with HashiCorp Vault | `signers/vault` | ✅ Available |
| **Turnkey** | Non-custodial key management via Turnkey | `signers/turnkey` | ✅ Available |
| **AWS KMS** | AWS Key Management Service with Ed25519 signing | `signers/awskms` | ✅ Available |
| **GCP KMS** | Google Cloud Key Management Service with Ed25519 signing | `signers/gcpkms` | ✅ Available |
| **Fireblocks** | Fireblocks institutional custody platform | `signers/fireblocks` | ✅ Available |
| **Privy** | Embedded wallets with Privy infrastructure | `signers/privy` | ✅ Available |
| **Dfns** | Dfns wallet infrastructure with Ed25519 signing | `signers/dfns` | ✅ Available |
| **CDP** | Coinbase Developer Platform managed wallets | `signers/cdp` | ✅ Available |
| **Para** | MPC wallets with Para infrastructure | `signers/para` | ✅ Available |
| **Crossmint** | Crossmint managed wallets | `signers/crossmint` | ✅ Available |
| **Openfort** | Openfort backend wallets with TEE-stored keys | `signers/openfort` | ✅ Available |
| **Utila** | Utila MPC wallet integration | `signers/utila` | ✅ Available |
| **Fordefi** | Fordefi institutional MPC custody | `signers/fordefi` | ✅ Available |

## Installation

Every backend is its own Go module, so your dependency graph contains only the
backend you import (a memory-only consumer pulls no AWS/GCP SDKs and no
`google.golang.org/api` toolchain floor):

```bash
go get github.com/solana-foundation/solana-keychain/go/signers/memory/v2@latest
go get github.com/solana-foundation/solana-keychain/go/signers/vault/v2@latest
```

Requires **Go 1.25+** (the `gcpkms` module requires the toolchain floor set by
`google.golang.org/api`). Built on
[`github.com/solana-foundation/solana-go/v2`](https://github.com/solana-foundation/solana-go)
for the on-chain types and canonical transaction serialization.

### v1 transactions use solana-go v2

The released solana-go v2 supports v1 transactions, so every module requires:

```
require github.com/solana-foundation/solana-go/v2 v2.0.0
```

Until the first `go/...` version tags are published, `@latest` cannot resolve
the in-repo `go/core` dependency. The signer modules use `replace` directives
during development, and `replace` only applies to the main module — a signer is
publishable only once its `require`s point at real released versions. The
release sequence is therefore:

1. Tag and push `go/core/vX.Y.Z` and `go/testutils/vX.Y.Z` (`core` has no
   in-repo dependencies — not even in its tests — so it is always taggable
   first).
2. Run `just go-release-prep vX.Y.Z` to drop the `replace` directives and pin
   the released versions in every signer module; commit.
3. Tag and push `go/signers/<name>/vX.Y.Z` for each signer.

## Quick Start

### Memory Signer (Local Development)

```go
package main

import (
	"context"
	"fmt"

	"github.com/solana-foundation/solana-keychain/go/signers/memory/v2"
)

func main() {
	ctx := context.Background()

	// Build a signer from a base58 key, a "[1,2,...]" byte array, raw bytes,
	// or a Solana CLI keypair file.
	signer, err := memory.New(memory.Config{
		PrivateKeyString: "[41,99,180,88,51,57,48,80,61,63,219,75,176,49,116,254,...]",
	})
	if err != nil {
		panic(err)
	}

	fmt.Println("address:", signer.Pubkey())

	// Sign an arbitrary message.
	sig, err := signer.SignMessage(ctx, []byte("Hello Solana!"))
	if err != nil {
		panic(err)
	}
	fmt.Println("signature:", sig)

	// Sign a transaction (tx is a *solana.Transaction):
	//   res, err := signer.SignTransaction(ctx, tx)
	//   res.EncodedTransaction  // base64 wire transaction
	//   res.Signature           // this signer's signature
	//   res.IsComplete()        // are all required signatures present?
}
```

### Remote Backends

Every remote backend follows the same pattern: a `Config` struct and a `New`
constructor that returns a ready-to-use signer (backends that need a remote
lookup take a `context.Context` and perform it inline):

```go
import "github.com/solana-foundation/solana-keychain/go/signers/vault/v2"

signer, err := vault.New(vault.Config{
	VaultAddr: "https://vault.example.com",
	Token:     os.Getenv("VAULT_TOKEN"),
	KeyName:   "my-solana-key",
	Pubkey:    "4BuiY9QUUfPoAGNJBja3JapAuVWMc9c7in6UCgyC2zPR",
})
```

```go
import "github.com/solana-foundation/solana-keychain/go/signers/privy/v2"

signer, err := privy.New(ctx, privy.Config{
	AppID:     os.Getenv("PRIVY_APP_ID"),
	AppSecret: os.Getenv("PRIVY_APP_SECRET"),
	WalletID:  os.Getenv("PRIVY_WALLET_ID"),
})
```

Remote HTTP backends accept an optional `HTTPClient` override in their config;
when unset, requests go through an HTTPS-enforcing client built from
`core.HTTPClientConfig` timeouts.
The KMS backends (`awskms`, `gcpkms`) expose the equivalent SDK-level client
override instead.

### Batch Signing

Single-item methods match the contract 1:1; batch signing is provided as free
helpers (concurrent, with an optional per-request stagger for rate-limited APIs):

```go
sigs, err := core.SignMessages(ctx, signer, [][]byte{msg1, msg2}, core.BatchOptions{
	MaxConcurrency: 4,             // 0 = unbounded
	RequestDelay:   50 * time.Millisecond,
})
```

## Core API

Every signer implements the `SolanaSigner` base interface from the
[`core`](core/) package:

```go
type SolanaSigner interface {
	// Pubkey returns this signer's Solana public key.
	Pubkey() solana.PublicKey

	// SignMessage signs arbitrary bytes and returns the 64-byte signature.
	SignMessage(ctx context.Context, message []byte) (solana.Signature, error)

	// IsAvailable reports whether the signer is reachable and healthy.
	IsAvailable(ctx context.Context) bool
}
```

### Signer capabilities

Transaction handling lives in three capability interfaces, and a backend
implements exactly the one matching its provider's shape:

```go
type TransactionSigner interface {
	SolanaSigner
	SignTransaction(ctx context.Context, tx *solana.Transaction) (SignedTransaction, error)
}

type ModifyingSigner interface {
	SolanaSigner
	ModifyAndSignTransaction(ctx context.Context, tx *solana.Transaction) (SignedTransaction, error)
}

type SendingSigner interface {
	SolanaSigner
	SignAndSendTransaction(ctx context.Context, tx *solana.Transaction) (solana.Signature, error)
}
```

`SignTransaction` and `ModifyAndSignTransaction` return a `SignedTransaction
{ EncodedTransaction, Signature, Completeness }`; use `IsComplete()` to check
whether every required signature is present.

A backend that cannot sign a transaction carries no `SignTransaction` method at
all, so a type assertion is the way to ask what a signer can do:

| Backend | Capability | `SignMessage` |
|---------|------------|---------------|
| memory, vault, privy, turnkey, awskms, fireblocks, gcpkms, dfns, para, openfort | `TransactionSigner` | yes |
| cdp | `TransactionSigner` | UTF-8 payloads only, otherwise `CodeSerializationError` |
| crossmint | `SendingSigner` | `CodeSigningFailed` |
| utila | `TransactionSigner` | `CodeSigningFailed` |
| fordefi black box (`fordefi.BlackBoxSigner`) | `TransactionSigner` | yes |
| fordefi native auto (`fordefi.NativeAutoSigner`) | `SendingSigner` | yes |
| fordefi native manual (`fordefi.NativeManualSigner`) | `ModifyingSigner` | yes |

Fordefi is three types picked by `Config.Chain` and `Config.PushMode`:

| Config | Type | Entry point |
| --- | --- | --- |
| `Chain` unset | `*BlackBoxSigner` | `SignTransaction` |
| `Chain` set, `PushMode` unset or `PushModeAuto` | `*NativeAutoSigner` | `SignAndSendTransaction` |
| `Chain` set, `PushMode` `PushModeManual` | `*NativeManualSigner` | `ModifyAndSignTransaction` |

`fordefi.New` dispatches on the config; `fordefi.NewBlackBox`,
`fordefi.NewNativeAuto` and `fordefi.NewNativeManual` build one directly, each
rejecting the other modes' configs.

In manual mode Fordefi rewrites the message, at minimum the recent blockhash,
and it manages the Compute Budget fee instructions, then signs without
broadcasting. The rewrite is not diffed: the returned signature is verified
against the message Fordefi returned, and your transaction is replaced with
those bytes so it can never hold a message the signature does not cover. Inspect
the result before broadcasting it. Fordefi must be the fee payer. Run it before
every other signer: a transaction that already carries signatures is accepted,
but the rewrite voids them and the returned bytes carry only Fordefi's.

Crossmint executes every approved transaction server-side and exposes no
sign-only API, so it offers `SignAndSendTransaction` only. It may rewrite the
transaction to sponsor gas, in which case the returned signature identifies the
transaction it landed rather than covering the caller's bytes; the caller's
transaction is never modified.

### Sign and Send

`core.SignAndSendTransaction` gets a transaction on chain with one call. A
`SendingSigner` (Crossmint, Fordefi native auto mode) broadcasts through its
provider and ignores the send function; a `TransactionSigner` or a
`ModifyingSigner` signs and the send function broadcasts the base64-encoded
result, which for a `ModifyingSigner` is the transaction its provider rewrote:

```go
sig, err := core.SignAndSendTransaction(ctx, signer, tx,
	func(ctx context.Context, encoded string) (solana.Signature, error) {
		return rpcClient.SendEncodedTransaction(ctx, encoded)
	})
```

## Packages

| Package | Description |
| --- | --- |
| [`core`](core/) | `SolanaSigner` and the capability interfaces, `SignedTransaction`, error types, transaction & HTTP utilities, batch helpers |
| [`signers/memory`](signers/memory/) | In-memory Ed25519 signer — local keypairs for development and testing |
| [`signers/vault`](signers/vault/) | HashiCorp Vault transit engine |
| [`signers/turnkey`](signers/turnkey/) | Turnkey (P-256 API-key request stamping) |
| [`signers/awskms`](signers/awskms/) | AWS KMS (`ECC_NIST_EDWARDS25519` keys) |
| [`signers/gcpkms`](signers/gcpkms/) | Google Cloud KMS (`EC_SIGN_ED25519`, PureEdDSA) |
| [`signers/fireblocks`](signers/fireblocks/) | Fireblocks (RAW / PROGRAM_CALL flows with status polling) |
| [`signers/privy`](signers/privy/) | Privy wallet API |
| [`signers/dfns`](signers/dfns/) | Dfns (User Action Signing challenge flow) |
| [`signers/cdp`](signers/cdp/) | Coinbase Developer Platform (EdDSA bearer + ES256 wallet-auth JWTs) |
| [`signers/para`](signers/para/) | Para wallet API |
| [`signers/crossmint`](signers/crossmint/) | Crossmint (create/poll/approve flow, HKDF delegated-signer key) |
| [`signers/openfort`](signers/openfort/) | Openfort (ES256 x-wallet-auth JWTs) |
| [`signers/fordefi`](signers/fordefi/) | Fordefi (black-box or native Solana MPC signing with status polling, P-256 request signing) |
| [`testutils`](testutils/) | Deterministic keypair + test-transaction helpers for testing your own signers |

Backend-behavior quirks: `crossmint` intentionally does not support
`SignMessage` (returns `SIGNER_SIGNING_FAILED`), and `cdp` only accepts UTF-8
message payloads.

### Notes for Go consumers

- **Selective backends are automatic.** Importing `signers/memory` links only
  `solana-go` + the standard library; the Go compiler excludes backends you don't
  import. There is no "feature flag" to set — the import graph is the selector.
- **Errors are redacting.** `core.SignerError` never prints its detail or wrapped
  cause via `Error()`; only a fixed, generic message per `core.Code` is surfaced.
  Match codes with `errors.Is(err, ...)` or `core.CodeOf(err)`.
- **HTTPS is enforced** for remote backends via `core.NewHTTPClient`, which rejects
  any non-`https` request.

### Experimental: post-quantum signers

[`pqc`](pqc/) holds in-memory ML-DSA-44 and Falcon-512 signers behind their own
`pqc.Signer` interface, separate from `SolanaSigner`. It is experimental,
unaudited, not released with the modules above, and not for production. See its
[README](pqc/README.md).

## Security

The Go implementation is covered by the
[OtterSec audit](../audits/2026-ottersec-solana-foundation-solana-keychain-audit.pdf).
Audit status is tracked in [audits/AUDIT_STATUS.md](../audits/AUDIT_STATUS.md).

Go offers no reliable way to zero memory: the garbage collector may copy and
retain key bytes (`memory` keypairs, derived Crossmint/Openfort keys) until
collection, and finalizer-based scrubbing gives no guarantee. Treat the whole
process memory as sensitive when using local-key backends.

## Contributing

Local development uses [Just](https://github.com/casey/just) as the task runner:

```bash
just go-build              # compile
just go-test               # unit tests
just go-fmt                # gofmt + go vet + golangci-lint
just go-test-integration   # integration tests (spins up local Vault, loads .env)
```

Serialization is guarded by golden wire-format vectors pinned in
[`core/parity_test.go`](core/parity_test.go): the base64 of a deterministic
signed transaction is frozen and must never be regenerated to make the suite
pass.

## Roadmap

- Publish workflow (tag `go/vX.Y.Z`) and Go presentation in the root
  README / docs.
- Fork-contributed live-test support for Go backends.

### Why there is no umbrella package

Go performs no dead-code elimination across a runtime dispatch switch: an
umbrella package would force the AWS and GCP SDKs (and every other backend
dependency) into all consumers' builds. Importing the backend package you need
is the Go-native selector and keeps dependency isolation exact, so an umbrella
is intentionally omitted.
