# solana-keychain post-quantum signers (Go)

In-memory post-quantum signers (ML-DSA-44 and Falcon-512) for Go.

**Experimental, unaudited, for testing only. Not for production.** This module is not covered by the OtterSec audit, is not released with the other Go modules, and may change or disappear without notice.

`pqc.Signer` is independent of `core.SolanaSigner`: it signs `message` exactly as given. Domain framing, such as Vector's `"vector:" || digest`, is the caller's job. It mirrors the Rust `memory_pqc` feature and the TypeScript `@solana/keychain-pqc` package: see [the Rust PQC README](../../rust/src/pqc/README.md).

## Installation

```bash
go get github.com/solana-foundation/solana-keychain/go/pqc@<commit>
```

Replace `<commit>` with a commit hash of the `feat/pqc-signers` branch. The branch name does not work as a version: it has a slash, which the default `GOPROXY` rejects.

The module has no version tags. `go get` records the commit as a pseudo-version, and every commit may break the API.

Requires **Go 1.25+**. It uses `SignerError` from `go/core`, so it shares core's dependency on `solana-go`.

## Usage

```go
package main

import (
	"context"
	"fmt"

	"github.com/solana-foundation/solana-keychain/go/pqc"
)

func main() {
	// Generate a key. The seed and the full secret key are returned once, for you to store.
	generated, err := pqc.GenerateMemorySigner(pqc.MLDSA44)
	if err != nil {
		panic(err)
	}
	signer := generated.Signer

	// Restore it later from the seed, or from either the seed or the full secret key.
	fromSeed, err := pqc.NewMemorySignerFromSeed(pqc.MLDSA44, generated.Seed)
	if err != nil {
		panic(err)
	}
	fromBytes, err := pqc.NewMemorySignerFromBytes(pqc.MLDSA44, generated.SecretKey)
	if err != nil {
		panic(err)
	}
	_, _ = fromSeed, fromBytes

	// The caller frames the message; the signer signs the bytes as given.
	digest := make([]byte, 32)
	framed := append([]byte("vector:"), digest...)
	signature, err := signer.SignPQC(context.Background(), framed)
	if err != nil {
		panic(err)
	}
	publicKey := signer.PQCPublicKey()

	fmt.Println(signature.Scheme, len(signature.Bytes), len(publicKey.Bytes))
}
```

`signature` and `publicKey` are `{Scheme, Bytes}` structs. Errors are `*core.SignerError`: match the code with `core.CodeOf(err)`. A canceled or expired context fails `SignPQC` with `SIGNER_SIGNING_FAILED`, and the error still matches `context.Canceled` or `context.DeadlineExceeded` with `errors.Is`.

| Scheme          | Library                        | Seed     | Secret key  | Public key  | Signature   |
| --------------- | ------------------------------ | -------- | ----------- | ----------- | ----------- |
| `pqc.MLDSA44`   | `cloudflare/circl` `mldsa44`   | 32 bytes | 2,560 bytes | 1,312 bytes | 2,420 bytes |
| `pqc.Falcon512` | `pornin/go-fn-dsa` `v0.2.0`    | 32 bytes | 1,281 bytes | 897 bytes   | 666 bytes   |

Each size is also exported as a constant, such as `pqc.SeedLen` and `pqc.Falcon512SignatureLen`.

## Cross-language keys

Keys move between this module, the Rust `memory_pqc` signer and `@solana/keychain-pqc`, and signatures from each verify in the others.

- **ML-DSA-44:** the 32-byte seed derives the same key in all three.
- **Falcon-512, Rust:** the 32-byte seed derives the same key in Go and Rust. `go-fn-dsa` v0.2.0 and the Rust `fn-dsa` 0.3 crate share their keygen.
- **Falcon-512, TypeScript:** the seed is not portable. `@solana/keychain-pqc` uses a 48-byte `@noble/post-quantum` seed, which derives a different key. A 48-byte Falcon-512 seed is rejected with `SIGNER_INVALID_PRIVATE_KEY`.
- **Secret key:** the full secret key (2,560 bytes for ML-DSA-44, 1,281 bytes for Falcon-512) moves a key between any two implementations. Pass it to `NewMemorySignerFromBytes`.

The tests read the golden vectors of all three implementations from [`typescript/packages/pqc/src/__tests__/vectors/`](../../typescript/packages/pqc/src/__tests__/vectors).

## Caveats

- **Falcon-512 is the original NIST round-3 Falcon** in the padded format (header `0x39`, 666 bytes), which Vector accounts verify. It is not FN-DSA (FIPS 206).
- **`go-fn-dsa` is pinned to `v0.2.0`.** It is the last release with the original-Falcon mode: `v0.3.0` removed it. Its author describes it as test and prototype code. A Falcon-512 seed expands to a key through that version's keygen, so store the 1,281-byte secret key if the key has to outlive this module version.
- **ML-DSA-44** signs with an empty FIPS 204 context.
- **Signatures are randomized.** Signing the same message twice gives different bytes: check a signature by verifying it, not by comparing bytes.
- **No zeroization.** Go cannot wipe key memory; treat the whole process memory as sensitive. Rust zeroizes keys on drop.
- **Not constant-time.** The import check of a Falcon-512 secret key is plain integer and floating-point arithmetic, and neither library is audited for side channels.
- **Imported Falcon-512 secret keys are checked to be a short NTRU basis.** The encoding stores `f`, `g` and `F` only, so any 1,281-byte buffer decodes, and `go-fn-dsa` can loop forever signing with a corrupted one. The check is the one of the Rust crate: it recomputes `G`, then checks the NTRU equation `f*G - g*F = q` and the basis-length bound that keygen enforces.
- **Imported secret keys must sign for their own public key.** The key signs a probe message, and the signature must verify under the public key decoded from the key's own bytes. A key that fails is rejected with `SIGNER_INVALID_PRIVATE_KEY`. The ML-DSA-44 check is not complete: a key corrupted only in its `t0` part can pass.
- **Every signature is verified under the signer's own public key before it is returned.** One that does not verify fails with `SIGNER_SIGNING_FAILED`, which is how a corrupted key that passed import shows up.
- **Errors are redacted** `*core.SignerError`s (`SIGNER_INVALID_PRIVATE_KEY`, `SIGNER_SIGNING_FAILED`, `SIGNER_CONFIG_ERROR`, `SIGNER_NOT_INITIALIZED`) and never carry key material.
- **`MemorySigner` and `GeneratedMemorySigner` leave their keys out of `fmt`, `log/slog` and `encoding/json` output.** That is all: another encoder that reads exported fields, such as `encoding/gob`, still writes `Seed` and `SecretKey`.
- **Use the constructors.** A zero-value `MemorySigner` holds no key: `SignPQC` fails with `SIGNER_NOT_INITIALIZED`.
