# PQC golden vectors

Cross-language vectors for the experimental post-quantum signers (ML-DSA-44 and Falcon-512).

| File              | Produced by                                                         |
| ----------------- | ------------------------------------------------------------------- |
| `rust.json`       | Rust `PqcSigner`: `fips204` 0.5, `fn-dsa` 0.3.0                     |
| `typescript.json` | `@solana/keychain-pqc`: `@noble/post-quantum` 0.7.1                 |
| `go.json`         | Go `pqc.MemorySigner`: `cloudflare/circl` 1.6.5, `go-fn-dsa` v0.2.0 |

The TypeScript and Go suites read this directory.

Fields, all lowercase hex:

- `digest`: 32 bytes of `0x07`.
- `message`: the bytes signed, `"vector:" || digest` (Vector's framing).
- `mlDsa44` / `falcon512`: `seed` (keygen seed), `secretKey` (the scheme's full secret key), `publicKey`, and `signature` over `message`.

The ML-DSA-44 seed is the FIPS 204 32-byte seed and is portable. The Falcon-512 `seed` fields are implementation-specific: 32 bytes for `fn-dsa` in Rust and `go-fn-dsa` in Go, which expand it to the same key, and 48 bytes for noble in TypeScript, which is not interchangeable with them. The 1,281-byte `secretKey` is the portable Falcon-512 format. `go.json` uses the seeds of `rust.json`, so the two files hold the same keys and differ only in their signatures.

All files are frozen. Signatures are randomized, so regenerating a file changes them. Never regenerate a file to make a suite pass: a mismatch means an implementation drifted.
