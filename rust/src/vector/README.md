# Vector signer (experimental)

**Experimental, unaudited, not for production.** This module is not covered by the OtterSec audit, is not part of `all`, and may change or disappear without notice. `vector-core` is a git dependency without a version, which crates.io rejects even when the feature is off, so `solana-keychain` cannot be published while it is in `Cargo.toml`.

`VectorSigner<S: PqcSigner>` signs for a [Vector](https://github.com/blueshift-gg/vector) account: a PDA of the Vector program (`vector_core::PROGRAM_ID`) whose authority is an ML-DSA-44 or Falcon-512 key. It is a `ModifyingSigner`, and it needs `sdk-v4`: Vector transactions are V1, the only format that fits an ML-DSA-44 signature.

```mermaid
sequenceDiagram
    participant C as Caller
    participant V as VectorSigner
    participant N as VectorNonceSource
    participant K as PqcSigner
    participant F as Fee payer
    participant P as Vector program
    C->>V: V1 transaction [ix1, ix2, ...]
    V->>N: vector_state(vector account)
    N-->>V: nonce, slot
    Note over V: rewrite to [Advance, Passthrough(ix1, ix2, ...)]<br/>valid_until = slot + n
    V->>K: sign "vector:" || digest
    K-->>V: PQC signature
    Note over V: verify signature over the rewritten instructions
    V-->>C: rewritten transaction, no signatures
    C->>F: sign the rewritten transaction
    F->>P: submit
    Note over P: Advance recomputes digest from the instructions sysvar,<br/>verifies the PQC signature, moves the nonce to the digest
    Note over P: Passthrough runs ix1, ix2, ... by CPI,<br/>signing as the vector account or its system PDA
```

What the PQC key signs, as Vector defines it:

```text
message = SHA256(instructions sysvar, minus Advance's signature)
digest  = SHA256(message || nonce || vector account || next_key)
signed  = "vector:" || digest
```

The message covers every instruction, the `Passthrough` payload and `valid_until`, so the fee payer cannot change them without invalidating the signature. It does not cover the V1 limits or the recent blockhash.

| Method                        | Returns                                                               |
| ----------------------------- | --------------------------------------------------------------------- |
| `pubkey()`                    | the vector account, `find_vector_pda(scheme, identity)`               |
| `system_address()`            | its system PDA, `find_system_pda`, for what only a System account can do |
| `sign_message`                | `SigningFailed`: a Vector account signs transactions only             |
| `is_available()`              | `true`: there is nothing remote to check                              |
| `modify_and_sign_transaction` | the rewritten transaction, `Partial`, every signature default         |

## Configuration

`VectorSignerConfig` takes the `PqcSigner`, a `nonce_source` and an `expiry`. The scheme comes from the key.

Keychain makes no network calls for Vector. The `nonce_source` is an `Arc<dyn VectorNonceSource>`, a one-method trait the caller implements over their RPC client, Kora, a cache or anything else: `vector_state(&vector)` returns a `VectorState` with the account's nonce and the current slot. The nonce source is trusted for both. Keychain does not check the account (owner, scheme, address, registration), so a wrong nonce or account only fails on chain.

`expiry` is `ValidForSlots(n)` (default 150), counted from the slot the nonce source returns, or `Never`. A transaction signed with `Never` that fails or is dropped stays a valid authorization until the account's nonce moves.

## What `modify_and_sign_transaction` does

1. Rejects a transaction that is not V1, whose fee payer is the vector account or its system PDA, that already calls the Vector program, or where neither the vector account nor its system PDA signs an instruction.
2. Asks the nonce source for the vector account's nonce and the current slot. A nonce-source error is returned as is.
3. Wraps every instruction into one `Passthrough`, signing as the vector account, its system PDA, or both, as the instructions mark them. An `Advance` goes before it. The message keeps the fee payer, recent blockhash and V1 limits.

   Wrapping changes how the caller's instructions run, so a successful rewrite does not mean every flow still works:
   - Precompile instructions (the ed25519 and secp256k1 signature-check precompiles) cannot be invoked through CPI, so a transaction that carries one fails on-chain once wrapped.
   - A program that reads sibling instructions by index from the instructions sysvar sees `Advance` and `Passthrough` at the top level instead of the caller's instructions.
   - `Advance` makes the vector account writable for the whole transaction, so every wrapped program that receives it as a signer receives it as a writable signer, whatever flag the caller set, and can CPI the Vector program's `Withdraw` or `Close` on it.
4. Signs `"vector:" || digest` with the `PqcSigner`, and verifies the signature with `vector_core` over the instructions of the rewritten message before returning it.

Signatures already on the transaction are dropped: run Vector before the fee payer signs, and continue from the returned transaction. The V1 limits are not covered by the Vector signature. On any failure the transaction is left untouched.

Account initialization, `Close` and `Withdraw` are not wrapped here: build them with `vector_core`.
