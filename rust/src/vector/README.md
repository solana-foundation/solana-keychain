# Vector signer (experimental)

**Experimental, unaudited, not for production.** This module is not covered by the OtterSec audit, is not part of `all`, and may change or disappear without notice. It builds on the release candidates `vector-signer` 0.2.0-rc.2, `vector-mldsa44` 0.1.0-rc.2 and `vector-falcon512` 0.1.0-rc.2, pinned exactly.

`VectorSigner<S: PqcSigner>` signs for a [Vector](https://github.com/blueshift-gg/vector) account: a PDA of the Vector program (`vector_signer::ID`) whose authority is an ML-DSA-44 or Falcon-512 key, checked by that scheme's verifier program. It is a `ModifyingSigner`, and it needs `sdk-v4`: Vector transactions are V1, the only format that fits an ML-DSA-44 signature, and `vector-signer` builds on `solana-message` 4, which `sdk-v5` replaces.

```mermaid
sequenceDiagram
    participant C as Caller
    participant V as VectorSigner
    participant N as VectorNonceSource
    participant K as PqcSigner
    participant F as Fee payer
    participant P as Vector and verifier programs
    C->>V: V1 transaction [ix1, ix2, ...]
    V->>N: vector_state(vector account)
    N-->>V: nonce, slot
    Note over V: vector_signer::prepare:<br/>[Verify, Advance, Passthrough(ix1, ix2, ...)]<br/>valid_until = slot + n
    V->>K: sign "vector:" || digest
    K-->>V: PQC signature
    Note over V: verify the signature against the public key,<br/>check the compiled message holds the prepared instructions
    V-->>C: rewritten transaction, no signatures
    C->>F: sign the rewritten transaction
    F->>P: submit
    Note over P: Verify checks the PQC signature over the digest,<br/>Advance recomputes the digest from the instructions sysvar<br/>and moves the nonce to it
    Note over P: Passthrough runs ix1, ix2, ... by CPI,<br/>signing as the vector account or its system PDA
```

What the PQC key signs, as Vector defines it:

```text
message = SHA256(instructions sysvar, minus each Verify's digest and signature)
digest  = SHA256(message || nonce)
signed  = "vector:" || digest
```

The message covers every instruction, the `Passthrough` payload and `valid_until`, so the fee payer cannot change them without invalidating the signature. It does not cover the V1 limits or the recent blockhash.

| Method                        | Returns                                                               |
| ----------------------------- | --------------------------------------------------------------------- |
| `pubkey()`                    | the vector account, `find_vector_pda(verifier, identity)`             |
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
3. Wraps every instruction into one `Passthrough` with `vector_signer::prepare`, signing as the vector account, its system PDA, or both, as the instructions mark them. A `Verify` of the scheme's verifier and an `Advance` go before it. The message keeps the fee payer, recent blockhash and V1 limits. The fee payer must be an on-curve address.

   Wrapping changes how the caller's instructions run, so a successful rewrite does not mean every flow still works:
   - Precompile instructions (the ed25519 and secp256k1 signature-check precompiles) cannot be invoked through CPI, so a transaction that carries one fails on-chain once wrapped.
   - A program that reads sibling instructions by index from the instructions sysvar sees `Verify`, `Advance` and `Passthrough` at the top level instead of the caller's instructions.
   - `Advance` makes the vector account writable for the whole transaction, so every wrapped program that receives it as a signer receives it as a writable signer, whatever flag the caller set, and can CPI the Vector program's `Withdraw` or `Close` on it.
4. Signs `"vector:" || digest` with the `PqcSigner` and verifies the signature against the public key (`fips204` for ML-DSA-44, `solana-falcon512`, the verifier program's own code, for Falcon-512). It then compiles the message and checks that its instructions are the ones the digest was computed over before returning it.

Signatures already on the transaction are dropped: run Vector before the fee payer signs, and continue from the returned transaction. The V1 limits are not covered by the Vector signature. On any failure the transaction is left untouched.

Account initialization, `Close` and `Withdraw` are not wrapped here: build them with `vector-signer` (`Account::initialize`, `create_close_instruction`, `create_withdraw_instruction`). A Falcon-512 account is derived from the prepared public key, as `vector-falcon512` computes it, not from the 897-byte wire key.
