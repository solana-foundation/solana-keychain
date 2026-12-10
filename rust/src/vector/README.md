# Vector signer (experimental)

**Experimental, unaudited, not for production.** This module is not covered by the OtterSec audit, is not part of `all`, and may change or disappear without notice. `vector-core` is a git dependency without a version, which crates.io rejects even when the feature is off, so `solana-keychain` cannot be published while it is in `Cargo.toml`.

`VectorSigner<S: PqcSigner>` signs for a Vector account: a PDA of the Vector program (`vector_core::PROGRAM_ID`) whose authority is an ML-DSA-44 or Falcon-512 key. It is a `ModifyingSigner`, and it needs `sdk-v4`: Vector transactions are V1, the only format that fits an ML-DSA-44 signature.

| Method                        | Returns                                                               |
| ----------------------------- | --------------------------------------------------------------------- |
| `pubkey()`                    | the vector account, `find_vector_pda(scheme, identity)`               |
| `system_address()`            | its system PDA, `find_system_pda`, for what only a System account can do |
| `sign_message`                | `SigningFailed`: a Vector account signs transactions only             |
| `is_available()`              | whether the account exists, is fully registered and matches the key   |
| `modify_and_sign_transaction` | the rewritten transaction, `Partial`, every signature default         |

## Configuration

`VectorSignerConfig` takes the `PqcSigner`, an `rpc_url` (HTTPS only), an `expiry` and an optional `HttpClientConfig`. The scheme comes from the key.

`expiry` is `ValidForSlots(n)` (default 150), counted from the slot the RPC reports when the account is read, or `Never`. A transaction signed with `Never` that fails or is dropped stays a valid authorization until the account's nonce moves.

## What `modify_and_sign_transaction` does

1. Rejects a transaction that is not V1, whose fee payer is the vector account or its system PDA, that already calls the Vector program, or where neither the vector account nor its system PDA signs an instruction.
2. Reads the account with one `getAccountInfo` (`confirmed`) and checks its owner, scheme, address and length (ML-DSA-44 registration takes three `Initialize` calls). It takes the account's nonce and the RPC's slot.
3. Wraps every instruction into one `Passthrough`, signing as the vector account, its system PDA, or both, as the instructions mark them. An `Advance` goes before it. The message keeps the fee payer, recent blockhash and V1 limits.

   Wrapping changes how the caller's instructions run, so a successful rewrite does not mean every flow still works:
   - Precompile instructions (the ed25519 and secp256k1 signature-check precompiles) cannot be invoked through CPI, so a transaction that carries one fails on-chain once wrapped.
   - A program that reads sibling instructions by index from the instructions sysvar sees `Advance` and `Passthrough` at the top level instead of the caller's instructions.
4. Signs `"vector:" || digest` with the `PqcSigner`, and verifies the signature with `vector_core` over the instructions of the rewritten message before returning it.

Signatures already on the transaction are dropped: run Vector before the fee payer signs, and continue from the returned transaction. The V1 limits are not covered by the Vector signature. On any failure the transaction is left untouched.

Account initialization, `Close` and `Withdraw` are not wrapped here: build them with `vector_core`.
