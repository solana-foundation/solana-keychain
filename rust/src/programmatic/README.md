# Programmatic signer (experimental)

**Experimental, unaudited, not for production.** This module is not covered by the OtterSec audit, is not part of `all`, and may change or disappear without notice. The SPL Programmatic Signer program (`Ed255nx6SsXdu34c2k3tJV8qcitpg2CHbW1bmPNLpsDm`) is itself unaudited and deployed on devnet only. The module builds on `spl-programmatic-signer-core` 1.0.0 and `spl-ed25519-programmatic-signer-interface` 1.0.0, pinned exactly.

`ProgrammaticSigner<S: SolanaSigner>` signs for an [SPL Programmatic Signer](https://github.com/solana-program/programmatic-signer) PDA, `["programmatic-signer", authority]` under the program, whose authority is an ed25519 key held by any keychain backend. The authority signs a V1 execution message off-chain; the program checks that signature and signs as the PDA by CPI. It is a `ModifyingSigner`, and it needs `sdk-v5`: the upstream crates build on `solana-message` 5.

```mermaid
sequenceDiagram
    participant C as Caller
    participant P as ProgrammaticSigner
    participant N as ProgrammaticNonceSource
    participant A as Authority (any SolanaSigner)
    participant F as Fee payer and relay signers
    participant S as Programmatic Signer program
    C->>P: transaction [compute budget..., ix1, ..., ixN]
    P->>N: nonce_account(nonce account)
    N-->>P: owner, data
    Note over P: check owner, layout and that the stored authority is the PDA
    Note over P: execution_message:<br/>[ConsumeNonce(PDA, nonce account), ix1, ..., ixN]<br/>lifetime = current nonce
    P->>A: sign_message(message.serialize())
    A-->>P: ed25519 signature
    Note over P: verify the signature against the authority key,<br/>build Execute, recompile [compute budget..., Execute]
    P-->>C: rewritten transaction, no signatures
    C->>F: sign the rewritten transaction
    F->>S: submit
    Note over S: rebuild the message from Execute, verify the signature,<br/>check and advance the nonce,<br/>run ix1, ..., ixN by CPI signing as the PDA
```

The authority's signature covers the execution message: the wrapped instructions with their accounts and flags, the program, the nonce account and the current nonce. It does not cover the outer transaction: the fee payer, the recent blockhash, the V1 limits, Compute Budget instructions, and a durable nonce advance.

| Method                        | Returns                                                         |
| ----------------------------- | --------------------------------------------------------------- |
| `pubkey()`                    | the PDA                                                         |
| `nonce_account()`             | the configured nonce account                                    |
| `sign_message`                | `SigningFailed`: the PDA signs transactions only                |
| `is_available()`              | the authority signer's `is_available()`                         |
| `modify_and_sign_transaction` | the rewritten transaction, `Partial`, every signature default   |

## Configuration

`ProgrammaticSignerConfig` takes the `authority` signer, the `nonce_account` address and a `nonce_source`.

The nonce account is created and initialized by the caller: a 72-byte account owned by the program, initialized with `initialize_nonce` from `spl-programmatic-signer-core` with the **PDA** as its authority. One PDA can have any number of nonce accounts; each `Execute` consumes the one it names, so use one per transaction in flight.

Keychain makes no network calls. The `nonce_source` is an `Arc<dyn ProgrammaticNonceSource>`, a one-method trait the caller implements over their RPC client or anything else: `nonce_account(&address)` returns the account's owner and data. Keychain rejects an account the program does not own, one that is not an initialized nonce, and one whose stored authority is not the PDA. These checks catch mistakes, not a hostile source: the nonce value itself is trusted. A stale nonce only fails on chain. The nonce that follows an `Execute` can be computed from its signed message, so a source that returns it early can make a retry valid in addition to the original. Before retrying, confirm that the first transaction did not land, and use a source you trust.

The authority signs raw V1 message bytes through `sign_message`. Backends that cannot sign arbitrary bytes fail here: CDP signs UTF-8 payloads only, Utila and Crossmint do not sign messages, and Ledger signs an off-chain envelope whose signature does not verify over the raw bytes. Every signature is verified before it is used, so these fail with an error rather than producing a transaction that fails on chain.

## What `modify_and_sign_transaction` does

1. Accepts legacy, v0 and V1 transactions and rejects:
   - a v0 transaction with address lookup tables;
   - a transaction whose fee payer is the PDA;
   - one where the authority key appears at all;
   - one that invokes the program with anything but `WithdrawNonce`, `CloseNonce` or `InitializeNonce`;
   - one with a precompile (ed25519, secp256k1, secp256r1), native loader or non-upgradeable BPF loader instruction, which the runtime refuses to run by CPI;
   - one whose message is malformed or already over the size limit of its version;
   - one where the PDA signs a durable nonce advance, which has to stay outside `Execute`;
   - one where the PDA signs no instruction;
   - one with a required signer, other than the fee payer, that no instruction uses.
2. Takes every instruction as the payload, whether or not it mentions the PDA, so nobody can drop one and land the rest. Two kinds stay outside: Compute Budget instructions, moved ahead of `Execute`, and a leading System `AdvanceNonceAccount`, which has to come first.
3. Asks the nonce source for the nonce account and checks it.
4. Builds the execution message with upstream `execution_message`, the PDA as nonce authority and the authority key as an additional signer, then signs `message.serialize()` with the authority and verifies the signature against the authority key.
5. Builds `Execute` with upstream `execute`. Every other signer of the transaction that a wrapped instruction mentions is a relay signer and must sign the outer transaction. Compiled messages keep one signer flag per key, so this includes a fee payer that is only the recipient of a transfer.
6. Recompiles the transaction in its original version with the same fee payer, lifetime and V1 config, checks that it holds exactly the wrapped instructions, that neither the PDA nor the authority is a required signer, and that it fits the size limit. The same checks run on an unsigned draft first, so the authority is never asked to sign a transaction that would be rejected.

Signatures already on the transaction are dropped: run the programmatic signer before any other signer and continue from the returned transaction. On any failure the transaction is left untouched.

Wrapping changes how the payload runs:

- Every wrapped instruction runs by CPI, one level deeper than at the top level, so a program that refuses CPI or already nests to the limit fails. A program that reads sibling instructions by index from the instructions sysvar sees `Execute` instead.
- `Execute` costs compute on top of the payload, and the default compute budget of a transaction grows with its number of top-level instructions, which wrapping reduces to one. Set a compute unit limit that covers both.
- The payload has to fit the V1 message limits (64 addresses, 12 signers, 64 instructions, the nonce instruction included), even in a legacy or v0 transaction.
- Writable and signer flags are merged across the execution message, as in any compiled message.
- Two kinds of payload are signed but fail on chain: one that marks a sysvar or another reserved account writable, which the runtime tolerates at the top level but not by CPI, and an upgradeable loader instruction other than upgrade, set authority or close. Mark sysvars read-only.

## Authorization lifetime

There is no expiry. A signed `Execute` stays valid until the nonce account's nonce moves, and it is not tied to the outer transaction: anyone holding the instruction can land it in a new transaction with their own fee payer, provided the relay signers sign. To cancel one, advance the nonce with `cancellation_message` from `spl-programmatic-signer-core`.

The authority key must be dedicated to this PDA. Any signature it makes over bytes that parse as an execution message is an authorization, so never sign arbitrary messages with it.
