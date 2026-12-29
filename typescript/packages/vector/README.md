# @solana/keychain-vector

A signer for [Vector](https://github.com/blueshift-gg/vector) accounts: PDAs of the Vector program whose authority is an ML-DSA-44 or Falcon-512 key.

**Experimental, unaudited, for testing only. Not for production.** This package is not covered by the OtterSec audit, is not part of the `@solana/keychain` umbrella or `@solana/keychain-kit-plugin`, and may change or disappear without notice.

It builds on the release candidate [`@blueshift-gg/vector`](https://www.npmjs.com/package/@blueshift-gg/vector) 0.2.0-rc.2, pinned exactly, which pulls in `@solana/web3.js` 3; the API here stays Kit. The ML-DSA-44 and Falcon-512 keys are built with its `verifierKey`, as Blueshift's `@blueshift-gg/vector-mldsa44` and `@blueshift-gg/vector-falcon512` 0.1.0-rc.2 build them: those are not on npm yet. It mirrors the Rust `vector` feature: see [the Rust Vector README](../../../rust/src/vector/README.md) for the signing flow as a diagram. The key comes from a `PqcSigner` of [`@solana/keychain-pqc`](../pqc).

## Installation

```bash
pnpm add @solana/keychain-vector @solana/keychain-pqc
```

## Usage

`createVectorSigner` returns a Kit `TransactionModifyingSigner`. Attach it to a V1 transaction message wherever the Vector account signs, and Kit runs it before the fee payer signs.

```typescript
import { getTransferSolInstruction } from '@solana-program/system';
import { createMemoryPqcSignerFromSeed } from '@solana/keychain-pqc';
import { deserializeVectorAccount } from '@blueshift-gg/vector';
import { createVectorSigner, type VectorNonceSource } from '@solana/keychain-vector';
import {
    appendTransactionMessageInstruction,
    createSolanaRpc,
    createTransactionMessage,
    getBase64Encoder,
    lamports,
    pipe,
    setTransactionMessageConfig,
    setTransactionMessageFeePayerSigner,
    setTransactionMessageLifetimeUsingBlockhash,
    signTransactionMessageWithSigners,
} from '@solana/kit';

const rpc = createSolanaRpc('https://api.devnet.solana.com');

const nonceSource: VectorNonceSource = async (vector, config) => {
    const { context, value } = await rpc
        .getAccountInfo(vector, { commitment: 'confirmed', encoding: 'base64' })
        .send({ abortSignal: config?.abortSignal });
    if (!value) throw new Error('Vector account missing');
    const { nonce } = deserializeVectorAccount(new Uint8Array(getBase64Encoder().encode(value.data[0])));
    return { nonce, slot: context.slot };
};

const vector = await createVectorSigner({
    nonceSource,
    signer: createMemoryPqcSignerFromSeed('MlDsa44', seed),
});

const { value: latestBlockhash } = await rpc.getLatestBlockhash().send();
const message = pipe(
    createTransactionMessage({ version: 1 }),
    m => setTransactionMessageConfig({ computeUnitLimit: 1_400_000, loadedAccountsDataSizeLimit: 64 * 1024 * 1024 }, m),
    m => setTransactionMessageFeePayerSigner(feePayer, m),
    m => setTransactionMessageLifetimeUsingBlockhash(latestBlockhash, m),
    m =>
        appendTransactionMessageInstruction(
            getTransferSolInstruction({ amount: lamports(1_000n), destination, source: vector.systemSigner }),
            m,
        ),
);

// The Vector signer rewrites the transaction, then the fee payer signs the rewritten one.
const transaction = await signTransactionMessageWithSigners(message);
```

Without Kit's signer pipeline, call `vector.modifyAndSignTransactions([compileTransaction(message)])` and have the fee payer sign the transaction it returns.

| Member                      | What it is                                                                                |
| --------------------------- | ----------------------------------------------------------------------------------------- |
| `address`                   | the Vector account, the PDA of `["vector", sha256(verifier \|\| identity)]`               |
| `systemAddress`             | its system PDA, `[vector account]`, for what only a System-owned account can do           |
| `systemSigner`              | the same signer under `systemAddress`, for instructions that take a signer object         |
| `modifyAndSignTransactions` | returns the rewritten transaction with every signature empty                              |
| `isAvailable()`             | `true`: there is nothing remote to check                                                  |
| `signTransactions`          | absent: a Vector account cannot add a signature to a transaction it did not rewrite       |
| `signMessages`              | absent: a Vector account signs transactions only                                          |

## Configuration

`createVectorSigner` takes the `PqcSigner`, a `nonceSource` and an optional `expiry`. The scheme comes from the key.

Keychain makes no network calls for Vector. `nonceSource` is a function you write over your RPC client, Kora, a cache or anything else: given the Vector account's address it returns `{ nonce, slot }`, the account's 32-byte nonce and the current slot. It also receives `{ abortSignal }`. The nonce source is trusted for both values. Keychain does not check the account (owner, scheme, address, registration), so a wrong nonce or account only fails on chain. An error it throws reaches you unchanged.

`expiry` is `{ validForSlots: bigint }` (default `150n`, exported as `DEFAULT_VALID_FOR_SLOTS`), counted from the slot the nonce source returns, or `'never'`. A transaction signed with `'never'` that fails or is dropped stays a valid authorization until the account's nonce moves, so anyone holding its bytes can land it later with their own fee payer.

## What `modifyAndSignTransactions` does

1. Rejects a transaction that is not V1, whose fee payer is the Vector account or its system PDA, that already calls the Vector program, or where neither the Vector account nor its system PDA signs an instruction.
2. Asks the nonce source for the account's nonce and the current slot.
3. Wraps every instruction into one `Passthrough` with `@blueshift-gg/vector`'s `prepare`, signing as the Vector account, its system PDA, or both, as the instructions mark them. A `Verify` of the scheme's verifier and an `Advance` go before it. `prepare` rejects an off-curve fee payer or other signer. The message keeps the fee payer, lifetime and V1 limits, and any other signer of a wrapped instruction stays a signer of the transaction.

    Wrapping changes how your instructions run, so a successful rewrite does not mean every flow still works:
    - Precompile instructions (the ed25519 and secp256k1 signature-check precompiles) cannot be invoked through CPI, so a transaction that carries one fails on chain once wrapped.
    - A program that reads sibling instructions by index from the instructions sysvar sees `Verify`, `Advance` and `Passthrough` at the top level instead of your instructions.
    - `Advance` makes the Vector account writable for the whole transaction, so every wrapped program that receives it as a signer receives it as a writable signer, whatever role you set, and can CPI the Vector program's `Withdraw` or `Close` on it.
    - A durable-nonce transaction cannot land once wrapped: its `AdvanceNonceAccount` is no longer the first top-level instruction.

4. Signs `"vector:" || digest` with the `PqcSigner` and verifies the signature against the public key with `@noble/post-quantum`. It then compiles the message and checks that its instructions are the ones `prepare` built and the key signed.

What the key signs, as Vector defines it:

```text
message = SHA256(instructions sysvar, minus each Verify's digest and signature)
digest  = SHA256(message || nonce)
signed  = "vector:" || digest
```

The message covers every instruction, the `Passthrough` payload and the expiry, so the fee payer cannot change them without invalidating the signature. It does not cover the V1 limits (compute units, loaded account data, heap, priority fee) or the recent blockhash.

Signatures already on the transaction are dropped: run Vector before the fee payer signs, and continue from the returned transaction, never the submitted one.

## Kit notes

- **One transaction per call.** A Vector account authorizes one transaction per nonce, and the nonce moves when that transaction lands. A batch of more than one is rejected: sign, land, then sign the next.
- **`systemSigner` and the signer itself can share a message.** Kit runs every modifying signer in turn. A transaction object this signer already returned is handed back as is, so the message is rewritten and signed once. That also means passing the same object again does not sign it again or refresh its expiry: build a new transaction from your own instructions for a new signature.
- **Failures are `SignerError`s** from `@solana/keychain-core`: `SIGNER_SIGNING_FAILED` for a rejected transaction or a signature that does not verify, `SIGNER_CONFIG_ERROR` for an expiry that is not a `u64` or overflows one, and `SIGNER_INVALID_PUBLIC_KEY` for a key Vector does not support.

Account initialization, `Close` and `Withdraw` are not wrapped here: build them with `@blueshift-gg/vector` (`vector(key).initialize`, `createCloseInstruction`, `createWithdrawInstruction`). A Falcon-512 account is derived from the prepared public key, not the 897-byte wire key.

## Cross-language

[`src/__tests__/vectors/rust.json`](./src/__tests__/vectors) holds transactions the Rust `VectorSigner` rewrote. The suite checks that this package derives the same addresses, builds the same instructions and signs the same digest.
