import type { Address } from '@solana/addresses';
import type { ReadonlyUint8Array } from '@solana/codecs-core';
import type { SolanaModifyingSigner } from '@solana/keychain-core';
import type { PqcScheme, PqcSigner } from '@solana/keychain-pqc';

export const DEFAULT_VALID_FOR_SLOTS = 150n;

/**
 * How long a signed Vector transaction stays valid: through the nonce source's slot plus
 * `validForSlots`, or without limit.
 *
 * `'never'` leaves a signed transaction that fails or is dropped valid until the account's
 * nonce moves: anyone holding its bytes can land it later.
 */
export type VectorExpiry = Readonly<{ validForSlots: bigint }> | 'never';

/**
 * The on-chain state a Vector signature depends on: the account's 32-byte nonce and the
 * current slot, which `validForSlots` counts from.
 */
export type VectorState = Readonly<{
    nonce: ReadonlyUint8Array;
    slot: bigint;
}>;

/**
 * Supplies the {@link VectorState} of a Vector account. Keychain makes no network calls for
 * Vector: back this with an RPC client, Kora, a cache or anything else. It is trusted for the
 * nonce and slot it returns.
 */
export type VectorNonceSource = (
    vector: Address,
    config?: Readonly<{ abortSignal?: AbortSignal }>,
) => Promise<VectorState>;

export interface VectorSignerConfig<TScheme extends PqcScheme = PqcScheme> {
    /** Defaults to `{ validForSlots: DEFAULT_VALID_FOR_SLOTS }`. */
    expiry?: VectorExpiry;
    nonceSource: VectorNonceSource;
    /** The post-quantum key that controls the Vector account. The scheme comes from the key. */
    signer: PqcSigner<TScheme>;
}

/**
 * Signs for a Vector account: a program-owned PDA controlled by a post-quantum key.
 *
 * `address` is the Vector account. `modifyAndSignTransactions()` wraps every instruction of a
 * V1 transaction into one Vector `Passthrough`, puts a signed `Verify` and an `Advance` before it, and returns
 * the result with no signatures. Run it before the fee payer signs and continue from the
 * returned transaction, never the submitted one.
 *
 * There is no `signMessages()` and no `signTransactions()`: a Vector account signs
 * transactions only, and only by rewriting them.
 */
export interface VectorSigner<TAddress extends string = string> extends SolanaModifyingSigner<TAddress> {
    /**
     * The Vector account's system PDA, which a `Passthrough` can sign as for what only a
     * System-owned account can do, such as a System transfer.
     */
    readonly systemAddress: Address;
    /**
     * The same signer under {@link systemAddress}, for instructions that take a signer object
     * for the system PDA. It may share a transaction message with the Vector signer itself:
     * the message is rewritten once.
     */
    readonly systemSigner: SolanaModifyingSigner;
}
