import { falcon512padded } from '@noble/post-quantum/falcon.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import type { Address } from '@solana/addresses';
import type { ReadonlyUint8Array } from '@solana/codecs-core';
import { isSignerRole } from '@solana/instructions';
import { SignerErrorCode, type SolanaModifyingSigner, throwSignerError } from '@solana/keychain-core';
import type { PqcPublicKey, PqcScheme } from '@solana/keychain-pqc';
import type { TransactionModifyingSignerConfig } from '@solana/signers';
import {
    decompileTransactionMessage,
    getCompiledTransactionMessageDecoder,
    type V1CompiledTransactionMessage,
} from '@solana/transaction-messages';
import {
    assertIsTransactionWithinSizeLimit,
    compileTransaction,
    type Transaction,
    type TransactionBlockhashLifetime,
    type TransactionWithinSizeLimit,
    type TransactionWithLifetime,
} from '@solana/transactions';

import {
    advanceDigest,
    createAdvanceInstruction,
    createPassthroughInstruction,
    findSystemPda,
    findVectorPda,
    NEVER_EXPIRES,
    NONCE_LEN,
    type PassthroughSigner,
    signedMessage,
    VECTOR_PROGRAM_ADDRESS,
    type VectorInstruction,
    vectorScheme,
} from './program.js';
import {
    DEFAULT_VALID_FOR_SLOTS,
    type VectorExpiry,
    type VectorSigner,
    type VectorSignerConfig,
    type VectorState,
} from './types.js';

type InputTransaction = Transaction | (Transaction & TransactionWithLifetime);
type RewrittenTransaction = Transaction & TransactionWithinSizeLimit & TransactionWithLifetime;

function rejected(reason: string, cause?: unknown): never {
    return throwSignerError(SignerErrorCode.SIGNING_FAILED, {
        ...(cause === undefined ? {} : { cause }),
        message: `Vector signing rejected: ${reason}`,
    });
}

function isU64(value: unknown): value is bigint {
    return typeof value === 'bigint' && value >= 0n && value <= NEVER_EXPIRES;
}

function bytesEqual(a: ReadonlyUint8Array, b: ReadonlyUint8Array): boolean {
    return a.length === b.length && a.every((byte, index) => byte === b[index]);
}

function verifies(
    scheme: PqcScheme,
    signature: ReadonlyUint8Array,
    message: ReadonlyUint8Array,
    publicKey: ReadonlyUint8Array,
): boolean {
    const backend = scheme === 'MlDsa44' ? ml_dsa44 : falcon512padded;
    try {
        return backend.verify(signature as Uint8Array, message as Uint8Array, publicKey as Uint8Array);
    } catch {
        return false;
    }
}

const MAX_SIGNATURES = 12;
const MAX_ADDRESSES = 64;
const MAX_INSTRUCTIONS = 64;
const MIN_HEAP_SIZE = 32 * 1024;
const MAX_HEAP_SIZE = 256 * 1024;

/** Whether `compiled` passes the structural checks a validator applies to a V1 message. */
function isValidV1Message(compiled: V1CompiledTransactionMessage, heapSize: number | undefined): boolean {
    const { header, instructionHeaders, instructionPayloads, staticAccounts } = compiled;
    const addresses = staticAccounts.length;
    return (
        header.numSignerAccounts <= MAX_SIGNATURES &&
        instructionHeaders.length <= MAX_INSTRUCTIONS &&
        addresses <= MAX_ADDRESSES &&
        addresses >= header.numSignerAccounts + header.numReadonlyNonSignerAccounts &&
        header.numReadonlySignerAccounts < header.numSignerAccounts &&
        new Set(staticAccounts).size === addresses &&
        (heapSize === undefined || (heapSize % 1024 === 0 && heapSize >= MIN_HEAP_SIZE && heapSize <= MAX_HEAP_SIZE)) &&
        instructionHeaders.every(
            ({ programAccountIndex }) => programAccountIndex > 0 && programAccountIndex < addresses,
        ) &&
        instructionPayloads.every(({ instructionAccountIndices }) =>
            instructionAccountIndices.every(index => index < addresses),
        )
    );
}

/** The V1 message in `messageBytes`, with the roles its header gives each account. */
function readV1Message(messageBytes: ReadonlyUint8Array) {
    let compiled;
    try {
        compiled = getCompiledTransactionMessageDecoder().decode(messageBytes);
    } catch (error) {
        return rejected('the transaction message is invalid', error);
    }
    if (compiled.version !== 1) {
        return rejected('Vector signs V1 transactions only');
    }
    let message;
    try {
        message = decompileTransactionMessage(compiled);
    } catch (error) {
        return rejected('the V1 message is invalid', error);
    }
    if (!isValidV1Message(compiled, message.config?.heapSize)) {
        return rejected('the V1 message is invalid');
    }
    const instructions: VectorInstruction[] = message.instructions.map(instruction => ({
        accounts: instruction.accounts ?? [],
        data: instruction.data ?? new Uint8Array(),
        programAddress: instruction.programAddress,
    }));
    return { instructions, lifetimeToken: compiled.lifetimeToken, message };
}

/** `validForSlots` is `undefined` for an `Advance` that never expires. */
function resolveValidUntil(validForSlots: bigint | undefined, slot: bigint): bigint {
    if (validForSlots === undefined) {
        return NEVER_EXPIRES;
    }
    const validUntil = slot + validForSlots;
    if (validUntil > NEVER_EXPIRES) {
        throwSignerError(SignerErrorCode.CONFIG_ERROR, { message: 'expiry slot overflows' });
    }
    return validUntil;
}

function assertIsVectorState(state: VectorState): void {
    if (!(state?.nonce instanceof Uint8Array) || state.nonce.length !== NONCE_LEN || !isU64(state.slot)) {
        rejected('the nonce source returned an invalid state');
    }
}

/**
 * Create a {@link VectorSigner} for the Vector account controlled by `config.signer`.
 *
 * Experimental and unaudited: for testing only.
 *
 * @throws {SignerError} `SIGNER_INVALID_PUBLIC_KEY` when the key is not one Vector supports,
 * and `SIGNER_CONFIG_ERROR` when `expiry.validForSlots` is not a `u64` bigint.
 */
export async function createVectorSigner<TScheme extends PqcScheme>(
    config: VectorSignerConfig<TScheme>,
): Promise<VectorSigner> {
    const identity: PqcPublicKey = config.signer.pqcPublicKey();
    const scheme = vectorScheme(identity.scheme);
    if (!scheme || !(identity.bytes instanceof Uint8Array) || identity.bytes.length !== scheme.identityLen) {
        return throwSignerError(SignerErrorCode.INVALID_PUBLIC_KEY, {
            message: 'Vector does not support this PQC public key',
        });
    }
    const expiry: VectorExpiry = config.expiry ?? { validForSlots: DEFAULT_VALID_FOR_SLOTS };
    const validForSlots = expiry === 'never' ? undefined : expiry?.validForSlots;
    if (expiry !== 'never' && !isU64(validForSlots)) {
        throwSignerError(SignerErrorCode.CONFIG_ERROR, {
            message: "expiry must be 'never' or { validForSlots } with a u64 bigint",
        });
    }

    const { signatureLen } = scheme;
    const vector = await findVectorPda(scheme, identity.bytes);
    const system = await findSystemPda(vector);
    const rewritten = new WeakSet<Transaction>();

    async function rewriteAndSign(
        transaction: InputTransaction,
        abortSignal: AbortSignal | undefined,
    ): Promise<RewrittenTransaction> {
        const { instructions, lifetimeToken, message } = readV1Message(transaction.messageBytes);
        const feePayer = message.feePayer.address;
        if (feePayer === vector || feePayer === system) {
            rejected('the fee payer cannot be the Vector account or its system PDA');
        }
        if (instructions.some(instruction => instruction.programAddress === VECTOR_PROGRAM_ADDRESS)) {
            rejected('the transaction already contains a Vector instruction');
        }
        const signsAs = (address: Address) =>
            instructions.some(instruction =>
                instruction.accounts.some(meta => meta.address === address && isSignerRole(meta.role)),
            );
        const passthroughSigners: PassthroughSigner[] = [
            ...(signsAs(vector) ? [{ address: vector, system: false }] : []),
            ...(signsAs(system) ? [{ address: system, system: true }] : []),
        ];
        if (passthroughSigners.length === 0) {
            rejected('neither the Vector account nor its system PDA signs any instruction');
        }

        const state = await config.nonceSource(vector, { abortSignal });
        abortSignal?.throwIfAborted();
        assertIsVectorState(state);
        const validUntil = resolveValidUntil(validForSlots, state.slot);

        const passthrough = createPassthroughInstruction(vector, passthroughSigners, instructions);
        const digest = await advanceDigest({
            feePayer,
            nonce: state.nonce,
            passthrough,
            signatureLen,
            validUntil,
            vector,
        });
        const signature = await config.signer.signPqc(signedMessage(digest));
        abortSignal?.throwIfAborted();
        if (signature.scheme !== identity.scheme || signature.bytes.length !== signatureLen) {
            throwSignerError(SignerErrorCode.SIGNING_FAILED, {
                message: 'PQC signer returned a signature of another scheme',
            });
        }
        const advance = createAdvanceInstruction(vector, validUntil, signature.bytes);

        let compiled;
        try {
            compiled = compileTransaction({
                ...message,
                instructions: [advance, passthrough],
                lifetimeConstraint: {
                    blockhash: lifetimeToken as TransactionBlockhashLifetime['blockhash'],
                    lastValidBlockHeight: NEVER_EXPIRES,
                },
            });
        } catch (error) {
            return rejected('the rewritten transaction does not compile', error);
        }

        const placed = readV1Message(compiled.messageBytes);
        const [placedAdvance, placedPassthrough] = placed.instructions;
        if (placed.instructions.length !== 2 || !placedAdvance || !placedPassthrough) {
            return rejected('the rewritten transaction has an unexpected shape');
        }
        const sameAdvance =
            placedAdvance.programAddress === VECTOR_PROGRAM_ADDRESS &&
            bytesEqual(placedAdvance.data, advance.data) &&
            placedAdvance.accounts.length === advance.accounts.length &&
            placedAdvance.accounts.every((meta, index) => meta.address === advance.accounts[index]?.address);
        if (!sameAdvance) {
            rejected('the rewritten Advance differs from the signed one');
        }
        const placedDigest = await advanceDigest({
            feePayer: placed.message.feePayer.address,
            nonce: state.nonce,
            passthrough: placedPassthrough,
            signatureLen,
            validUntil,
            vector,
        });
        if (!verifies(identity.scheme, signature.bytes, signedMessage(placedDigest), identity.bytes)) {
            throwSignerError(SignerErrorCode.SIGNING_FAILED, {
                message: 'Vector signature does not verify over the rewritten transaction',
            });
        }

        const result = Object.freeze({
            lifetimeConstraint:
                'lifetimeConstraint' in transaction ? transaction.lifetimeConstraint : compiled.lifetimeConstraint,
            messageBytes: compiled.messageBytes,
            signatures: compiled.signatures,
        });
        try {
            assertIsTransactionWithinSizeLimit(result);
        } catch (error) {
            return rejected('the rewritten transaction exceeds the V1 size limit', error);
        }
        return result;
    }

    async function modifyAndSignTransactions(
        transactions: readonly InputTransaction[],
        signerConfig?: TransactionModifyingSignerConfig,
    ): Promise<readonly RewrittenTransaction[]> {
        signerConfig?.abortSignal?.throwIfAborted();
        if (transactions.length > 1) {
            rejected('a Vector account authorizes one transaction per nonce: sign one transaction at a time');
        }
        const [transaction] = transactions;
        if (!transaction) {
            return [];
        }
        if (rewritten.has(transaction)) {
            return [transaction as RewrittenTransaction];
        }
        const result = await rewriteAndSign(transaction, signerConfig?.abortSignal);
        rewritten.add(result);
        return [result];
    }

    const isAvailable = () => Promise.resolve(true);
    const systemSigner: SolanaModifyingSigner = Object.freeze({
        address: system,
        isAvailable,
        modifyAndSignTransactions,
    });
    return Object.freeze({
        address: vector,
        isAvailable,
        modifyAndSignTransactions,
        systemAddress: system,
        systemSigner,
    });
}
