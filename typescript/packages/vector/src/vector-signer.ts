import { prepare, PROGRAM_ID, vector } from '@blueshift-gg/vector';
import { falcon512padded } from '@noble/post-quantum/falcon.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import type { Address } from '@solana/addresses';
import type { ReadonlyUint8Array } from '@solana/codecs-core';
import { AccountRole, type Instruction, isSignerRole, isWritableRole } from '@solana/instructions';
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
import { PublicKey, TransactionInstruction } from '@solana/web3.js';

import { vectorKey } from './keys.js';
import {
    DEFAULT_VALID_FOR_SLOTS,
    type VectorExpiry,
    type VectorSigner,
    type VectorSignerConfig,
    type VectorState,
} from './types.js';

export const VECTOR_PROGRAM_ADDRESS: Address = /* @__PURE__ */ PROGRAM_ID.toBase58();
const NEVER_EXPIRES = 2n ** 64n - 1n;
const NONCE_LEN = 32;

type VectorInstruction = Required<Pick<Instruction, 'accounts' | 'data' | 'programAddress'>>;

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

export function toLegacyInstruction({ accounts, data, programAddress }: VectorInstruction): TransactionInstruction {
    return new TransactionInstruction({
        data: Uint8Array.from(data),
        keys: accounts.map(({ address, role }) => ({
            isSigner: isSignerRole(role),
            isWritable: isWritableRole(role),
            pubkey: new PublicKey(address),
        })),
        programId: new PublicKey(programAddress),
    });
}

export function fromLegacyInstruction({ data, keys, programId }: TransactionInstruction): VectorInstruction {
    return {
        accounts: keys.map(({ isSigner, isWritable, pubkey }) => ({
            address: pubkey.toBase58(),
            role: isSigner
                ? isWritable
                    ? AccountRole.WRITABLE_SIGNER
                    : AccountRole.READONLY_SIGNER
                : isWritable
                  ? AccountRole.WRITABLE
                  : AccountRole.READONLY,
        })),
        data: Uint8Array.from(data),
        programAddress: programId.toBase58(),
    };
}

function sameInstructions(placed: readonly VectorInstruction[], signed: readonly VectorInstruction[]): boolean {
    return (
        placed.length === signed.length &&
        placed.every((instruction, index) => {
            const other = signed[index]!;
            return (
                instruction.programAddress === other.programAddress &&
                bytesEqual(instruction.data, other.data) &&
                instruction.accounts.length === other.accounts.length &&
                instruction.accounts.every((meta, i) => meta.address === other.accounts[i]!.address)
            );
        })
    );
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
export function createVectorSigner<TScheme extends PqcScheme>(
    config: VectorSignerConfig<TScheme>,
): Promise<VectorSigner> {
    return Promise.resolve().then(() => buildVectorSigner(config));
}

function buildVectorSigner<TScheme extends PqcScheme>(config: VectorSignerConfig<TScheme>): VectorSigner {
    const identity: PqcPublicKey = config.signer.pqcPublicKey();
    const key = vectorKey(identity);
    if (!key) {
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

    const account = vector(key);
    const vectorAddress = account.address.toBase58();
    const system = account.systemAddress.toBase58();
    const rewritten = new WeakSet<Transaction>();

    async function rewriteAndSign(
        transaction: InputTransaction,
        abortSignal: AbortSignal | undefined,
    ): Promise<RewrittenTransaction> {
        const { instructions, lifetimeToken, message } = readV1Message(transaction.messageBytes);
        const feePayer = message.feePayer.address;
        if (feePayer === vectorAddress || feePayer === system) {
            rejected('the fee payer cannot be the Vector account or its system PDA');
        }
        if (instructions.some(instruction => instruction.programAddress === VECTOR_PROGRAM_ADDRESS)) {
            rejected('the transaction already contains a Vector instruction');
        }
        const signsAs = (address: Address) =>
            instructions.some(instruction =>
                instruction.accounts.some(meta => meta.address === address && isSignerRole(meta.role)),
            );
        if (!signsAs(vectorAddress) && !signsAs(system)) {
            rejected('neither the Vector account nor its system PDA signs any instruction');
        }

        const state = await config.nonceSource(vectorAddress, { abortSignal });
        abortSignal?.throwIfAborted();
        assertIsVectorState(state);
        const validUntil = resolveValidUntil(validForSlots, state.slot);

        let prepared;
        try {
            prepared = prepare({
                feePayer: new PublicKey(feePayer),
                instructions: instructions.map(toLegacyInstruction),
                signers: [account.at(Uint8Array.from(state.nonce))],
                validUntil,
            });
        } catch (error) {
            return rejected(error instanceof Error ? error.message : 'the transaction cannot be prepared', error);
        }
        const [signedMessage] = prepared.messages;
        const signature = await config.signer.signPqc(signedMessage!);
        abortSignal?.throwIfAborted();
        if (signature.scheme !== identity.scheme) {
            throwSignerError(SignerErrorCode.SIGNING_FAILED, {
                message: 'PQC signer returned a signature of another scheme',
            });
        }
        if (!verifies(identity.scheme, signature.bytes, signedMessage!, identity.bytes)) {
            throwSignerError(SignerErrorCode.SIGNING_FAILED, {
                message: 'Vector signature does not verify against the PQC public key',
            });
        }
        let wrapped;
        try {
            wrapped = prepared.finish([Uint8Array.from(signature.bytes)]).map(fromLegacyInstruction);
        } catch (error) {
            return rejected(error instanceof Error ? error.message : 'the signature does not fit', error);
        }

        let compiled;
        try {
            compiled = compileTransaction({
                ...message,
                instructions: wrapped,
                lifetimeConstraint: {
                    blockhash: lifetimeToken as TransactionBlockhashLifetime['blockhash'],
                    lastValidBlockHeight: NEVER_EXPIRES,
                },
            });
        } catch (error) {
            return rejected('the rewritten transaction does not compile', error);
        }
        if (!sameInstructions(readV1Message(compiled.messageBytes).instructions, wrapped)) {
            rejected('the rewritten transaction differs from the signed instructions');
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
        address: vectorAddress,
        isAvailable,
        modifyAndSignTransactions,
        systemAddress: system,
        systemSigner,
    });
}
