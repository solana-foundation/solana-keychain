import { readFileSync } from 'node:fs';

import { falcon512padded } from '@noble/post-quantum/falcon.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import type { Signer } from '@noble/post-quantum/utils.js';
import { SignerError } from '@solana/keychain-core';
import type { PqcScheme } from '@solana/keychain-pqc';
import {
    type AccountMeta,
    AccountRole,
    type Address,
    appendTransactionMessageInstructions,
    type Blockhash,
    compileTransaction,
    createTransactionMessage,
    decompileTransactionMessage,
    generateKeyPairSigner,
    getAddressEncoder,
    getCompiledTransactionMessageDecoder,
    type Instruction,
    pipe,
    setTransactionMessageConfig,
    setTransactionMessageFeePayer,
    setTransactionMessageLifetimeUsingBlockhash,
    type Transaction,
    type V1TransactionConfig,
} from '@solana/kit';
import { expect } from 'vitest';

import type { VectorNonceSource, VectorState } from '../types.js';

export const SCHEMES: PqcScheme[] = ['MlDsa44', 'Falcon512'];

export const NOBLE: Readonly<Record<PqcScheme, Signer>> = { Falcon512: falcon512padded, MlDsa44: ml_dsa44 };

export const SIGNATURE_LEN: Readonly<Record<PqcScheme, number>> = { Falcon512: 666, MlDsa44: 2420 };

export const SYSTEM_PROGRAM = '11111111111111111111111111111111' as Address;
export const INSTRUCTIONS_SYSVAR = 'Sysvar1nstructions1111111111111111111111111' as Address;
export const BLOCKHASH = 'BWwF8jxiPUi6DXpXyKmSJQgTn2CXeGRbQyXRnuXvf4ej' as Blockhash;
export const LAST_VALID_BLOCK_HEIGHT = 100n;
export const V1_CONFIG: V1TransactionConfig = { computeUnitLimit: 400_000, loadedAccountsDataSizeLimit: 1 << 20 };

export const VECTOR_PROGRAM_ADDRESS = 'vector6ET6FCE7SuVSX4sySruk7LmVKbgrHKfGZMeny' as Address;
export const VERIFIER: Readonly<Record<PqcScheme, Address>> = {
    Falcon512: 'Fa1con512JSkR6QYzxz7Sm3GVs6ETLwoSyexMSrMcHMb' as Address,
    MlDsa44: 'MLDSA44TaUaTDm3hyxNPM5JTq4ZnjVLeRKicWeXuWzA' as Address,
};
export const ADVANCE_DISCRIMINATOR = 0;
export const PASSTHROUGH_DISCRIMINATOR = 1;
export const VERIFY_DIGEST_ACCOUNT = 1;
export const NEVER_EXPIRES = 2n ** 64n - 1n;

export const STATE: VectorState = { nonce: new Uint8Array(32).fill(9), slot: 1_000n };

export const TRANSFER_DATA = Uint8Array.of(2, 0, 0, 0, 0xe8, 0x03, 0, 0, 0, 0, 0, 0);

export function hexToBytes(hex: string): Uint8Array {
    if (!/^(?:[0-9a-f]{2})*$/.test(hex)) {
        throw new Error('expected lowercase hex');
    }
    return new Uint8Array(Buffer.from(hex, 'hex'));
}

export async function newAddress(): Promise<Address> {
    return (await generateKeyPairSigner()).address;
}

/** A System transfer of 1,000 lamports, with `from` as its signer. */
export function transfer(from: Address, to: Address): Instruction & { accounts: AccountMeta[]; data: Uint8Array } {
    return {
        accounts: [
            { address: from, role: AccountRole.WRITABLE_SIGNER },
            { address: to, role: AccountRole.WRITABLE },
        ],
        data: TRANSFER_DATA,
        programAddress: SYSTEM_PROGRAM,
    };
}

export function v1Transaction(feePayer: Address, instructions: readonly Instruction[]) {
    return compileTransaction(
        pipe(
            createTransactionMessage({ version: 1 }),
            m => setTransactionMessageConfig(V1_CONFIG, m),
            m => setTransactionMessageFeePayer(feePayer, m),
            m =>
                setTransactionMessageLifetimeUsingBlockhash(
                    { blockhash: BLOCKHASH, lastValidBlockHeight: LAST_VALID_BLOCK_HEIGHT },
                    m,
                ),
            m => appendTransactionMessageInstructions(instructions, m),
        ),
    );
}

export type DecodedInstruction = { accounts: AccountMeta[]; data: Uint8Array; programAddress: Address };

export type DecodedMessage = {
    config: V1TransactionConfig | undefined;
    feePayer: Address;
    instructions: DecodedInstruction[];
    lifetimeToken: string;
    signerCount: number;
    version: unknown;
};

/** The message of `transaction`, with the roles its header gives each account. */
export function decodeMessage(transaction: Pick<Transaction, 'messageBytes'>): DecodedMessage {
    const compiled = getCompiledTransactionMessageDecoder().decode(transaction.messageBytes);
    const message = decompileTransactionMessage(compiled);
    return {
        config: 'config' in message ? message.config : undefined,
        feePayer: message.feePayer.address,
        instructions: (message.instructions as readonly Instruction[]).map(instruction => ({
            accounts: (instruction.accounts ?? []).map(({ address, role }) => ({ address, role })),
            data: new Uint8Array(instruction.data ?? []),
            programAddress: instruction.programAddress,
        })),
        lifetimeToken: compiled.lifetimeToken,
        signerCount: compiled.header.numSignerAccounts,
        version: compiled.version,
    };
}

export function validUntilOf(advance: DecodedInstruction): bigint {
    return new DataView(advance.data.buffer, advance.data.byteOffset).getBigUint64(1, true);
}

/** What a Vector key signs for `digest`. */
export function signedMessage(digest: Uint8Array): Uint8Array {
    return new Uint8Array([...new TextEncoder().encode('vector:'), ...digest]);
}

export function digestOf(verify: DecodedInstruction): Uint8Array {
    return getAddressEncoder().encode(verify.accounts[VERIFY_DIGEST_ACCOUNT]!.address) as Uint8Array;
}

/** A nonce source that always answers `state`, and counts how often it is asked. */
export function stubNonceSource(state: VectorState = STATE): VectorNonceSource & { calls: Address[] } {
    const calls: Address[] = [];
    return Object.assign(
        (vector: Address) => {
            calls.push(vector);
            return Promise.resolve(state);
        },
        { calls },
    );
}

export async function catchSignerError(run: () => Promise<unknown>): Promise<SignerError> {
    try {
        await run();
    } catch (error) {
        expect(error).toBeInstanceOf(SignerError);
        return error as SignerError;
    }
    throw new Error('expected a SignerError');
}

type HexSchemeVector = Record<
    'digest' | 'publicKey' | 'rewritten' | 'secretKey' | 'submitted' | 'system' | 'validUntil' | 'vector',
    string
>;

type HexVectors = {
    falcon512: HexSchemeVector;
    feePayer: string;
    mlDsa44: HexSchemeVector;
    nonce: string;
    slot: string;
    thirdSigner: string;
};

export type SchemeVector = {
    digest: Uint8Array;
    publicKey: Uint8Array;
    rewritten: Uint8Array;
    secretKey: Uint8Array;
    submitted: Uint8Array;
    system: Address;
    validUntil: bigint;
    vector: Address;
};

export type Vectors = {
    feePayer: Address;
    schemes: Record<PqcScheme, SchemeVector>;
    state: VectorState;
    thirdSigner: Address;
};

function schemeVector(raw: HexSchemeVector): SchemeVector {
    return {
        digest: hexToBytes(raw.digest),
        publicKey: hexToBytes(raw.publicKey),
        rewritten: hexToBytes(raw.rewritten),
        secretKey: hexToBytes(raw.secretKey),
        submitted: hexToBytes(raw.submitted),
        system: raw.system as Address,
        validUntil: BigInt(raw.validUntil),
        vector: raw.vector as Address,
    };
}

export function loadRustVectors(): Vectors {
    const raw = JSON.parse(readFileSync(new URL('./vectors/rust.json', import.meta.url), 'utf8')) as HexVectors;
    return {
        feePayer: raw.feePayer as Address,
        schemes: { Falcon512: schemeVector(raw.falcon512), MlDsa44: schemeVector(raw.mlDsa44) },
        state: { nonce: hexToBytes(raw.nonce), slot: BigInt(raw.slot) },
        thirdSigner: raw.thirdSigner as Address,
    };
}
