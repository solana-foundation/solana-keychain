import { type Address, getAddressEncoder, getProgramDerivedAddress } from '@solana/addresses';
import type { ReadonlyUint8Array } from '@solana/codecs-core';
import {
    type AccountMeta,
    AccountRole,
    downgradeRoleToNonSigner,
    isSignerRole,
    isWritableRole,
} from '@solana/instructions';
import type { PqcScheme } from '@solana/keychain-pqc';

export const VECTOR_PROGRAM_ADDRESS =
    '74mXFW7BSAAwc6zQC2uYKuDcWnz17HHXMWqLnEeg9BJv' as Address<'74mXFW7BSAAwc6zQC2uYKuDcWnz17HHXMWqLnEeg9BJv'>;

/** A `validUntil` that never expires: `u64::MAX`. */
export const NEVER_EXPIRES = 0xffff_ffff_ffff_ffffn;

export const NONCE_LEN = 32;

const INSTRUCTIONS_SYSVAR_ADDRESS = 'Sysvar1nstructions1111111111111111111111111' as Address;
const ADVANCE_DISCRIMINATOR = 0;
const PASSTHROUGH_DISCRIMINATOR = 1;
const VALID_UNTIL_LEN = 8;
const ADDRESS_LEN = 32;
const SYSVAR_SIGNER_FLAG = 0b01;
const SYSVAR_WRITABLE_FLAG = 0b10;

/** One signing scheme as the Vector program defines it: its scheme byte and wire lengths. */
export type VectorScheme = Readonly<{
    id: number;
    identityLen: number;
    signatureLen: number;
}>;

const SCHEMES: Readonly<Record<PqcScheme, VectorScheme>> = {
    Falcon512: { id: 4, identityLen: 897, signatureLen: 666 },
    MlDsa44: { id: 5, identityLen: 1312, signatureLen: 2420 },
};

export function vectorScheme(scheme: PqcScheme): VectorScheme | undefined {
    return Object.prototype.hasOwnProperty.call(SCHEMES, scheme) ? SCHEMES[scheme] : undefined;
}

/** An instruction with every field present, as the Vector builders and the digest read it. */
export type VectorInstruction = Readonly<{
    accounts: readonly AccountMeta[];
    data: ReadonlyUint8Array;
    programAddress: Address;
}>;

/** Who a `Passthrough` signs as: the Vector account, or its system PDA when `system` is set. */
export type PassthroughSigner = Readonly<{
    address: Address;
    system: boolean;
}>;

async function sha256(...parts: readonly ReadonlyUint8Array[]): Promise<Uint8Array> {
    const bytes = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
    let offset = 0;
    for (const part of parts) {
        bytes.set(part, offset);
        offset += part.length;
    }
    return new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', bytes));
}

/** The Vector account for a key: the PDA of `["vector", [scheme], sha256(identity)]`. */
export async function findVectorPda(scheme: VectorScheme, identity: ReadonlyUint8Array): Promise<Address> {
    const [vector] = await getProgramDerivedAddress({
        programAddress: VECTOR_PROGRAM_ADDRESS,
        seeds: ['vector', Uint8Array.of(scheme.id), await sha256(identity)],
    });
    return vector;
}

/** The Vector account's system PDA, `[vector]`. It belongs to the System program. */
export async function findSystemPda(vector: Address): Promise<Address> {
    const [system] = await getProgramDerivedAddress({
        programAddress: VECTOR_PROGRAM_ADDRESS,
        seeds: [getAddressEncoder().encode(vector)],
    });
    return system;
}

/**
 * An `Advance` for one signer over the account's own nonce, with a key that never rotates.
 *
 * Accounts: `[vector (writable), instructions sysvar]`.
 * Data: `[discriminator, validUntil (u64 LE), signature]`.
 */
export function createAdvanceInstruction(
    vector: Address,
    validUntil: bigint,
    signature: ReadonlyUint8Array,
): VectorInstruction {
    const data = new Uint8Array(1 + VALID_UNTIL_LEN + signature.length);
    data[0] = ADVANCE_DISCRIMINATOR;
    new DataView(data.buffer).setBigUint64(1, validUntil, true);
    data.set(signature, 1 + VALID_UNTIL_LEN);
    return {
        accounts: [
            { address: vector, role: AccountRole.WRITABLE },
            { address: INSTRUCTIONS_SYSVAR_ADDRESS, role: AccountRole.READONLY },
        ],
        data,
        programAddress: VECTOR_PROGRAM_ADDRESS,
    };
}

/**
 * A `Passthrough` that runs `instructions` by CPI, signing as each of `signers`. The program
 * gives the signers their signature during the CPI, so their signer flag is dropped here.
 *
 * Accounts: `[instructions sysvar, vector per signer, {program, ...accounts} per instruction]`.
 * Data: `[discriminator, signer count, system flag per signer, instruction count,
 * {account count (u8), data length (u16 LE), data} per instruction]`.
 */
export function createPassthroughInstruction(
    vector: Address,
    signers: readonly PassthroughSigner[],
    instructions: readonly VectorInstruction[],
): VectorInstruction {
    const accounts: AccountMeta[] = [{ address: INSTRUCTIONS_SYSVAR_ADDRESS, role: AccountRole.READONLY }];
    const data: number[] = [PASSTHROUGH_DISCRIMINATOR, signers.length];
    for (const signer of signers) {
        accounts.push({ address: vector, role: AccountRole.READONLY });
        data.push(signer.system ? 1 : 0);
    }

    data.push(instructions.length);
    for (const instruction of instructions) {
        accounts.push({ address: instruction.programAddress, role: AccountRole.READONLY });
        for (const meta of instruction.accounts) {
            const signsByCpi = signers.some(signer => signer.address === meta.address);
            accounts.push({
                address: meta.address,
                role: signsByCpi ? downgradeRoleToNonSigner(meta.role) : meta.role,
            });
        }
        const length = instruction.data.length;
        data.push(instruction.accounts.length, length & 0xff, length >> 8, ...instruction.data);
    }

    return { accounts, data: Uint8Array.from(data), programAddress: VECTOR_PROGRAM_ADDRESS };
}

/**
 * `instructions` in the instructions sysvar's wire format. Each account carries the flags the
 * runtime writes there: signer or writable if any instruction says so, and the fee payer both.
 */
function instructionsSysvarData(instructions: readonly VectorInstruction[], feePayer: Address): Uint8Array {
    const flags = new Map<Address, number>([[feePayer, SYSVAR_SIGNER_FLAG | SYSVAR_WRITABLE_FLAG]]);
    for (const { accounts } of instructions) {
        for (const { address, role } of accounts) {
            const own =
                (isSignerRole(role) ? SYSVAR_SIGNER_FLAG : 0) | (isWritableRole(role) ? SYSVAR_WRITABLE_FLAG : 0);
            flags.set(address, (flags.get(address) ?? 0) | own);
        }
    }

    const size = instructions.reduce(
        (total, { accounts, data }) => total + 2 + (1 + ADDRESS_LEN) * accounts.length + ADDRESS_LEN + 2 + data.length,
        2 + 2 * instructions.length + 2,
    );
    const buffer = new Uint8Array(size);
    const view = new DataView(buffer.buffer);
    const addressEncoder = getAddressEncoder();

    view.setUint16(0, instructions.length, true);
    let offset = 2 + 2 * instructions.length;
    instructions.forEach(({ accounts, data, programAddress }, index) => {
        view.setUint16(2 + 2 * index, offset, true);
        view.setUint16(offset, accounts.length, true);
        offset += 2;
        for (const { address } of accounts) {
            buffer[offset] = flags.get(address) ?? 0;
            buffer.set(addressEncoder.encode(address), offset + 1);
            offset += 1 + ADDRESS_LEN;
        }
        buffer.set(addressEncoder.encode(programAddress), offset);
        offset += ADDRESS_LEN;
        view.setUint16(offset, data.length, true);
        offset += 2;
        buffer.set(data, offset);
        offset += data.length;
    });
    return buffer;
}

/**
 * What the key of `vector` signs (after {@link signedMessage}) for a transaction of
 * `[Advance, passthrough]`, and the account's next nonce:
 *
 * ```text
 * message = SHA256(instructions sysvar, minus Advance's signature)
 * digest  = SHA256(message || nonce || vector)
 * ```
 *
 * The sysvar's trailing current-instruction index is the `Advance`'s, zero. Only the length of
 * the signature shows in the message: it moves what follows.
 */
export async function advanceDigest({
    feePayer,
    nonce,
    passthrough,
    signatureLen,
    validUntil,
    vector,
}: Readonly<{
    feePayer: Address;
    nonce: ReadonlyUint8Array;
    passthrough: VectorInstruction;
    signatureLen: number;
    validUntil: bigint;
    vector: Address;
}>): Promise<Uint8Array> {
    const advance = createAdvanceInstruction(vector, validUntil, new Uint8Array(signatureLen));
    const sysvar = instructionsSysvarData([advance, passthrough], feePayer);

    const advanceOffset = new DataView(sysvar.buffer).getUint16(2, true);
    const advanceEnd =
        advanceOffset + 2 + (1 + ADDRESS_LEN) * advance.accounts.length + ADDRESS_LEN + 2 + advance.data.length;
    const message = await sha256(sysvar.subarray(0, advanceEnd - signatureLen), sysvar.subarray(advanceEnd));

    return await sha256(message, nonce, getAddressEncoder().encode(vector));
}

/** What a key signs for `digest`: `"vector:" || digest`. */
export function signedMessage(digest: ReadonlyUint8Array): Uint8Array {
    const prefix = new TextEncoder().encode('vector:');
    const message = new Uint8Array(prefix.length + digest.length);
    message.set(prefix);
    message.set(digest, prefix.length);
    return message;
}
