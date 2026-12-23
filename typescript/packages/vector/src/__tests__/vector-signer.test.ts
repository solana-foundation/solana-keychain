import { getTransferSolInstruction } from '@solana-program/system';
import {
    isSolanaMessageSigner,
    isSolanaModifyingSigner,
    isSolanaSendingSigner,
    isSolanaTransactionSigner,
    SignerErrorCode,
} from '@solana/keychain-core';
import { createMemoryPqcSignerFromSeed, type PqcPublicKey, type PqcScheme, type PqcSigner } from '@solana/keychain-pqc';
import {
    AccountRole,
    type Address,
    appendTransactionMessageInstructions,
    assertIsFullySignedTransaction,
    compileTransaction,
    createTransactionMessage,
    generateKeyPairSigner,
    getCompiledTransactionMessageDecoder,
    getCompiledTransactionMessageEncoder,
    type Instruction,
    isTransactionWithinSizeLimit,
    lamports,
    pipe,
    setTransactionMessageConfig,
    setTransactionMessageFeePayer,
    setTransactionMessageFeePayerSigner,
    setTransactionMessageLifetimeUsingBlockhash,
    signTransactionMessageWithSigners,
    TRANSACTION_CONFIG_HEAP_SIZE_BIT_MASK,
    type V1CompiledTransactionMessage,
    verifySignature,
} from '@solana/kit';
import { prepare, vector } from '@blueshift-gg/vector';
import { PublicKey } from '@solana/web3.js';
import { describe, expect, it } from 'vitest';

import {
    createVectorSigner,
    DEFAULT_VALID_FOR_SLOTS,
    type VectorExpiry,
    type VectorNonceSource,
    type VectorSigner,
} from '../index.js';
import { vectorKey } from '../keys.js';
import { toLegacyInstruction } from '../vector-signer.js';
import {
    ADVANCE_DISCRIMINATOR,
    BLOCKHASH,
    catchSignerError,
    decodeMessage,
    digestOf,
    INSTRUCTIONS_SYSVAR,
    LAST_VALID_BLOCK_HEIGHT,
    NEVER_EXPIRES,
    newAddress,
    NOBLE,
    PASSTHROUGH_DISCRIMINATOR,
    SCHEMES,
    SIGNATURE_LEN,
    signedMessage,
    STATE,
    stubNonceSource,
    SYSTEM_PROGRAM,
    transfer,
    TRANSFER_DATA,
    V1_CONFIG,
    v1Transaction,
    VECTOR_PROGRAM_ADDRESS,
    VERIFIER,
    validUntilOf,
} from './fixtures.js';

const SEED_LEN: Record<PqcScheme, number> = { Falcon512: 48, MlDsa44: 32 };

function pqc<TScheme extends PqcScheme>(scheme: TScheme, fill = 42): PqcSigner<TScheme> {
    return createMemoryPqcSignerFromSeed(scheme, new Uint8Array(SEED_LEN[scheme]).fill(fill));
}

function vectorSigner(
    scheme: PqcScheme,
    config: { expiry?: VectorExpiry; nonceSource?: VectorNonceSource } = {},
): Promise<VectorSigner> {
    return createVectorSigner({ nonceSource: stubNonceSource(), signer: pqc(scheme), ...config });
}

async function rewrite(signer: VectorSigner, instructions: readonly Instruction[], feePayer?: Address) {
    const [transaction] = await signer.modifyAndSignTransactions([
        v1Transaction(feePayer ?? (await newAddress()), instructions),
    ]);
    return transaction!;
}

async function systemTransfer(signer: VectorSigner) {
    return await rewrite(signer, [transfer(signer.systemAddress, await newAddress())]);
}

async function rejection(signer: VectorSigner, instructions: readonly Instruction[], feePayer?: Address) {
    return await catchSignerError(() => rewrite(signer, instructions, feePayer));
}

/** The digest Vector defines for `instructions` run as `scheme`'s test account. */
function upstreamDigest(
    scheme: PqcScheme,
    feePayer: Address,
    instructions: readonly Instruction[],
    validUntil: bigint,
): Uint8Array {
    const account = vector(vectorKey(pqc(scheme).pqcPublicKey())!);
    return prepare({
        feePayer: new PublicKey(feePayer),
        instructions: instructions.map(instruction =>
            toLegacyInstruction({ accounts: [], data: new Uint8Array(), ...instruction } as never),
        ),
        signers: [account.at(Uint8Array.from(STATE.nonce))],
        validUntil,
    }).digest;
}

/** Claims one key and signs with another. */
function mismatchedSigner(claimed: PqcSigner, signing: PqcSigner): PqcSigner {
    return { pqcPublicKey: () => claimed.pqcPublicKey(), signPqc: message => signing.signPqc(message) };
}

describe.each(SCHEMES)('VectorSigner %s', scheme => {
    it('rewrites into a Verify, an Advance, then a Passthrough', async () => {
        const signer = await vectorSigner(scheme);
        const feePayer = await newAddress();

        const transaction = await rewrite(signer, [transfer(signer.systemAddress, feePayer)], feePayer);

        const message = decodeMessage(transaction);
        expect(message).toMatchObject({
            config: V1_CONFIG,
            feePayer,
            lifetimeToken: BLOCKHASH,
            signerCount: 1,
            version: 1,
        });
        expect(transaction.signatures).toEqual({ [feePayer]: null });
        expect(message.instructions).toHaveLength(3);
        const [verify, advance, passthrough] = message.instructions;
        expect(verify!.programAddress).toBe(VERIFIER[scheme]);
        expect(verify!.accounts[0]).toEqual({ address: signer.address, role: AccountRole.WRITABLE });
        expect(verify!.data).toHaveLength(SIGNATURE_LEN[scheme]);
        expect(advance!.programAddress).toBe(VECTOR_PROGRAM_ADDRESS);
        expect(advance!.data[0]).toBe(ADVANCE_DISCRIMINATOR);
        expect(advance!.data).toHaveLength(9);
        expect(advance!.accounts).toEqual([
            { address: signer.address, role: AccountRole.WRITABLE },
            { address: INSTRUCTIONS_SYSVAR, role: AccountRole.READONLY },
        ]);
        expect(passthrough!.programAddress).toBe(VECTOR_PROGRAM_ADDRESS);
        expect(passthrough!.data[0]).toBe(PASSTHROUGH_DISCRIMINATOR);
    });

    it('returns a frozen transaction within the size limit that keeps the submitted lifetime', async () => {
        const signer = await vectorSigner(scheme);

        const transaction = await systemTransfer(signer);

        expect(Object.isFrozen(transaction)).toBe(true);
        expect(isTransactionWithinSizeLimit(transaction)).toBe(true);
        expect(transaction.lifetimeConstraint).toEqual({
            blockhash: BLOCKHASH,
            lastValidBlockHeight: LAST_VALID_BLOCK_HEIGHT,
        });
    });

    it('reads the lifetime from the message when the submitted transaction carries none', async () => {
        const signer = await vectorSigner(scheme);
        const { messageBytes, signatures } = v1Transaction(await newAddress(), [
            transfer(signer.systemAddress, await newAddress()),
        ]);

        const [transaction] = await signer.modifyAndSignTransactions([{ messageBytes, signatures }]);

        expect(transaction!.lifetimeConstraint).toEqual({ blockhash: BLOCKHASH, lastValidBlockHeight: NEVER_EXPIRES });
    });

    it('binds the signature to the returned transaction', async () => {
        const identity = pqc(scheme).pqcPublicKey();
        const signer = await vectorSigner(scheme);
        const other = await newAddress();
        const submitted = [transfer(signer.systemAddress, await newAddress()), transfer(other, await newAddress())];

        const transaction = await rewrite(signer, submitted);

        const { feePayer, instructions } = decodeMessage(transaction);
        const [verify, advance] = instructions;
        const validUntil = validUntilOf(advance!);
        const digest = digestOf(verify!);
        const verifies = (over: Uint8Array) => NOBLE[scheme].verify(verify!.data, signedMessage(over), identity.bytes);

        expect(digest).toEqual(upstreamDigest(scheme, feePayer, submitted, validUntil));
        expect(verifies(digest)).toBe(true);
        const redirected = [submitted[0]!, transfer(other, feePayer)];
        expect(verifies(upstreamDigest(scheme, feePayer, redirected, validUntil))).toBe(false);
    });

    it('signs the Passthrough as the vector account', async () => {
        const signer = await vectorSigner(scheme);
        const to = await newAddress();

        const [, , passthrough] = decodeMessage(await rewrite(signer, [transfer(signer.address, to)])).instructions;

        expect(passthrough!.data).toEqual(
            Uint8Array.of(PASSTHROUGH_DISCRIMINATOR, 1, 0, 1, 2, 1, 0, 12, 0, ...TRANSFER_DATA),
        );
        expect(passthrough!.accounts).toEqual([
            { address: INSTRUCTIONS_SYSVAR, role: AccountRole.READONLY },
            { address: signer.address, role: AccountRole.WRITABLE },
            { address: SYSTEM_PROGRAM, role: AccountRole.READONLY },
            { address: signer.address, role: AccountRole.WRITABLE },
            { address: to, role: AccountRole.WRITABLE },
        ]);
    });

    it('signs the Passthrough as the system PDA', async () => {
        const signer = await vectorSigner(scheme);
        const to = await newAddress();

        const [, , passthrough] = decodeMessage(
            await rewrite(signer, [transfer(signer.systemAddress, to)]),
        ).instructions;

        expect(passthrough!.data).toEqual(
            Uint8Array.of(PASSTHROUGH_DISCRIMINATOR, 1, 1, 1, 2, 1, 0, 12, 0, ...TRANSFER_DATA),
        );
        expect(passthrough!.accounts).toEqual([
            { address: INSTRUCTIONS_SYSVAR, role: AccountRole.READONLY },
            { address: signer.address, role: AccountRole.WRITABLE },
            { address: SYSTEM_PROGRAM, role: AccountRole.READONLY },
            { address: signer.systemAddress, role: AccountRole.WRITABLE },
            { address: to, role: AccountRole.WRITABLE },
        ]);
    });

    it('signs the Passthrough as both', async () => {
        const signer = await vectorSigner(scheme);
        const to = await newAddress();

        const [, , passthrough] = decodeMessage(
            await rewrite(signer, [transfer(signer.address, to), transfer(signer.systemAddress, to)]),
        ).instructions;

        expect(passthrough!.data).toEqual(
            Uint8Array.of(
                PASSTHROUGH_DISCRIMINATOR,
                2,
                0,
                1,
                2,
                2,
                1,
                0,
                12,
                0,
                ...TRANSFER_DATA,
                2,
                1,
                0,
                12,
                0,
                ...TRANSFER_DATA,
            ),
        );
        expect(passthrough!.accounts.map(meta => meta.address)).toEqual([
            INSTRUCTIONS_SYSVAR,
            signer.address,
            signer.address,
            SYSTEM_PROGRAM,
            signer.address,
            to,
            SYSTEM_PROGRAM,
            signer.systemAddress,
            to,
        ]);
    });

    it('keeps another signer of a wrapped instruction a signer of the transaction', async () => {
        const signer = await vectorSigner(scheme);
        const feePayer = await newAddress();
        const other = await newAddress();

        const transaction = await rewrite(
            signer,
            [transfer(signer.systemAddress, feePayer), transfer(other, feePayer)],
            feePayer,
        );

        expect(Object.keys(transaction.signatures).sort()).toEqual([feePayer, other].sort());
        const [, , passthrough] = decodeMessage(transaction).instructions;
        expect(passthrough!.accounts).toContainEqual({ address: other, role: AccountRole.WRITABLE_SIGNER });
    });

    it('sets validUntil to the source slot plus validForSlots', async () => {
        const signer = await vectorSigner(scheme, { expiry: { validForSlots: 25n } });
        const [, advance] = decodeMessage(await systemTransfer(signer)).instructions;
        expect(validUntilOf(advance!)).toBe(STATE.slot + 25n);
    });

    it('defaults the expiry to DEFAULT_VALID_FOR_SLOTS', async () => {
        const signer = await vectorSigner(scheme);
        const [, advance] = decodeMessage(await systemTransfer(signer)).instructions;
        expect(DEFAULT_VALID_FOR_SLOTS).toBe(150n);
        expect(validUntilOf(advance!)).toBe(STATE.slot + DEFAULT_VALID_FOR_SLOTS);
    });

    it("never expires with expiry 'never'", async () => {
        const signer = await vectorSigner(scheme, { expiry: 'never' });
        const [, advance] = decodeMessage(await systemTransfer(signer)).instructions;
        expect(validUntilOf(advance!)).toBe(NEVER_EXPIRES);
    });

    it('rejects an expiry that overflows a u64 slot', async () => {
        const signer = await vectorSigner(scheme, { expiry: { validForSlots: NEVER_EXPIRES } });
        const error = await rejection(signer, [transfer(signer.systemAddress, await newAddress())]);
        expect(error.code).toBe(SignerErrorCode.CONFIG_ERROR);
    });

    it('returns an already-signed transaction unsigned', async () => {
        const signer = await vectorSigner(scheme);
        const feePayer = await newAddress();
        const submitted = v1Transaction(feePayer, [transfer(signer.systemAddress, await newAddress())]);
        const signed = { ...submitted, signatures: { [feePayer]: new Uint8Array(64).fill(7) } } as typeof submitted;

        const [transaction] = await signer.modifyAndSignTransactions([signed]);

        expect(transaction!.signatures).toEqual({ [feePayer]: null });
    });

    it.each(['legacy', 0] as const)('rejects a %s transaction', async version => {
        const signer = await vectorSigner(scheme);
        const feePayer = await newAddress();
        const message = pipe(
            createTransactionMessage({ version }),
            m => setTransactionMessageFeePayer(feePayer, m),
            m => setTransactionMessageLifetimeUsingBlockhash({ blockhash: BLOCKHASH, lastValidBlockHeight: 1n }, m),
            m => appendTransactionMessageInstructions([transfer(signer.systemAddress, feePayer)], m),
        );

        const error = await catchSignerError(() => signer.modifyAndSignTransactions([compileTransaction(message)]));

        expect(error.code).toBe(SignerErrorCode.SIGNING_FAILED);
        expect(error.message).toMatch(/V1 transactions only/);
    });

    it('rejects a message that does not decode', async () => {
        const signer = await vectorSigner(scheme);
        const { signatures } = v1Transaction(await newAddress(), [transfer(signer.systemAddress, await newAddress())]);

        const error = await catchSignerError(() =>
            signer.modifyAndSignTransactions([{ messageBytes: Uint8Array.of(0x81, 1) as never, signatures }]),
        );

        expect(error.code).toBe(SignerErrorCode.SIGNING_FAILED);
    });

    it('rejects the vector account as fee payer', async () => {
        const signer = await vectorSigner(scheme);
        const error = await rejection(signer, [transfer(signer.address, await newAddress())], signer.address);
        expect(error.code).toBe(SignerErrorCode.SIGNING_FAILED);
        expect(error.message).toMatch(/fee payer/);
    });

    it('rejects the system PDA as fee payer', async () => {
        const signer = await vectorSigner(scheme);
        const error = await rejection(
            signer,
            [transfer(signer.systemAddress, await newAddress())],
            signer.systemAddress,
        );
        expect(error.code).toBe(SignerErrorCode.SIGNING_FAILED);
        expect(error.message).toMatch(/fee payer/);
    });

    it('rejects a transaction that already calls the Vector program', async () => {
        const signer = await vectorSigner(scheme);
        const instruction = {
            ...transfer(signer.systemAddress, await newAddress()),
            programAddress: VECTOR_PROGRAM_ADDRESS,
        };
        const error = await rejection(signer, [instruction]);
        expect(error.code).toBe(SignerErrorCode.SIGNING_FAILED);
        expect(error.message).toMatch(/already contains a Vector instruction/);
    });

    it('rejects a transaction neither address signs', async () => {
        const signer = await vectorSigner(scheme);
        const feePayer = await newAddress();
        const error = await rejection(signer, [transfer(feePayer, signer.systemAddress)], feePayer);
        expect(error.code).toBe(SignerErrorCode.SIGNING_FAILED);
        expect(error.message).toMatch(/neither the Vector account nor its system PDA/);
    });

    it('rejects a rewritten transaction over the V1 size limit', async () => {
        const signer = await vectorSigner(scheme);
        const padded = { ...transfer(signer.systemAddress, await newAddress()), data: new Uint8Array(3_500) };
        const error = await rejection(signer, [padded]);
        expect(error.code).toBe(SignerErrorCode.SIGNING_FAILED);
        expect(error.message).toMatch(/over the 4096 of a V1 transaction/);
    });

    it('returns the nonce source error as is', async () => {
        const failure = new Error('nonce source unavailable');
        const signer = await vectorSigner(scheme, { nonceSource: () => Promise.reject(failure) });

        await expect(systemTransfer(signer)).rejects.toBe(failure);
    });

    it.each([
        ['a short nonce', { nonce: new Uint8Array(31), slot: 1n }],
        ['a nonce that is not bytes', { nonce: Array.from({ length: 32 }, () => 0), slot: 1n }],
        ['a slot that is not a bigint', { nonce: new Uint8Array(32), slot: 1 }],
        ['a negative slot', { nonce: new Uint8Array(32), slot: -1n }],
        ['nothing', undefined],
    ])('rejects a nonce source that returns %s', async (_, state) => {
        const signer = await vectorSigner(scheme, { nonceSource: () => Promise.resolve(state as never) });
        const error = await rejection(signer, [transfer(signer.systemAddress, await newAddress())]);
        expect(error.code).toBe(SignerErrorCode.SIGNING_FAILED);
        expect(error.message).toMatch(/nonce source returned an invalid state/);
    });

    it('rejects a signature from another key', async () => {
        const signer = await createVectorSigner({
            nonceSource: stubNonceSource(),
            signer: mismatchedSigner(pqc(scheme), pqc(scheme, 1)),
        });
        const error = await rejection(signer, [transfer(signer.systemAddress, await newAddress())]);
        expect(error.code).toBe(SignerErrorCode.SIGNING_FAILED);
        expect(error.message).toMatch(/does not verify against the PQC public key/);
    });

    it('rejects a signature of another scheme', async () => {
        const other = SCHEMES.find(candidate => candidate !== scheme)!;
        const signer = await createVectorSigner({
            nonceSource: stubNonceSource(),
            signer: mismatchedSigner(pqc(scheme), pqc(other)),
        });
        const error = await rejection(signer, [transfer(signer.systemAddress, await newAddress())]);
        expect(error.code).toBe(SignerErrorCode.SIGNING_FAILED);
        expect(error.message).toMatch(/signature of another scheme/);
    });

    it('rejects more than one transaction at a time', async () => {
        const nonceSource = stubNonceSource();
        const signer = await vectorSigner(scheme, { nonceSource });
        const transaction = v1Transaction(await newAddress(), [transfer(signer.systemAddress, await newAddress())]);

        const error = await catchSignerError(() => signer.modifyAndSignTransactions([transaction, transaction]));

        expect(error.code).toBe(SignerErrorCode.SIGNING_FAILED);
        expect(error.message).toMatch(/one transaction at a time/);
        expect(nonceSource.calls).toEqual([]);
        expect(await signer.modifyAndSignTransactions([])).toEqual([]);
    });

    it('stops on an aborted signal and hands the signal to the nonce source', async () => {
        const signer = await vectorSigner(scheme);
        const transaction = v1Transaction(await newAddress(), [transfer(signer.systemAddress, await newAddress())]);
        const aborted = AbortSignal.abort(new Error('stop'));
        await expect(signer.modifyAndSignTransactions([transaction], { abortSignal: aborted })).rejects.toThrow('stop');

        const controller = new AbortController();
        let received: AbortSignal | undefined;
        const abortingSource: VectorNonceSource = (_, config) => {
            received = config?.abortSignal;
            controller.abort(new Error('stop after the nonce'));
            return Promise.resolve(STATE);
        };
        const abortingSigner = await vectorSigner(scheme, { nonceSource: abortingSource });
        await expect(
            abortingSigner.modifyAndSignTransactions([transaction], { abortSignal: controller.signal }),
        ).rejects.toThrow('stop after the nonce');
        expect(received).toBe(controller.signal);
    });

    it('exposes the system PDA as a signer that shares the rewrite', async () => {
        const nonceSource = stubNonceSource();
        const signer = await vectorSigner(scheme, { nonceSource });

        expect(signer.systemSigner.address).toBe(signer.systemAddress);
        expect(signer.systemAddress).not.toBe(signer.address);
        expect(signer.systemSigner.modifyAndSignTransactions).toBe(signer.modifyAndSignTransactions);

        const [once] = await signer.modifyAndSignTransactions([
            v1Transaction(await newAddress(), [transfer(signer.systemAddress, await newAddress())]),
        ]);
        const [twice] = await signer.systemSigner.modifyAndSignTransactions([once!]);
        expect(twice).toBe(once);
        expect(nonceSource.calls).toEqual([signer.address]);
    });

    it('rejects a copy of a transaction it rewrote', async () => {
        const signer = await vectorSigner(scheme);
        const once = await systemTransfer(signer);

        const error = await catchSignerError(() => signer.modifyAndSignTransactions([{ ...once }]));

        expect(error.message).toMatch(/already contains a Vector instruction/);
    });

    it('signs through Kit with the system PDA signer as a transfer source', async () => {
        const identity = pqc(scheme).pqcPublicKey();
        const nonceSource = stubNonceSource();
        const signer = await vectorSigner(scheme, { nonceSource });
        const feePayer = await generateKeyPairSigner();
        const message = pipe(
            createTransactionMessage({ version: 1 }),
            m => setTransactionMessageConfig(V1_CONFIG, m),
            m => setTransactionMessageFeePayerSigner(feePayer, m),
            m => setTransactionMessageLifetimeUsingBlockhash({ blockhash: BLOCKHASH, lastValidBlockHeight: 100n }, m),
            m =>
                appendTransactionMessageInstructions(
                    [
                        getTransferSolInstruction({
                            amount: lamports(1_000n),
                            destination: feePayer.address,
                            source: signer.systemSigner,
                        }),
                        {
                            accounts: [
                                { address: signer.address, role: AccountRole.READONLY_SIGNER, signer },
                                { address: feePayer.address, role: AccountRole.WRITABLE },
                            ],
                            data: Uint8Array.of(7),
                            programAddress: SYSTEM_PROGRAM,
                        },
                    ],
                    m,
                ),
        );

        const transaction = await signTransactionMessageWithSigners(message);

        assertIsFullySignedTransaction(transaction);
        expect(Object.keys(transaction.signatures)).toEqual([feePayer.address]);
        expect(
            await verifySignature(
                feePayer.keyPair.publicKey,
                transaction.signatures[feePayer.address]!,
                transaction.messageBytes,
            ),
        ).toBe(true);
        expect(nonceSource.calls).toEqual([signer.address]);

        const decoded = decodeMessage(transaction);
        const [verify, , passthrough] = decoded.instructions;
        expect(decoded.instructions).toHaveLength(3);
        expect(passthrough!.data.subarray(0, 5)).toEqual(Uint8Array.of(PASSTHROUGH_DISCRIMINATOR, 2, 0, 1, 2));
        expect(NOBLE[scheme].verify(verify!.data, signedMessage(digestOf(verify!)), identity.bytes)).toBe(true);
    });

    it('is a modifying signer only', async () => {
        const signer = await vectorSigner(scheme);

        for (const candidate of [signer, signer.systemSigner]) {
            expect(isSolanaModifyingSigner(candidate)).toBe(true);
            expect(isSolanaTransactionSigner(candidate)).toBe(false);
            expect(isSolanaSendingSigner(candidate)).toBe(false);
            expect(isSolanaMessageSigner(candidate)).toBe(false);
            expect(Object.isFrozen(candidate)).toBe(true);
        }
    });

    it('is available without asking the nonce source', async () => {
        const nonceSource = stubNonceSource();
        const signer = await vectorSigner(scheme, { nonceSource });

        expect(await signer.isAvailable()).toBe(true);
        expect(await signer.systemSigner.isAvailable()).toBe(true);
        expect(nonceSource.calls).toEqual([]);
    });
});

describe('VectorSigner with a malformed V1 message', () => {
    type Compiled = V1CompiledTransactionMessage & { lifetimeToken: string };

    it.each<[string, (compiled: Compiled) => Partial<Compiled>]>([
        [
            'repeats an account address',
            ({ staticAccounts }) => ({ staticAccounts: [...staticAccounts.slice(0, -1), staticAccounts[0]!] }),
        ],
        [
            'has a read-only fee payer',
            ({ header }) => ({ header: { ...header, numReadonlySignerAccounts: header.numSignerAccounts } }),
        ],
        [
            'claims more signers than it has addresses',
            ({ header, staticAccounts }) => ({ header: { ...header, numSignerAccounts: staticAccounts.length + 1 } }),
        ],
        [
            'invokes the fee payer as a program',
            ({ instructionHeaders }) => ({
                instructionHeaders: instructionHeaders.map(header => ({ ...header, programAccountIndex: 0 })),
            }),
        ],
        [
            'invokes a program that is not one of its addresses',
            ({ instructionHeaders }) => ({
                instructionHeaders: instructionHeaders.map(header => ({ ...header, programAccountIndex: 60 })),
            }),
        ],
        [
            'points an instruction at an account that is not one of its addresses',
            ({ instructionPayloads }) => ({
                instructionPayloads: instructionPayloads.map(payload => ({
                    ...payload,
                    instructionAccountIndices: [1, 60],
                })),
            }),
        ],
        [
            'asks for a heap size that is not a multiple of 1024',
            ({ configMask, configValues }) => ({
                configMask: configMask | TRANSACTION_CONFIG_HEAP_SIZE_BIT_MASK,
                configValues: [...configValues, { kind: 'u32', value: 40_000 }],
            }),
        ],
    ])('rejects a message that %s', async (_, tamper) => {
        const nonceSource = stubNonceSource();
        const signer = await vectorSigner('Falcon512', { nonceSource });
        const { messageBytes, signatures } = v1Transaction(await newAddress(), [
            transfer(signer.systemAddress, await newAddress()),
        ]);
        const compiled = getCompiledTransactionMessageDecoder().decode(messageBytes) as Compiled;
        const tampered = getCompiledTransactionMessageEncoder().encode({ ...compiled, ...tamper(compiled) });

        const error = await catchSignerError(() =>
            signer.modifyAndSignTransactions([{ messageBytes: tampered as typeof messageBytes, signatures }]),
        );

        expect(error.code).toBe(SignerErrorCode.SIGNING_FAILED);
        expect(error.message).toMatch(/the V1 message is invalid/);
        expect(nonceSource.calls).toEqual([]);
    });
});

describe('createVectorSigner', () => {
    it('keeps the expiry it was created with', async () => {
        const expiry = { validForSlots: 25n };
        const signer = await vectorSigner('Falcon512', { expiry });
        expiry.validForSlots = 50n;

        const [, advance] = decodeMessage(await systemTransfer(signer)).instructions;

        expect(validUntilOf(advance!)).toBe(STATE.slot + 25n);
    });

    it.each([
        ['a number', { validForSlots: 150 }],
        ['a negative count', { validForSlots: -1n }],
        ['more than a u64', { validForSlots: NEVER_EXPIRES + 1n }],
        ['an unknown word', 'forever'],
    ])('rejects an expiry of %s', async (_, expiry) => {
        const error = await catchSignerError(() =>
            createVectorSigner({ expiry: expiry as never, nonceSource: stubNonceSource(), signer: pqc('MlDsa44') }),
        );
        expect(error.code).toBe(SignerErrorCode.CONFIG_ERROR);
    });

    it.each([
        ['an unknown scheme', { bytes: new Uint8Array(1312), scheme: 'Ed25519' }],
        ['an inherited scheme name', { bytes: new Uint8Array(1312), scheme: 'toString' }],
        ['a key of the wrong length', { bytes: new Uint8Array(897), scheme: 'MlDsa44' }],
        ['a key that is not bytes', { bytes: Array.from({ length: 1312 }, () => 0), scheme: 'MlDsa44' }],
    ])('rejects %s', async (_, publicKey) => {
        const signer: PqcSigner = { ...pqc('MlDsa44'), pqcPublicKey: () => publicKey as unknown as PqcPublicKey };
        const error = await catchSignerError(() => createVectorSigner({ nonceSource: stubNonceSource(), signer }));
        expect(error.code).toBe(SignerErrorCode.INVALID_PUBLIC_KEY);
    });
});
