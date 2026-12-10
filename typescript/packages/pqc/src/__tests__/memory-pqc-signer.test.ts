import { SignerError, SignerErrorCode } from '@solana/keychain-core';
import { describe, expect, it } from 'vitest';

import {
    createMemoryPqcSignerFromBytes,
    createMemoryPqcSignerFromSeed,
    FALCON512_PUBLIC_KEY_LEN,
    FALCON512_SECRET_KEY_LEN,
    FALCON512_SEED_LEN,
    FALCON512_SIGNATURE_LEN,
    generateMemoryPqcSigner,
    MLDSA44_PUBLIC_KEY_LEN,
    MLDSA44_SECRET_KEY_LEN,
    MLDSA44_SEED_LEN,
    MLDSA44_SIGNATURE_LEN,
    type PqcScheme,
    type PqcSigner,
} from '../index.js';
import { catchSignerError, malformedFalconKeys, NOBLE } from './fixtures.js';

type SchemeCase = {
    label: string;
    malformedSecretKeys: () => Record<string, Uint8Array>;
    publicKeyLen: number;
    scheme: PqcScheme;
    secretKeyLen: number;
    seedLen: number;
    signatureLen: number;
};

const CASES: SchemeCase[] = [
    {
        label: 'ML-DSA-44',
        malformedSecretKeys: () => {
            const { secretKey } = NOBLE.MlDsa44.keygen(new Uint8Array(MLDSA44_SEED_LEN).fill(42));
            const flippedAt = (index: number) => {
                const flipped = secretKey.slice();
                flipped[index]! ^= 1;
                return flipped;
            };
            return {
                allOnes: new Uint8Array(MLDSA44_SECRET_KEY_LEN).fill(0xff),
                flippedPublicKeyHash: flippedAt(70),
                flippedPublicSeed: flippedAt(0),
                flippedSecretVector: flippedAt(130),
                zeroed: new Uint8Array(MLDSA44_SECRET_KEY_LEN),
            };
        },
        publicKeyLen: MLDSA44_PUBLIC_KEY_LEN,
        scheme: 'MlDsa44',
        secretKeyLen: MLDSA44_SECRET_KEY_LEN,
        seedLen: MLDSA44_SEED_LEN,
        signatureLen: MLDSA44_SIGNATURE_LEN,
    },
    {
        label: 'Falcon-512',
        malformedSecretKeys: () =>
            malformedFalconKeys(NOBLE.Falcon512.keygen(new Uint8Array(FALCON512_SEED_LEN).fill(42)).secretKey),
        publicKeyLen: FALCON512_PUBLIC_KEY_LEN,
        scheme: 'Falcon512',
        secretKeyLen: FALCON512_SECRET_KEY_LEN,
        seedLen: FALCON512_SEED_LEN,
        signatureLen: FALCON512_SIGNATURE_LEN,
    },
];

const MESSAGE = new TextEncoder().encode('post-quantum conformance');

async function catchSignerErrorAsync(promise: Promise<unknown>): Promise<SignerError> {
    const error: unknown = await promise.then(
        () => undefined,
        (reason: unknown) => reason,
    );
    expect(error).toBeInstanceOf(SignerError);
    return error as SignerError;
}

describe.each(CASES)(
    '$label memory PQC signer',
    ({ label, malformedSecretKeys, scheme, seedLen, secretKeyLen, ...lengths }) => {
        const seed = new Uint8Array(seedLen).fill(42);
        const otherSeed = new Uint8Array(seedLen).fill(1);
        const verify = (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array) =>
            NOBLE[scheme].verify(signature, message, publicKey);

        it('tags the public key and signature with the scheme and uses the scheme lengths', async () => {
            const signer = createMemoryPqcSignerFromSeed(scheme, seed);
            const publicKey = signer.pqcPublicKey();
            const signature = await signer.signPqc(MESSAGE);

            expect(publicKey.scheme).toBe(scheme);
            expect(publicKey.bytes).toHaveLength(lengths.publicKeyLen);
            expect(signature.scheme).toBe(scheme);
            expect(signature.bytes).toHaveLength(lengths.signatureLen);

            const generated = generateMemoryPqcSigner(scheme);
            expect(generated.seed).toHaveLength(seedLen);
            expect(generated.secretKey).toHaveLength(secretKeyLen);
            expect(generated.signer.pqcPublicKey().scheme).toBe(scheme);
        });

        it('signs the message exactly as given', async () => {
            const signer = createMemoryPqcSignerFromSeed(scheme, seed);
            const publicKey = signer.pqcPublicKey().bytes;
            const { bytes: signature } = await signer.signPqc(MESSAGE);
            const framed = new Uint8Array([...new TextEncoder().encode('vector:'), ...MESSAGE]);

            expect(verify(signature, MESSAGE, publicKey)).toBe(true);
            expect(verify(signature, framed, publicKey)).toBe(false);
        });

        it('signs only the bytes of a subarray view', async () => {
            const signer = createMemoryPqcSignerFromSeed(scheme, seed);
            const buffer = new Uint8Array([0xaa, 0xbb, ...MESSAGE, 0xcc]);
            const view = buffer.subarray(2, 2 + MESSAGE.length);

            const { bytes: signature } = await signer.signPqc(view);

            expect(verify(signature, MESSAGE, signer.pqcPublicKey().bytes)).toBe(true);
            expect(verify(signature, buffer, signer.pqcPublicKey().bytes)).toBe(false);
        });

        it('fails verification for another message, an altered signature or another key', async () => {
            const signer = createMemoryPqcSignerFromSeed(scheme, seed);
            const publicKey = signer.pqcPublicKey().bytes;
            const { bytes: signature } = await signer.signPqc(MESSAGE);
            const altered = signature.slice();
            altered[altered.length >> 1]! ^= 1;
            const otherPublicKey = createMemoryPqcSignerFromSeed(scheme, otherSeed).pqcPublicKey().bytes;

            expect(verify(signature, new TextEncoder().encode('other message'), publicKey)).toBe(false);
            expect(verify(altered, MESSAGE, publicKey)).toBe(false);
            expect(verify(signature, MESSAGE, otherPublicKey)).toBe(false);
        });

        it('derives the key deterministically from the seed', () => {
            const publicKey = createMemoryPqcSignerFromSeed(scheme, seed).pqcPublicKey();

            expect(createMemoryPqcSignerFromSeed(scheme, seed).pqcPublicKey()).toEqual(publicKey);
            expect(createMemoryPqcSignerFromSeed(scheme, otherSeed).pqcPublicKey()).not.toEqual(publicKey);
        });

        it('generates a seed and a secret key that each rebuild the same signer', async () => {
            const generated = generateMemoryPqcSigner(scheme);
            const publicKey = generated.signer.pqcPublicKey();

            expect(createMemoryPqcSignerFromSeed(scheme, generated.seed).pqcPublicKey()).toEqual(publicKey);
            expect(createMemoryPqcSignerFromBytes(scheme, generated.seed).pqcPublicKey()).toEqual(publicKey);
            expect(createMemoryPqcSignerFromBytes(scheme, generated.secretKey).pqcPublicKey()).toEqual(publicKey);

            const { bytes: signature } = await generated.signer.signPqc(MESSAGE);
            expect(verify(signature, MESSAGE, publicKey.bytes)).toBe(true);

            const other = generateMemoryPqcSigner(scheme);
            expect(other.seed).not.toEqual(generated.seed);
            expect(other.signer.pqcPublicKey()).not.toEqual(publicKey);
        });

        it('accepts a seed or a full secret key from bytes, matching fromSeed', async () => {
            const publicKey = createMemoryPqcSignerFromSeed(scheme, seed).pqcPublicKey();
            const { secretKey } = NOBLE[scheme].keygen(seed);

            expect(createMemoryPqcSignerFromBytes(scheme, seed).pqcPublicKey()).toEqual(publicKey);
            const fromSecretKey = createMemoryPqcSignerFromBytes(scheme, secretKey);
            expect(fromSecretKey.pqcPublicKey()).toEqual(publicKey);

            const { bytes: signature } = await fromSecretKey.signPqc(MESSAGE);
            expect(verify(signature, MESSAGE, publicKey.bytes)).toBe(true);
        });

        it('rejects keys of the wrong length', () => {
            for (const length of [0, seedLen - 1, seedLen + 1, secretKeyLen - 1, secretKeyLen + 1]) {
                const error = catchSignerError(() => createMemoryPqcSignerFromBytes(scheme, new Uint8Array(length)));
                expect(error.code, `${length}`).toBe(SignerErrorCode.INVALID_PRIVATE_KEY);
                expect(error.message).toContain(`got ${length}`);
            }
            for (const length of [0, seedLen - 1, seedLen + 1, secretKeyLen]) {
                const error = catchSignerError(() => createMemoryPqcSignerFromSeed(scheme, new Uint8Array(length)));
                expect(error.code, `${length}`).toBe(SignerErrorCode.INVALID_PRIVATE_KEY);
            }
        });

        it('rejects key input that is not a Uint8Array', () => {
            const notBytes = Array.from(seed) as unknown as Uint8Array;
            for (const create of [createMemoryPqcSignerFromSeed, createMemoryPqcSignerFromBytes]) {
                expect(catchSignerError(() => create(scheme, notBytes)).code).toBe(SignerErrorCode.INVALID_PRIVATE_KEY);
            }
        });

        it('rejects a malformed full secret key with a redacted error', () => {
            for (const [name, key] of Object.entries(malformedSecretKeys())) {
                const error = catchSignerError(() => createMemoryPqcSignerFromBytes(scheme, key));
                expect(error.code, name).toBe(SignerErrorCode.INVALID_PRIVATE_KEY);
                expect(error.message).toBe(`Invalid ${label} secret key`);
                expect(error.context).toEqual({ message: `Invalid ${label} secret key` });
                expect('cause' in error).toBe(false);
            }
        });

        it('rejects an unsupported scheme', () => {
            const unsupported = 'Ed25519' as PqcScheme;
            const creates = [
                () => generateMemoryPqcSigner(unsupported),
                () => createMemoryPqcSignerFromSeed(unsupported, seed),
                () => createMemoryPqcSignerFromBytes(unsupported, seed),
            ];
            for (const create of creates) {
                expect(catchSignerError(create).code).toBe(SignerErrorCode.CONFIG_ERROR);
            }
        });

        it('rejects a message that is not a Uint8Array with a redacted error', async () => {
            const signer = createMemoryPqcSignerFromSeed(scheme, seed);
            for (const message of ['message', Array.from(MESSAGE), undefined]) {
                const error = await catchSignerErrorAsync(signer.signPqc(message as unknown as Uint8Array));
                expect(error.code).toBe(SignerErrorCode.SIGNING_FAILED);
                expect(error.message).toBe(`${label} signing failed`);
                expect('cause' in error).toBe(false);
            }
        });

        it('exposes no key material on the signer object', () => {
            const signer = createMemoryPqcSignerFromSeed(scheme, seed);

            expect(JSON.stringify(signer)).toBe('{}');
            expect(Reflect.ownKeys(signer).sort()).toEqual(['pqcPublicKey', 'signPqc']);
            expect(Object.isFrozen(signer)).toBe(true);
        });

        it('returns a fresh public key copy on every call', () => {
            const signer = createMemoryPqcSignerFromSeed(scheme, seed);
            const expected = signer.pqcPublicKey().bytes.slice();

            signer.pqcPublicKey().bytes.fill(0);

            expect(signer.pqcPublicKey().bytes).toEqual(expected);
        });

        it('is unaffected by later changes to the key bytes it was built from', async () => {
            const expected = createMemoryPqcSignerFromSeed(scheme, seed).pqcPublicKey();
            const { secretKey } = NOBLE[scheme].keygen(seed);
            const builds: [Uint8Array, (bytes: Uint8Array) => PqcSigner][] = [
                [seed, bytes => createMemoryPqcSignerFromSeed(scheme, bytes)],
                [seed, bytes => createMemoryPqcSignerFromBytes(scheme, bytes)],
                [secretKey, bytes => createMemoryPqcSignerFromBytes(scheme, bytes)],
            ];
            // A Node Buffer is covered separately: its `slice` returns a view, not a copy.
            const copies = [(bytes: Uint8Array) => bytes.slice(), (bytes: Uint8Array) => Buffer.from(bytes)];
            for (const [keyBytes, create] of builds) {
                for (const copy of copies) {
                    const callerBytes = copy(keyBytes);
                    const signer = create(callerBytes);
                    callerBytes.fill(0);

                    expect(signer.pqcPublicKey()).toEqual(expected);
                    const { bytes: signature } = await signer.signPqc(MESSAGE);
                    expect(verify(signature, MESSAGE, expected.bytes)).toBe(true);
                }
            }
        });

        it('keeps signing after the generated seed and secret key are wiped', async () => {
            const generated = generateMemoryPqcSigner(scheme);
            const publicKey = generated.signer.pqcPublicKey().bytes;

            generated.seed.fill(0);
            generated.secretKey.fill(0);

            const { bytes: signature } = await generated.signer.signPqc(MESSAGE);
            expect(verify(signature, MESSAGE, publicKey)).toBe(true);
        });
    },
);

describe('ML-DSA-44 secret key corrupted in a field the import check does not cover', () => {
    it('never returns a signature that does not verify', async () => {
        const { publicKey, secretKey } = NOBLE.MlDsa44.keygen(new Uint8Array(MLDSA44_SEED_LEN).fill(42));
        const lowBitsOffset = MLDSA44_SECRET_KEY_LEN - 4 * 416;
        secretKey[lowBitsOffset + 1000]! ^= 0x80;
        const signer = createMemoryPqcSignerFromBytes('MlDsa44', secretKey);
        expect(signer.pqcPublicKey().bytes).toEqual(publicKey);

        let failures = 0;
        for (let i = 0; i < 24; i++) {
            const message = new Uint8Array([i]);
            const result = await signer.signPqc(message).catch((error: unknown) => error);
            if (result instanceof SignerError) {
                expect(result.code).toBe(SignerErrorCode.SIGNING_FAILED);
                failures++;
            } else {
                expect(NOBLE.MlDsa44.verify((result as { bytes: Uint8Array }).bytes, message, publicKey)).toBe(true);
            }
        }
        expect(failures).toBeGreaterThan(0);
    });
});

describe('Falcon-512 signature and seed format', () => {
    const signer = createMemoryPqcSignerFromSeed('Falcon512', new Uint8Array(FALCON512_SEED_LEN).fill(42));

    it('emits padded signatures with header 0x39', async () => {
        for (let i = 0; i < 8; i++) {
            const { bytes } = await signer.signPqc(new Uint8Array([i]));
            expect(bytes[0]).toBe(0x39);
        }
    });

    it('rejects the 32-byte Rust seed as not portable', () => {
        const rustSeed = new Uint8Array(32).fill(42);
        for (const create of [createMemoryPqcSignerFromSeed, createMemoryPqcSignerFromBytes]) {
            const error = catchSignerError(() => create('Falcon512', rustSeed));
            expect(error.code).toBe(SignerErrorCode.INVALID_PRIVATE_KEY);
            expect(error.message).toMatch(/32-byte Falcon-512 seed of the Rust .* is not portable/);
        }
    });
});
