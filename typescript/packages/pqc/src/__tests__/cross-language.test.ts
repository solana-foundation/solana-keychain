import { SignerErrorCode } from '@solana/keychain-core';
import { describe, expect, it } from 'vitest';

import { createMemoryPqcSignerFromBytes, createMemoryPqcSignerFromSeed, type PqcScheme } from '../index.js';
import { catchSignerError, loadVectors, NOBLE, vectorFor } from './fixtures.js';

const SCHEMES: PqcScheme[] = ['MlDsa44', 'Falcon512'];

const go = loadVectors('go.json');
const rust = loadVectors('rust.json');
const typescript = loadVectors('typescript.json');

describe.each([
    ['go.json', go],
    ['rust.json', rust],
    ['typescript.json', typescript],
])('%s', (_, vectors) => {
    it('signs "vector:" || digest over a digest of 32 bytes of 7', () => {
        expect(vectors.digest).toEqual(new Uint8Array(32).fill(7));
        expect(vectors.message).toEqual(new Uint8Array([...new TextEncoder().encode('vector:'), ...vectors.digest]));
    });

    it.each(SCHEMES)('%s signature verifies with noble over the message only', scheme => {
        const { publicKey, signature } = vectorFor(vectors, scheme);
        const otherMessage = vectors.message.slice();
        otherMessage[otherMessage.length - 1]! ^= 1;

        expect(NOBLE[scheme].verify(signature, vectors.message, publicKey)).toBe(true);
        expect(NOBLE[scheme].verify(signature, vectors.digest, publicKey)).toBe(false);
        expect(NOBLE[scheme].verify(signature, otherMessage, publicKey)).toBe(false);
    });

    it.each(SCHEMES)('%s secret key imports to the listed public key and signs for it', async scheme => {
        const { publicKey, secretKey } = vectorFor(vectors, scheme);
        const signer = createMemoryPqcSignerFromBytes(scheme, secretKey);

        expect(signer.pqcPublicKey()).toEqual({ bytes: publicKey, scheme });
        const { bytes: signature } = await signer.signPqc(vectors.message);
        expect(NOBLE[scheme].verify(signature, vectors.message, publicKey)).toBe(true);
    });
});

describe('rust.json', () => {
    it('ML-DSA-44 seed derives the Rust public key and secret key', () => {
        const { publicKey, secretKey, seed } = rust.mlDsa44;

        expect(createMemoryPqcSignerFromSeed('MlDsa44', seed).pqcPublicKey().bytes).toEqual(publicKey);
        expect(createMemoryPqcSignerFromBytes('MlDsa44', seed).pqcPublicKey().bytes).toEqual(publicKey);
        expect(NOBLE.MlDsa44.keygen(seed).secretKey).toEqual(secretKey);
    });

    it('Falcon-512 32-byte seed is rejected as not portable', () => {
        expect(rust.falcon512.seed).toHaveLength(32);
        for (const create of [createMemoryPqcSignerFromSeed, createMemoryPqcSignerFromBytes]) {
            const error = catchSignerError(() => create('Falcon512', rust.falcon512.seed));
            expect(error.code).toBe(SignerErrorCode.INVALID_PRIVATE_KEY);
            expect(error.message).toMatch(/not portable/);
        }
    });
});

describe('go.json', () => {
    it('shares both seeds and both keys with Rust, but not the signatures', () => {
        for (const scheme of SCHEMES) {
            const goVector = vectorFor(go, scheme);
            const rustVector = vectorFor(rust, scheme);

            expect(goVector.seed).toEqual(rustVector.seed);
            expect(goVector.publicKey).toEqual(rustVector.publicKey);
            expect(goVector.secretKey).toEqual(rustVector.secretKey);
            expect(goVector.signature).not.toEqual(rustVector.signature);
        }
    });

    it('ML-DSA-44 seed derives the Go public key and secret key', () => {
        const { publicKey, secretKey, seed } = go.mlDsa44;

        expect(createMemoryPqcSignerFromSeed('MlDsa44', seed).pqcPublicKey().bytes).toEqual(publicKey);
        expect(NOBLE.MlDsa44.keygen(seed).secretKey).toEqual(secretKey);
    });

    it('Falcon-512 32-byte seed is rejected as not portable', () => {
        expect(go.falcon512.seed).toHaveLength(32);
        const error = catchSignerError(() => createMemoryPqcSignerFromSeed('Falcon512', go.falcon512.seed));
        expect(error.code).toBe(SignerErrorCode.INVALID_PRIVATE_KEY);
        expect(error.message).toMatch(/not portable/);
    });
});

describe('typescript.json', () => {
    it.each(SCHEMES)('%s seed still derives the frozen public key and secret key', scheme => {
        const { publicKey, secretKey, seed } = vectorFor(typescript, scheme);

        expect(createMemoryPqcSignerFromSeed(scheme, seed).pqcPublicKey().bytes).toEqual(publicKey);
        expect(NOBLE[scheme].keygen(seed).secretKey).toEqual(secretKey);
    });

    it('ML-DSA-44 seed matches the Rust seed and key, Falcon-512 seed does not', () => {
        expect(typescript.mlDsa44.seed).toEqual(rust.mlDsa44.seed);
        expect(typescript.mlDsa44.publicKey).toEqual(rust.mlDsa44.publicKey);
        expect(typescript.mlDsa44.secretKey).toEqual(rust.mlDsa44.secretKey);
        expect(typescript.falcon512.seed).toHaveLength(48);
        expect(typescript.falcon512.publicKey).not.toEqual(rust.falcon512.publicKey);
    });
});
