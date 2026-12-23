import { createMemoryPqcSignerFromBytes } from '@solana/keychain-pqc';
import { getTransactionDecoder } from '@solana/kit';
import { describe, expect, it } from 'vitest';

import { createVectorSigner } from '../index.js';
import {
    decodeMessage,
    digestOf,
    loadRustVectors,
    NOBLE,
    SCHEMES,
    signedMessage,
    VECTOR_PROGRAM_ADDRESS,
    VERIFIER,
    validUntilOf,
} from './fixtures.js';

const rust = loadRustVectors();

describe.each(SCHEMES)('rust.json %s', scheme => {
    const vector = rust.schemes[scheme];
    const pqc = createMemoryPqcSignerFromBytes(scheme, vector.secretKey);
    const createSigner = () => createVectorSigner({ nonceSource: () => Promise.resolve(rust.state), signer: pqc });
    const rewrite = async () => {
        const signer = await createSigner();
        const [transaction] = await signer.modifyAndSignTransactions([
            getTransactionDecoder().decode(vector.submitted),
        ]);
        return transaction!;
    };

    it('derives the Rust vector account and system PDA', async () => {
        const signer = await createSigner();

        expect(pqc.pqcPublicKey().bytes).toEqual(vector.publicKey);
        expect(signer.address).toBe(vector.vector);
        expect(signer.systemAddress).toBe(vector.system);
    });

    it('rewrites the submitted transaction into the instructions Rust produced', async () => {
        const expected = decodeMessage(getTransactionDecoder().decode(vector.rewritten));
        const actual = decodeMessage(await rewrite());

        const [expectedVerify, expectedAdvance, expectedPassthrough] = expected.instructions;
        const [verify, advance, passthrough] = actual.instructions;
        expect(actual.instructions).toHaveLength(3);
        expect(actual).toMatchObject({
            config: expected.config,
            feePayer: rust.feePayer,
            lifetimeToken: expected.lifetimeToken,
            signerCount: expected.signerCount,
            version: 1,
        });
        expect(verify!.programAddress).toBe(VERIFIER[scheme]);
        expect(verify!.accounts).toEqual(expectedVerify!.accounts);
        expect(verify!.data).toHaveLength(expectedVerify!.data.length);
        expect(advance).toEqual(expectedAdvance);
        expect(advance!.programAddress).toBe(VECTOR_PROGRAM_ADDRESS);
        expect(passthrough).toEqual(expectedPassthrough);
        expect(validUntilOf(advance!)).toBe(vector.validUntil);
    });

    it('signs the digest Rust signed', async () => {
        const [rustVerify] = decodeMessage(getTransactionDecoder().decode(vector.rewritten)).instructions;
        const [verify] = decodeMessage(await rewrite()).instructions;
        const signed = signedMessage(vector.digest);

        expect(digestOf(rustVerify!)).toEqual(vector.digest);
        expect(digestOf(verify!)).toEqual(vector.digest);
        expect(NOBLE[scheme].verify(rustVerify!.data, signed, vector.publicKey)).toBe(true);
        expect(NOBLE[scheme].verify(verify!.data, signed, vector.publicKey)).toBe(true);
    });
});
