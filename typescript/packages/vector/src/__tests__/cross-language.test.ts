import { createMemoryPqcSignerFromBytes } from '@solana/keychain-pqc';
import { getTransactionDecoder } from '@solana/kit';
import { describe, expect, it } from 'vitest';

import { createVectorSigner, VECTOR_PROGRAM_ADDRESS } from '../index.js';
import { signedMessage } from '../program.js';
import {
    ADVANCE_SIGNATURE_OFFSET,
    decodeMessage,
    loadRustVectors,
    NOBLE,
    SCHEMES,
    signatureOf,
    SIGNATURE_LEN,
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

        const [expectedAdvance, expectedPassthrough] = expected.instructions;
        const [advance, passthrough] = actual.instructions;
        expect(actual.instructions).toHaveLength(2);
        expect(actual).toMatchObject({
            config: expected.config,
            feePayer: rust.feePayer,
            lifetimeToken: expected.lifetimeToken,
            signerCount: expected.signerCount,
            version: 1,
        });
        expect(passthrough).toEqual(expectedPassthrough);
        expect(advance!.programAddress).toBe(VECTOR_PROGRAM_ADDRESS);
        expect(advance!.accounts).toEqual(expectedAdvance!.accounts);
        expect(advance!.data).toHaveLength(ADVANCE_SIGNATURE_OFFSET + SIGNATURE_LEN[scheme]);
        expect(advance!.data.subarray(0, ADVANCE_SIGNATURE_OFFSET)).toEqual(
            expectedAdvance!.data.subarray(0, ADVANCE_SIGNATURE_OFFSET),
        );
        expect(validUntilOf(advance!)).toBe(vector.validUntil);
    });

    it('signs the digest Rust signed', async () => {
        const [rustAdvance] = decodeMessage(getTransactionDecoder().decode(vector.rewritten)).instructions;
        const [advance] = decodeMessage(await rewrite()).instructions;
        const signed = signedMessage(vector.digest);

        expect(NOBLE[scheme].verify(signatureOf(rustAdvance!), signed, vector.publicKey)).toBe(true);
        expect(NOBLE[scheme].verify(signatureOf(advance!), signed, vector.publicKey)).toBe(true);
    });
});
