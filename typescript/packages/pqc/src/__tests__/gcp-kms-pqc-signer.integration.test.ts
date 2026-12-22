import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { SignerErrorCode } from '@solana/keychain-core';
import { beforeAll, describe, expect, it } from 'vitest';

import { createGcpKmsPqcSigner } from '../gcp-kms-pqc-signer.js';
import { catchSignerErrorAsync } from './fixtures.js';

const keyName = process.env.GCP_KMS_PQC_KEY_NAME;

describe.skipIf(!keyName)('GcpKmsPqcSigner Integration', () => {
    let signer: Awaited<ReturnType<typeof createGcpKmsPqcSigner>>;

    beforeAll(async () => {
        signer = await createGcpKmsPqcSigner({ keyName: keyName! });
    });

    it('is available', async () => {
        await expect(signer.isAvailable()).resolves.toBe(true);
    });

    it.each([32, 65_536])('signs a %i-byte message that verifies under GetPublicKey', async length => {
        const message = new Uint8Array(length).fill(1);
        const publicKey = signer.pqcPublicKey().bytes;
        const signature = await signer.signPqc(message);
        expect(ml_dsa44.verify(signature.bytes, message, publicKey)).toBe(true);
        signature.bytes[0]! ^= 1;
        expect(ml_dsa44.verify(signature.bytes, message, publicKey)).toBe(false);
    });

    it('refuses a 65,537-byte message', async () => {
        const error = await catchSignerErrorAsync(signer.signPqc(new Uint8Array(65_537)));
        expect(error.code).toBe(SignerErrorCode.SIGNING_FAILED);
    });
});
