import { GetPublicKeyCommand, KMSClient } from '@aws-sdk/client-kms';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { beforeAll, describe, expect, it } from 'vitest';

import { createAwsKmsPqcSigner } from '../aws-kms-pqc-signer.js';

const keyId = process.env.AWS_KMS_PQC_KEY_ID;

describe.skipIf(!keyId)('AwsKmsPqcSigner Integration', () => {
    const region = process.env.AWS_KMS_PQC_REGION || process.env.AWS_KMS_REGION;
    let publicKey: Uint8Array;
    let signer: ReturnType<typeof createAwsKmsPqcSigner>;

    beforeAll(async () => {
        const { PublicKey } = await new KMSClient({ region }).send(new GetPublicKeyCommand({ KeyId: keyId }));
        publicKey = PublicKey!.slice(22);
        signer = createAwsKmsPqcSigner({ keyId: keyId!, publicKey, region });
    });

    it('is available', async () => {
        await expect(signer.isAvailable()).resolves.toBe(true);
    });

    it.each([32, 4096, 4097])('signs a %i-byte message that verifies under GetPublicKey', async length => {
        const message = new Uint8Array(length).fill(1);
        const signature = await signer.signPqc(message);
        expect(ml_dsa44.verify(signature.bytes, message, publicKey)).toBe(true);
        signature.bytes[0]! ^= 1;
        expect(ml_dsa44.verify(signature.bytes, message, publicKey)).toBe(false);
    });
});
