import { KMSClient, SignCommand } from '@aws-sdk/client-kms';
import { shake256 } from '@noble/hashes/sha3.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { DEFAULT_FETCH_TIMEOUT_MS, SignerErrorCode, throwSignerError } from '@solana/keychain-core';

import { assertMlDsa44PublicKey, MLDSA44_SIGNATURE_LEN, type PqcSigner } from './types.js';

const MAX_RAW_MESSAGE_LEN = 4096;

type AwsError = { $metadata?: { httpStatusCode?: number } };

export type AwsKmsPqcSignerConfig = {
    credentials?: { accessKeyId: string; secretAccessKey: string; sessionToken?: string };
    keyId: string;
    /** The key's 1,312-byte ML-DSA-44 public key. It is pinned: construction makes no network call. */
    publicKey: Uint8Array;
    region?: string;
};

/** FIPS 204 §6.2 mu with an empty context: the `0x00 0x00` is the pure-signing domain byte and context length. */
function externalMu(publicKey: Uint8Array, message: Uint8Array): Uint8Array {
    const tr = shake256(publicKey, { dkLen: 64 });
    return shake256.create({ dkLen: 64 }).update(tr).update(new Uint8Array([0, 0])).update(message).digest();
}

/**
 * Create an ML-DSA-44 {@link PqcSigner} backed by an AWS KMS `ML_DSA_44` key.
 *
 * A message of up to 4,096 bytes is sent as `RAW`; a longer one as `EXTERNAL_MU`, with mu
 * computed locally. Every signature is verified over the full message before it is returned.
 *
 * Experimental and unaudited: for testing only.
 *
 * @throws {SignerError} `SIGNER_CONFIG_ERROR` when `keyId` is missing, and
 * `SIGNER_INVALID_PUBLIC_KEY` when `publicKey` is not 1,312 bytes.
 */
export function createAwsKmsPqcSigner(config: AwsKmsPqcSignerConfig): PqcSigner<'MlDsa44'> {
    const { credentials, keyId, region } = config;
    if (!keyId) {
        throwSignerError(SignerErrorCode.CONFIG_ERROR, { message: 'Missing required keyId field' });
    }
    const publicKey = assertMlDsa44PublicKey(config.publicKey);
    const client = new KMSClient({ credentials, region });

    return Object.freeze({
        pqcPublicKey: () => ({ bytes: publicKey.slice(), scheme: 'MlDsa44' as const }),
        signPqc: async (message: Uint8Array) => {
            const raw = message.length <= MAX_RAW_MESSAGE_LEN;
            const command = new SignCommand({
                KeyId: keyId,
                Message: raw ? message : externalMu(publicKey, message),
                MessageType: raw ? 'RAW' : 'EXTERNAL_MU',
                SigningAlgorithm: 'ML_DSA_SHAKE_256',
            });
            const response = await client
                .send(command, { abortSignal: AbortSignal.timeout(DEFAULT_FETCH_TIMEOUT_MS) })
                .catch((error: unknown) =>
                    throwSignerError(SignerErrorCode.REMOTE_API_ERROR, {
                        cause: error,
                        message: 'AWS KMS Sign operation failed',
                        status: (error as AwsError | null)?.$metadata?.httpStatusCode,
                    }),
                );
            if (!response.Signature) {
                throwSignerError(SignerErrorCode.REMOTE_API_ERROR, { message: 'No signature in AWS KMS response' });
            }
            const bytes = new Uint8Array(response.Signature);
            if (bytes.length !== MLDSA44_SIGNATURE_LEN) {
                throwSignerError(SignerErrorCode.SIGNING_FAILED, {
                    message: `Invalid signature length: expected ${MLDSA44_SIGNATURE_LEN} bytes, got ${bytes.length}`,
                });
            }
            if (!ml_dsa44.verify(bytes, message, publicKey)) {
                throwSignerError(SignerErrorCode.SIGNING_FAILED, {
                    message: 'AWS KMS ML-DSA-44 signature does not verify under the pinned public key',
                });
            }
            return { bytes, scheme: 'MlDsa44' as const };
        },
    });
}
