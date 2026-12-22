import { DescribeKeyCommand, GetPublicKeyCommand, KMSClient, SignCommand } from '@aws-sdk/client-kms';
import { shake256 } from '@noble/hashes/sha3.js';
import {
    DEFAULT_FETCH_TIMEOUT_MS,
    normalizeMessageBytes,
    SignerErrorCode,
    throwSignerError,
} from '@solana/keychain-core';

import { assertMlDsa44PublicKey, bytesEqual, mlDsa44Signature, type PqcSigner } from './types.js';

const MAX_RAW_MESSAGE_LEN = 4096;

/** DER SubjectPublicKeyInfo header for an ML-DSA-44 key (RFC 9881). */
const MLDSA44_SPKI_PREFIX = new Uint8Array([
    0x30, 0x82, 0x05, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11, 0x03, 0x82,
    0x05, 0x21, 0x00,
]);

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
    return shake256
        .create({ dkLen: 64 })
        .update(tr)
        .update(new Uint8Array([0, 0]))
        .update(message)
        .digest();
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
export function createAwsKmsPqcSigner(
    config: AwsKmsPqcSignerConfig,
): PqcSigner<'MlDsa44'> & { isAvailable(): Promise<boolean> } {
    const { credentials, keyId, region } = config;
    if (!keyId) {
        throwSignerError(SignerErrorCode.CONFIG_ERROR, { message: 'Missing required keyId field' });
    }
    const publicKey = assertMlDsa44PublicKey(config.publicKey);
    const expectedSpki = new Uint8Array([...MLDSA44_SPKI_PREFIX, ...publicKey]);
    const client = new KMSClient({ credentials, region });

    return Object.freeze({
        isAvailable: async () => {
            try {
                const abortSignal = AbortSignal.timeout(DEFAULT_FETCH_TIMEOUT_MS);
                const { KeyMetadata } = await client.send(new DescribeKeyCommand({ KeyId: keyId }), { abortSignal });
                if (
                    KeyMetadata?.KeySpec !== 'ML_DSA_44' ||
                    KeyMetadata.KeyUsage !== 'SIGN_VERIFY' ||
                    KeyMetadata.KeyState !== 'Enabled'
                ) {
                    return false;
                }
                const { PublicKey } = await client.send(new GetPublicKeyCommand({ KeyId: keyId }), { abortSignal });
                return PublicKey !== undefined && bytesEqual(new Uint8Array(PublicKey), expectedSpki);
            } catch {
                return false;
            }
        },
        pqcPublicKey: () => ({ bytes: publicKey.slice(), scheme: 'MlDsa44' as const }),
        signPqc: async (givenMessage: Uint8Array) => {
            const message = normalizeMessageBytes(givenMessage);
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
            return mlDsa44Signature('AWS KMS', new Uint8Array(response.Signature), message, publicKey);
        },
    });
}
