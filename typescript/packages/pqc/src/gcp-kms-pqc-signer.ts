import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { getBase64Decoder, getBase64Encoder } from '@solana/codecs-strings';
import { fetchSignerJson, SignerErrorCode, throwSignerError } from '@solana/keychain-core';
import { GoogleAuth } from 'google-auth-library';

import { assertMlDsa44PublicKey, MLDSA44_SIGNATURE_LEN, type PqcSigner } from './types.js';

const CLOUD_KMS_BASE_URL = 'https://cloudkms.googleapis.com/v1';
const CLOUD_KMS_SCOPE = 'https://www.googleapis.com/auth/cloud-platform';
const GCP_KMS_KEY_NAME_PATTERN =
    /^projects\/[A-Za-z0-9._-]+\/locations\/[A-Za-z0-9._-]+\/keyRings\/[A-Za-z0-9._-]+\/cryptoKeys\/[A-Za-z0-9._-]+\/cryptoKeyVersions\/[A-Za-z0-9._-]+$/;
const MAX_MESSAGE_LEN = 65_536;

let base64Encoder: ReturnType<typeof getBase64Encoder> | undefined;
let base64Decoder: ReturnType<typeof getBase64Decoder> | undefined;

type AsymmetricSignResponse = { signature?: string };

type PublicKeyResponse = { algorithm?: string; publicKey?: { data?: string } };

export type GcpKmsPqcSignerConfig = Readonly<{
    /** `projects/…/locations/…/keyRings/…/cryptoKeys/…/cryptoKeyVersions/…` of a `PQ_SIGN_ML_DSA_44` key. */
    keyName: string;
    /** The key version's 1,312-byte public key. When given, GetPublicKey is skipped. */
    publicKey?: Uint8Array;
}>;

function bytesFromBase64(value: string): Uint8Array {
    base64Encoder ||= getBase64Encoder();
    return new Uint8Array(base64Encoder.encode(value));
}

/**
 * Create an ML-DSA-44 {@link PqcSigner} whose key is held in GCP Cloud KMS.
 *
 * Experimental and unaudited: for testing only.
 *
 * @throws {SignerError} `SIGNER_CONFIG_ERROR` for a malformed `keyName`, and
 * `SIGNER_INVALID_PUBLIC_KEY` when the key is not a 1,312-byte ML-DSA-44 key.
 */
export async function createGcpKmsPqcSigner(config: GcpKmsPqcSignerConfig): Promise<PqcSigner<'MlDsa44'>> {
    if (!config.keyName) {
        throwSignerError(SignerErrorCode.CONFIG_ERROR, { message: 'Missing required keyName field' });
    }
    const keyName = config.keyName.replace(/^\/+/, '');
    if (
        !GCP_KMS_KEY_NAME_PATTERN.test(keyName) ||
        keyName.split('/').some(segment => segment === '.' || segment === '..')
    ) {
        throwSignerError(SignerErrorCode.CONFIG_ERROR, { message: 'Invalid GCP KMS keyName format' });
    }
    const resourceUrl = `${CLOUD_KMS_BASE_URL}/${keyName}`;
    const auth = new GoogleAuth({ scopes: [CLOUD_KMS_SCOPE] });

    const request = async <TResponse>(url: string, body?: string): Promise<TResponse> => {
        const headers = new Headers(body ? { 'content-type': 'application/json' } : undefined);
        const authHeaders = await auth
            .getRequestHeaders(url)
            .catch((error: unknown) =>
                throwSignerError(SignerErrorCode.REMOTE_API_ERROR, {
                    cause: error,
                    message: 'GCP KMS authentication failed',
                }),
            );
        authHeaders.forEach((value, key) => headers.set(key, value));
        return await fetchSignerJson<TResponse>({
            init: { body, headers, method: body ? 'POST' : 'GET' },
            providerName: 'GCP KMS',
            url,
        });
    };

    const fetchPublicKey = async (): Promise<Uint8Array> => {
        const response = await request<PublicKeyResponse | null>(`${resourceUrl}/publicKey?publicKeyFormat=NIST_PQC`);
        if (response?.algorithm !== 'PQ_SIGN_ML_DSA_44' || !response.publicKey?.data) {
            throwSignerError(SignerErrorCode.INVALID_PUBLIC_KEY, {
                message: 'GCP KMS key is not a PQ_SIGN_ML_DSA_44 key with a public key',
            });
        }
        try {
            return bytesFromBase64(response.publicKey.data);
        } catch {
            return throwSignerError(SignerErrorCode.INVALID_PUBLIC_KEY, {
                message: 'GCP KMS public key is not valid base64',
            });
        }
    };

    const publicKey = assertMlDsa44PublicKey(config.publicKey ?? (await fetchPublicKey()));

    return Object.freeze<PqcSigner<'MlDsa44'>>({
        pqcPublicKey: () => ({ bytes: publicKey.slice(), scheme: 'MlDsa44' }),
        signPqc: async (message: Uint8Array) => {
            if (message.length > MAX_MESSAGE_LEN) {
                throwSignerError(SignerErrorCode.SIGNING_FAILED, {
                    message: `GCP KMS message must be at most ${MAX_MESSAGE_LEN} bytes, got ${message.length}`,
                });
            }
            try {
                base64Decoder ||= getBase64Decoder();
                const { signature } = await request<AsymmetricSignResponse>(
                    `${resourceUrl}:asymmetricSign`,
                    JSON.stringify({ data: base64Decoder.decode(message) }),
                );
                if (!signature) {
                    throwSignerError(SignerErrorCode.REMOTE_API_ERROR, { message: 'No signature in GCP KMS response' });
                }
                const bytes = bytesFromBase64(signature);
                if (bytes.length !== MLDSA44_SIGNATURE_LEN) {
                    throwSignerError(SignerErrorCode.SIGNING_FAILED, {
                        message: `Invalid signature length: expected ${MLDSA44_SIGNATURE_LEN} bytes, got ${bytes.length}`,
                    });
                }
                if (!ml_dsa44.verify(bytes, message, publicKey)) {
                    throwSignerError(SignerErrorCode.SIGNING_FAILED, {
                        message: 'GCP KMS ML-DSA-44 signature did not verify',
                    });
                }
                return { bytes, scheme: 'MlDsa44' };
            } catch (error: unknown) {
                if (error instanceof Error && error.name === 'SignerError') {
                    throw error;
                }
                return throwSignerError(SignerErrorCode.SIGNING_FAILED, {
                    cause: error,
                    message: 'GCP KMS Sign operation failed',
                });
            }
        },
    });
}
