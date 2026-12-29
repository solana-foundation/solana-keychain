import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { SignerErrorCode } from '@solana/keychain-core';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import { createGcpKmsPqcSigner, type GcpKmsPqcSignerConfig } from '../gcp-kms-pqc-signer.js';
import { MLDSA44_PUBLIC_KEY_LEN, MLDSA44_SEED_LEN, MLDSA44_SIGNATURE_LEN } from '../index.js';
import { catchSignerErrorAsync, loadVectors } from './fixtures.js';

const mockGetRequestHeaders = vi.fn();
const mockFetch = vi.fn();
const originalFetch = globalThis.fetch;

vi.mock('google-auth-library', () => {
    return {
        GoogleAuth: class {
            getRequestHeaders = mockGetRequestHeaders;
        },
    };
});

const KEY_NAME = 'projects/test-project/locations/us-east1/keyRings/test-ring/cryptoKeys/test-key/cryptoKeyVersions/1';
const PUBLIC_KEY_ENDPOINT = `https://cloudkms.googleapis.com/v1/${KEY_NAME}/publicKey?publicKeyFormat=NIST_PQC`;
const SIGN_ENDPOINT = `https://cloudkms.googleapis.com/v1/${KEY_NAME}:asymmetricSign`;
const { publicKey, secretKey } = ml_dsa44.keygen(new Uint8Array(MLDSA44_SEED_LEN).fill(7));
const OTHER_PUBLIC_KEY = ml_dsa44.keygen(new Uint8Array(MLDSA44_SEED_LEN).fill(42)).publicKey;
const MESSAGE = new TextEncoder().encode('vector:test');

function base64(bytes: Uint8Array): string {
    return Buffer.from(bytes).toString('base64');
}

function serve(body: unknown, status = 200): void {
    mockFetch.mockResolvedValueOnce(
        new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' }, status }),
    );
}

function servePublicKey(bytes: Uint8Array, algorithm = 'PQ_SIGN_ML_DSA_44'): void {
    serve({ algorithm, publicKey: { data: base64(bytes) } });
}

function fetchCall(index: number): [string, RequestInit] {
    return mockFetch.mock.calls[index] as [string, RequestInit];
}

describe('createGcpKmsPqcSigner', () => {
    beforeAll(() => {
        globalThis.fetch = mockFetch as unknown as typeof fetch;
    });

    beforeEach(() => {
        vi.clearAllMocks();
        mockGetRequestHeaders.mockResolvedValue(new Headers({ authorization: 'Bearer test-token' }));
    });

    afterAll(() => {
        globalThis.fetch = originalFetch;
    });

    it('fetches the ML-DSA-44 public key and returns a fresh copy of it', async () => {
        servePublicKey(publicKey);
        const signer = await createGcpKmsPqcSigner({ keyName: KEY_NAME });

        expect(mockFetch).toHaveBeenCalledTimes(1);
        const [url, init] = fetchCall(0);
        expect(url).toBe(PUBLIC_KEY_ENDPOINT);
        expect(init.method).toBe('GET');
        expect(new Headers(init.headers).get('authorization')).toBe('Bearer test-token');

        const returned = signer.pqcPublicKey();
        expect(returned).toEqual({ bytes: publicKey, scheme: 'MlDsa44' });
        returned.bytes.fill(0);
        expect(signer.pqcPublicKey().bytes).toEqual(publicKey);
    });

    it('makes no request at creation for a pinned public key', async () => {
        const signer = await createGcpKmsPqcSigner({ keyName: KEY_NAME, publicKey });

        expect(mockFetch).not.toHaveBeenCalled();
        expect(signer.pqcPublicKey()).toEqual({ bytes: publicKey, scheme: 'MlDsa44' });
    });

    it('refuses creation for a malformed keyName or a key that is not a 1,312-byte ML-DSA-44 key', async () => {
        for (const keyName of [
            '',
            'projects/p/locations/l',
            `${KEY_NAME}?x=1`,
            `${KEY_NAME}/../other`,
            KEY_NAME.replace(/1$/, '..'),
            KEY_NAME.replace('test-ring', '.'),
        ]) {
            const error = await catchSignerErrorAsync(createGcpKmsPqcSigner({ keyName }));
            expect(error.code, keyName).toBe(SignerErrorCode.CONFIG_ERROR);
        }
        expect(mockFetch).not.toHaveBeenCalled();

        for (const pinned of [publicKey.slice(1), Array.from(publicKey)]) {
            const error = await catchSignerErrorAsync(
                createGcpKmsPqcSigner({ keyName: KEY_NAME, publicKey: pinned as Uint8Array }),
            );
            expect(error.code).toBe(SignerErrorCode.INVALID_PUBLIC_KEY);
        }
        expect(mockFetch).not.toHaveBeenCalled();

        const responses = [
            () => servePublicKey(publicKey, 'EC_SIGN_ED25519'),
            () => serve({ algorithm: 'PQ_SIGN_ML_DSA_44' }),
            () => servePublicKey(new Uint8Array(MLDSA44_PUBLIC_KEY_LEN + 1)),
            () => serve({ algorithm: 'PQ_SIGN_ML_DSA_44', publicKey: { data: 'not base64!' } }),
        ];
        for (const respond of responses) {
            respond();
            const error = await catchSignerErrorAsync(createGcpKmsPqcSigner({ keyName: KEY_NAME }));
            expect(error.code).toBe(SignerErrorCode.INVALID_PUBLIC_KEY);
        }
        expect(mockFetch).toHaveBeenCalledTimes(responses.length);
    });

    it('refuses a missing keyName', async () => {
        const error = await catchSignerErrorAsync(createGcpKmsPqcSigner({} as GcpKmsPqcSignerConfig));

        expect(error.code).toBe(SignerErrorCode.CONFIG_ERROR);
        expect(error.message).toBe('Missing required keyName field');
    });

    it('refuses a null GetPublicKey body', async () => {
        serve(null);

        const error = await catchSignerErrorAsync(createGcpKmsPqcSigner({ keyName: KEY_NAME }));

        expect(error.code).toBe(SignerErrorCode.INVALID_PUBLIC_KEY);
    });

    it('signs through asymmetricSign and returns the verified signature', async () => {
        const signer = await createGcpKmsPqcSigner({ keyName: KEY_NAME, publicKey });
        const signature = ml_dsa44.sign(MESSAGE, secretKey);
        serve({ signature: base64(signature) });

        await expect(signer.signPqc(MESSAGE)).resolves.toEqual({ bytes: signature, scheme: 'MlDsa44' });

        const [url, init] = fetchCall(0);
        expect(url).toBe(SIGN_ENDPOINT);
        expect(init.method).toBe('POST');
        expect(new Headers(init.headers).get('authorization')).toBe('Bearer test-token');
        expect(new Headers(init.headers).get('content-type')).toBe('application/json');
        expect(JSON.parse(init.body as string)).toEqual({ data: base64(MESSAGE) });
    });

    it('refuses a missing, wrong-length or non-verifying signature and an oversized message', async () => {
        const signer = await createGcpKmsPqcSigner({ keyName: KEY_NAME, publicKey });

        serve({});
        expect((await catchSignerErrorAsync(signer.signPqc(MESSAGE))).code).toBe(SignerErrorCode.REMOTE_API_ERROR);

        serve({ signature: base64(new Uint8Array(MLDSA44_SIGNATURE_LEN - 1)) });
        const shortError = await catchSignerErrorAsync(signer.signPqc(MESSAGE));
        expect(shortError.code).toBe(SignerErrorCode.SIGNING_FAILED);
        expect(shortError.message).toContain('Invalid signature length');

        serve({ signature: base64(ml_dsa44.sign(new Uint8Array([1]), secretKey)) });
        const forgedError = await catchSignerErrorAsync(signer.signPqc(MESSAGE));
        expect(forgedError.code).toBe(SignerErrorCode.SIGNING_FAILED);
        expect(forgedError.message).toContain('did not verify');

        mockFetch.mockClear();
        const oversized = await catchSignerErrorAsync(signer.signPqc(new Uint8Array(65_537)));
        expect(oversized.code).toBe(SignerErrorCode.SIGNING_FAILED);
        expect(mockFetch).not.toHaveBeenCalled();

        const atLimit = new Uint8Array(65_536);
        serve({ signature: base64(ml_dsa44.sign(atLimit, secretKey)) });
        await expect(signer.signPqc(atLimit)).resolves.toMatchObject({ scheme: 'MlDsa44' });
        expect(mockFetch).toHaveBeenCalledTimes(1);
    });

    it('refuses a signature over bytes changed during the fetch', async () => {
        const signer = await createGcpKmsPqcSigner({ keyName: KEY_NAME, publicKey });
        const message = MESSAGE.slice();
        mockFetch.mockImplementationOnce(async () => {
            message[0] = message[0]! ^ 1;
            return new Response(JSON.stringify({ signature: base64(ml_dsa44.sign(message, secretKey)) }), {
                headers: { 'content-type': 'application/json' },
            });
        });

        const error = await catchSignerErrorAsync(signer.signPqc(message));

        expect(error.code).toBe(SignerErrorCode.SIGNING_FAILED);
        expect(error.message).toContain('did not verify');
    });

    it('maps failed requests and malformed signatures to SignerErrors', async () => {
        const signer = await createGcpKmsPqcSigner({ keyName: KEY_NAME, publicKey });

        serve({ error: { message: 'permission denied on key' } }, 403);
        const apiError = await catchSignerErrorAsync(signer.signPqc(MESSAGE));
        expect(apiError.code).toBe(SignerErrorCode.REMOTE_API_ERROR);
        expect(apiError.message).not.toContain('permission denied');

        const authFailure = new Error('no credentials');
        mockGetRequestHeaders.mockRejectedValueOnce(authFailure);
        const wrapped = await catchSignerErrorAsync(signer.signPqc(MESSAGE));
        expect(wrapped.code).toBe(SignerErrorCode.REMOTE_API_ERROR);
        expect(wrapped.message).not.toContain('no credentials');
        expect(wrapped.context?.cause).toBe(authFailure);

        serve({ signature: 'not base64!' });
        const malformed = await catchSignerErrorAsync(signer.signPqc(MESSAGE));
        expect(malformed.code).toBe(SignerErrorCode.SIGNING_FAILED);
        expect(malformed.message).toBe('GCP KMS Sign operation failed');

        mockGetRequestHeaders.mockRejectedValueOnce(authFailure);
        const atCreation = await catchSignerErrorAsync(createGcpKmsPqcSigner({ keyName: KEY_NAME }));
        expect(atCreation.code).toBe(SignerErrorCode.REMOTE_API_ERROR);
        expect(atCreation.message).not.toContain('no credentials');
        expect(atCreation.context?.cause).toBe(authFailure);
    });

    it('returns the Rust ML-DSA-44 vector served through GCP KMS', async () => {
        const rust = loadVectors('rust.json');
        servePublicKey(rust.mlDsa44.publicKey);
        const signer = await createGcpKmsPqcSigner({ keyName: KEY_NAME });
        serve({ signature: base64(rust.mlDsa44.signature) });

        await expect(signer.signPqc(rust.message)).resolves.toEqual({
            bytes: rust.mlDsa44.signature,
            scheme: 'MlDsa44',
        });
    });

    describe('isAvailable', () => {
        it('resolves true when GetPublicKey returns the pinned ML-DSA-44 key', async () => {
            const signer = await createGcpKmsPqcSigner({ keyName: KEY_NAME, publicKey });
            servePublicKey(publicKey);

            await expect(signer.isAvailable()).resolves.toBe(true);

            const [url, init] = fetchCall(0);
            expect(url).toBe(PUBLIC_KEY_ENDPOINT);
            expect(init.method).toBe('GET');
        });

        it.each<[string, () => void]>([
            ['another algorithm', () => servePublicKey(publicKey, 'EC_SIGN_ED25519')],
            ["another key's bytes", () => servePublicKey(OTHER_PUBLIC_KEY)],
            ['missing data', () => serve({ algorithm: 'PQ_SIGN_ML_DSA_44' })],
            [
                'data that is not base64',
                () => serve({ algorithm: 'PQ_SIGN_ML_DSA_44', publicKey: { data: 'not base64!' } }),
            ],
            ['a 403', () => serve({ error: { message: 'permission denied on key' } }, 403)],
            [
                'a rejected getRequestHeaders',
                () => mockGetRequestHeaders.mockRejectedValueOnce(new Error('no credentials')),
            ],
        ])('resolves false for %s', async (_, respond) => {
            const signer = await createGcpKmsPqcSigner({ keyName: KEY_NAME, publicKey });
            respond();

            await expect(signer.isAvailable()).resolves.toBe(false);
        });
    });
});
