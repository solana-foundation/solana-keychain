import { DescribeKeyCommand, GetPublicKeyCommand } from '@aws-sdk/client-kms';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { DEFAULT_FETCH_TIMEOUT_MS, SignerErrorCode } from '@solana/keychain-core';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { type AwsKmsPqcSignerConfig, createAwsKmsPqcSigner } from '../aws-kms-pqc-signer.js';
import { MLDSA44_PUBLIC_KEY_LEN, MLDSA44_SEED_LEN, MLDSA44_SIGNATURE_LEN } from '../index.js';
import { catchSignerError, catchSignerErrorAsync, loadVectors } from './fixtures.js';

const mockSend = vi.fn();
const mockClientConfig = vi.fn();

vi.mock('@aws-sdk/client-kms', () => {
    class MockKMSClient {
        send = mockSend;
        constructor(config: unknown) {
            mockClientConfig(config);
        }
    }

    class MockSignCommand {
        input: unknown;
        constructor(params: unknown) {
            this.input = params;
        }
    }

    class MockDescribeKeyCommand {
        input: unknown;
        constructor(params: unknown) {
            this.input = params;
        }
    }

    class MockGetPublicKeyCommand {
        input: unknown;
        constructor(params: unknown) {
            this.input = params;
        }
    }

    return {
        DescribeKeyCommand: MockDescribeKeyCommand,
        GetPublicKeyCommand: MockGetPublicKeyCommand,
        KMSClient: MockKMSClient,
        SignCommand: MockSignCommand,
    };
});

const KEY_ID = 'arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012';
const KEY = ml_dsa44.keygen(new Uint8Array(MLDSA44_SEED_LEN).fill(42));
const OTHER_KEY = ml_dsa44.keygen(new Uint8Array(MLDSA44_SEED_LEN).fill(7));
const ENABLED = { KeySpec: 'ML_DSA_44', KeyState: 'Enabled', KeyUsage: 'SIGN_VERIFY' };

const SPKI_PREFIX = [
    0x30, 0x82, 0x05, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11, 0x03, 0x82,
    0x05, 0x21, 0x00,
];

function spki(publicKey: Uint8Array): Uint8Array {
    return new Uint8Array([...SPKI_PREFIX, ...publicKey]);
}

function messageOf(length: number): Uint8Array {
    return new Uint8Array(length).map((_, i) => i % 251);
}

function signer() {
    return createAwsKmsPqcSigner({ keyId: KEY_ID, publicKey: KEY.publicKey, region: 'us-east-1' });
}

describe('createAwsKmsPqcSigner', () => {
    beforeEach(() => {
        vi.clearAllMocks();
    });

    it('sends a 4,096-byte message as RAW', async () => {
        const message = messageOf(4096);
        mockSend.mockResolvedValueOnce({ Signature: ml_dsa44.sign(message, KEY.secretKey) });

        await signer().signPqc(message);

        expect(mockSend.mock.calls[0]![0].input).toEqual({
            KeyId: KEY_ID,
            Message: message,
            MessageType: 'RAW',
            SigningAlgorithm: 'ML_DSA_SHAKE_256',
        });
    });

    it('sends a 4,097-byte message as EXTERNAL_MU and verifies over the full message', async () => {
        const message = messageOf(4097);
        mockSend.mockImplementationOnce(({ input }) =>
            Promise.resolve({ Signature: ml_dsa44.internal.sign(input.Message, KEY.secretKey, { externalMu: true }) }),
        );

        await expect(signer().signPqc(message)).resolves.toMatchObject({ scheme: 'MlDsa44' });

        const { input } = mockSend.mock.calls[0]![0];
        expect(input).toMatchObject({
            KeyId: KEY_ID,
            MessageType: 'EXTERNAL_MU',
            SigningAlgorithm: 'ML_DSA_SHAKE_256',
        });
        expect(input.Message).toHaveLength(64);
    });

    describe.each([4096, 4097])('a %i-byte message', length => {
        const message = messageOf(length);

        it('refuses a signature from another key', async () => {
            mockSend.mockResolvedValueOnce({ Signature: ml_dsa44.sign(message, OTHER_KEY.secretKey) });

            const error = await catchSignerErrorAsync(signer().signPqc(message));

            expect(error.code).toBe(SignerErrorCode.SIGNING_FAILED);
        });
    });

    it('refuses a signature over bytes changed during the Sign call', async () => {
        const message = messageOf(32);
        mockSend.mockImplementationOnce(async () => {
            message[0] = message[0]! ^ 1;
            return { Signature: ml_dsa44.sign(message, KEY.secretKey) };
        });

        const error = await catchSignerErrorAsync(signer().signPqc(message));

        expect(error.code).toBe(SignerErrorCode.SIGNING_FAILED);
    });

    it('refuses a signature that is not 2,420 bytes before verifying it', async () => {
        mockSend.mockResolvedValueOnce({ Signature: new Uint8Array(MLDSA44_SIGNATURE_LEN - 1) });

        const error = await catchSignerErrorAsync(signer().signPqc(messageOf(32)));

        expect(error.code).toBe(SignerErrorCode.SIGNING_FAILED);
        expect(error.message).toContain('Invalid signature length');
    });

    it('refuses a response with no signature', async () => {
        mockSend.mockResolvedValueOnce({});

        const error = await catchSignerErrorAsync(signer().signPqc(messageOf(32)));

        expect(error.code).toBe(SignerErrorCode.REMOTE_API_ERROR);
        expect(error.message).toBe('No signature in AWS KMS response');
    });

    it('bounds the Sign call with a timeout signal', async () => {
        const timeout = vi.spyOn(AbortSignal, 'timeout');
        const message = messageOf(32);
        mockSend.mockResolvedValueOnce({ Signature: ml_dsa44.sign(message, KEY.secretKey) });

        await signer().signPqc(message);

        expect(timeout).toHaveBeenCalledWith(DEFAULT_FETCH_TIMEOUT_MS);
        expect(mockSend.mock.calls[0]![1].abortSignal).toBe(timeout.mock.results[0]!.value);
        timeout.mockRestore();
    });

    it('passes only region and credentials to the KMS client', () => {
        const credentials = { accessKeyId: 'id', secretAccessKey: 'secret' };

        createAwsKmsPqcSigner({
            credentials,
            endpoint: 'https://example.com',
            keyId: KEY_ID,
            publicKey: KEY.publicKey,
            region: 'us-east-1',
        } as AwsKmsPqcSignerConfig);

        expect(mockClientConfig).toHaveBeenCalledWith({ credentials, region: 'us-east-1' });
    });

    it('maps a rejected Sign call to REMOTE_API_ERROR with a fixed message and the error as cause', async () => {
        const failure = new Error('AccessDeniedException: provider detail');
        mockSend.mockRejectedValueOnce(failure);

        const error = await catchSignerErrorAsync(signer().signPqc(messageOf(32)));

        expect(error.code).toBe(SignerErrorCode.REMOTE_API_ERROR);
        expect(error.message).toBe('AWS KMS Sign operation failed');
        expect(error.context?.cause).toBe(failure);
    });

    it('keeps the HTTP status of a rejected Sign call', async () => {
        mockSend.mockRejectedValueOnce(Object.assign(new Error('Throttled'), { $metadata: { httpStatusCode: 429 } }));

        const error = await catchSignerErrorAsync(signer().signPqc(messageOf(32)));

        expect(error.code).toBe(SignerErrorCode.REMOTE_API_ERROR);
        expect(error.context?.status).toBe(429);
    });

    it('refuses an empty keyId', () => {
        const error = catchSignerError(() => createAwsKmsPqcSigner({ keyId: '', publicKey: KEY.publicKey }));

        expect(error.code).toBe(SignerErrorCode.CONFIG_ERROR);
    });

    it.each([
        ['short', new Uint8Array(MLDSA44_PUBLIC_KEY_LEN - 1)],
        ['long', new Uint8Array(MLDSA44_PUBLIC_KEY_LEN + 1)],
        ['not bytes', Array.from(KEY.publicKey)],
    ])('refuses a %s public key', (_, publicKey) => {
        const error = catchSignerError(() =>
            createAwsKmsPqcSigner({ keyId: KEY_ID, publicKey: publicKey as Uint8Array }),
        );

        expect(error.code).toBe(SignerErrorCode.INVALID_PUBLIC_KEY);
    });

    it('verifies the Rust ML-DSA-44 vector', async () => {
        const { message, mlDsa44 } = loadVectors('rust.json');
        mockSend.mockResolvedValueOnce({ Signature: mlDsa44.signature });

        const pinned = createAwsKmsPqcSigner({ keyId: KEY_ID, publicKey: mlDsa44.publicKey });

        await expect(pinned.signPqc(message)).resolves.toEqual({ bytes: mlDsa44.signature, scheme: 'MlDsa44' });
        expect(pinned.pqcPublicKey()).toEqual({ bytes: mlDsa44.publicKey, scheme: 'MlDsa44' });
    });

    describe('isAvailable', () => {
        it('resolves true for an enabled ML_DSA_44 SIGN_VERIFY key with the pinned public key', async () => {
            mockSend.mockResolvedValueOnce({ KeyMetadata: ENABLED });
            mockSend.mockResolvedValueOnce({ PublicKey: spki(KEY.publicKey) });

            await expect(signer().isAvailable()).resolves.toBe(true);

            const [describeKey, getPublicKey] = mockSend.mock.calls.map(([command]) => command);
            expect(describeKey).toBeInstanceOf(DescribeKeyCommand);
            expect(describeKey.input).toEqual({ KeyId: KEY_ID });
            expect(getPublicKey).toBeInstanceOf(GetPublicKeyCommand);
            expect(getPublicKey.input).toEqual({ KeyId: KEY_ID });
            for (const [, options] of mockSend.mock.calls) {
                expect(options.abortSignal).toBeInstanceOf(AbortSignal);
            }
        });

        it.each<[string, unknown[]]>([
            ['another key spec', [{ KeyMetadata: { ...ENABLED, KeySpec: 'ECC_NIST_EDWARDS25519' } }]],
            ['another key usage', [{ KeyMetadata: { ...ENABLED, KeyUsage: 'ENCRYPT_DECRYPT' } }]],
            ['a disabled key', [{ KeyMetadata: { ...ENABLED, KeyState: 'Disabled' } }]],
            ['no key metadata', [{}]],
            ["another key's SPKI", [{ KeyMetadata: ENABLED }, { PublicKey: spki(OTHER_KEY.publicKey) }]],
            ['a bare public key', [{ KeyMetadata: ENABLED }, { PublicKey: KEY.publicKey }]],
            ['no public key', [{ KeyMetadata: ENABLED }, {}]],
            ['a rejected DescribeKey', [new Error('AccessDeniedException')]],
            ['a rejected GetPublicKey', [{ KeyMetadata: ENABLED }, new Error('AccessDeniedException')]],
        ])('resolves false for %s', async (_, responses) => {
            for (const response of responses) {
                if (response instanceof Error) {
                    mockSend.mockRejectedValueOnce(response);
                } else {
                    mockSend.mockResolvedValueOnce(response);
                }
            }

            await expect(signer().isAvailable()).resolves.toBe(false);

            expect(mockSend).toHaveBeenCalledTimes(responses.length);
        });
    });
});
