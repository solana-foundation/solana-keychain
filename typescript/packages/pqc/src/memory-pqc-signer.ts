import { falcon512padded } from '@noble/post-quantum/falcon.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { createSignerError, SignerErrorCode, throwSignerError } from '@solana/keychain-core';

import {
    FALCON512_SECRET_KEY_LEN,
    FALCON512_SEED_LEN,
    type GeneratedMemoryPqcSigner,
    MLDSA44_SECRET_KEY_LEN,
    MLDSA44_SEED_LEN,
    type PqcScheme,
    type PqcSigner,
} from './types.js';

const RUST_FALCON512_SEED_LEN = 32;
const CONSISTENCY_PROBE = /* @__PURE__ */ new Uint8Array(32);

type KeyPair = { publicKey: Uint8Array; secretKey: Uint8Array };

type SchemeBackend = Readonly<{
    getPublicKey(secretKey: Uint8Array): Uint8Array;
    keygen(seed: Uint8Array): KeyPair;
    label: string;
    lengthNote(length: number): string;
    secretKeyLen: number;
    seedLen: number;
    sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array;
    signProbe(secretKey: Uint8Array): Uint8Array;
    verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean;
}>;

/**
 * Pairwise consistency test for an imported secret key: it must sign a probe message, and
 * the signature must verify under the public key derived from it.
 *
 * Falcon-512: the encoding stores `f`, `g` and `F` only, so any well-formed buffer decodes.
 * The backend validates the reconstructed basis when it signs and throws on a bad one.
 *
 * ML-DSA-44: the encoding carries the public-key hash and the secret vectors separately, so
 * a corrupted key can decode and sign cleanly yet never verify. Its probe signature is
 * deterministic, so the same bytes always get the same answer. A key corrupted only in `t0`
 * can still pass, and is then caught signature by signature when `signPqc` verifies its
 * output.
 */
function signsForItsPublicKey(backend: SchemeBackend, secretKey: Uint8Array, publicKey: Uint8Array): boolean {
    return backend.verify(backend.signProbe(secretKey), CONSISTENCY_PROBE, publicKey);
}

function backendFor(scheme: PqcScheme): SchemeBackend {
    switch (scheme) {
        case 'MlDsa44':
            return {
                getPublicKey: secretKey => ml_dsa44.getPublicKey(secretKey),
                keygen: seed => ml_dsa44.keygen(seed),
                label: 'ML-DSA-44',
                lengthNote: () => '',
                secretKeyLen: MLDSA44_SECRET_KEY_LEN,
                seedLen: MLDSA44_SEED_LEN,
                sign: (message, secretKey) => ml_dsa44.sign(message, secretKey),
                signProbe: secretKey => ml_dsa44.sign(CONSISTENCY_PROBE, secretKey, { extraEntropy: false }),
                verify: (signature, message, publicKey) => ml_dsa44.verify(signature, message, publicKey),
            };
        case 'Falcon512':
            return {
                getPublicKey: secretKey => falcon512padded.getPublicKey(secretKey),
                keygen: seed => falcon512padded.keygen(seed),
                label: 'Falcon-512',
                lengthNote: length =>
                    length === RUST_FALCON512_SEED_LEN
                        ? '. The 32-byte Falcon-512 seed of the Rust solana-keychain crate is not portable: import the 1,281-byte secret key instead'
                        : '',
                secretKeyLen: FALCON512_SECRET_KEY_LEN,
                seedLen: FALCON512_SEED_LEN,
                sign: (message, secretKey) => falcon512padded.sign(message, secretKey),
                signProbe: secretKey => falcon512padded.sign(CONSISTENCY_PROBE, secretKey),
                verify: (signature, message, publicKey) => falcon512padded.verify(signature, message, publicKey),
            };
        default:
            return throwSignerError(SignerErrorCode.CONFIG_ERROR, { message: 'Unsupported PQC scheme' });
    }
}

function createSigner<TScheme extends PqcScheme>(
    scheme: TScheme,
    backend: SchemeBackend,
    { publicKey, secretKey }: KeyPair,
): PqcSigner<TScheme> {
    return Object.freeze({
        pqcPublicKey: () => ({ bytes: publicKey.slice(), scheme }),
        signPqc: (message: Uint8Array) => {
            try {
                const bytes = backend.sign(message, secretKey);
                if (backend.verify(bytes, message, publicKey)) {
                    return Promise.resolve({ bytes, scheme });
                }
            } catch {
                // Falls through to the redacted error: the backend's own message can quote key coefficients.
            }
            return Promise.reject(
                createSignerError(SignerErrorCode.SIGNING_FAILED, { message: `${backend.label} signing failed` }),
            );
        },
    });
}

function keygenFromSeed(backend: SchemeBackend, seed: Uint8Array): KeyPair {
    if (!(seed instanceof Uint8Array) || seed.length !== backend.seedLen) {
        throwSignerError(SignerErrorCode.INVALID_PRIVATE_KEY, {
            message: `${backend.label} seed must be ${backend.seedLen} bytes${describeLength(backend, seed)}`,
        });
    }
    try {
        return backend.keygen(seed);
    } catch {
        return throwSignerError(SignerErrorCode.INVALID_PRIVATE_KEY, {
            message: `Invalid ${backend.label} seed`,
        });
    }
}

function describeLength(backend: SchemeBackend, bytes: unknown): string {
    return bytes instanceof Uint8Array ? `, got ${bytes.length}${backend.lengthNote(bytes.length)}` : '';
}

/**
 * Generate a fresh in-memory {@link PqcSigner} for `scheme`.
 *
 * The seed and full secret key are returned once, for the caller to store.
 *
 * Experimental and unaudited: for testing only.
 */
export function generateMemoryPqcSigner<TScheme extends PqcScheme>(scheme: TScheme): GeneratedMemoryPqcSigner<TScheme> {
    const backend = backendFor(scheme);
    const seed = globalThis.crypto.getRandomValues(new Uint8Array(backend.seedLen));
    const keyPair = keygenFromSeed(backend, seed);
    return Object.freeze({
        secretKey: keyPair.secretKey.slice(),
        seed,
        signer: createSigner(scheme, backend, keyPair),
    });
}

/**
 * Create an in-memory {@link PqcSigner} from a keygen seed: 32 bytes for ML-DSA-44, 48 bytes
 * for Falcon-512.
 *
 * A Falcon-512 seed is specific to this package's Falcon implementation. The 32-byte Falcon-512
 * seed of the Rust `solana-keychain` crate is rejected; move a key between the two as its
 * 1,281-byte secret key through {@link createMemoryPqcSignerFromBytes}.
 *
 * Experimental and unaudited: for testing only.
 *
 * @throws {SignerError} `SIGNER_INVALID_PRIVATE_KEY` when the seed has the wrong length.
 */
export function createMemoryPqcSignerFromSeed<TScheme extends PqcScheme>(
    scheme: TScheme,
    seed: Uint8Array,
): PqcSigner<TScheme> {
    const backend = backendFor(scheme);
    return createSigner(scheme, backend, keygenFromSeed(backend, seed));
}

/**
 * Create an in-memory {@link PqcSigner} from a keygen seed or the scheme's full secret key
 * (2,560 bytes for ML-DSA-44, 1,281 bytes for Falcon-512).
 *
 * Experimental and unaudited: for testing only.
 *
 * @throws {SignerError} `SIGNER_INVALID_PRIVATE_KEY` when the bytes are neither a seed nor a
 * valid secret key for `scheme`.
 */
export function createMemoryPqcSignerFromBytes<TScheme extends PqcScheme>(
    scheme: TScheme,
    bytes: Uint8Array,
): PqcSigner<TScheme> {
    const backend = backendFor(scheme);
    if (bytes instanceof Uint8Array && bytes.length === backend.seedLen) {
        return createSigner(scheme, backend, keygenFromSeed(backend, bytes));
    }
    if (!(bytes instanceof Uint8Array) || bytes.length !== backend.secretKeyLen) {
        throwSignerError(SignerErrorCode.INVALID_PRIVATE_KEY, {
            message: `${backend.label} key must be ${backend.seedLen} or ${backend.secretKeyLen} bytes${describeLength(backend, bytes)}`,
        });
    }
    const secretKey = new Uint8Array(bytes);
    try {
        const publicKey = backend.getPublicKey(secretKey);
        if (signsForItsPublicKey(backend, secretKey, publicKey)) {
            return createSigner(scheme, backend, { publicKey, secretKey });
        }
    } catch {
        // Falls through to the redacted error: the backend's own message can quote key coefficients.
    }
    return throwSignerError(SignerErrorCode.INVALID_PRIVATE_KEY, {
        message: `Invalid ${backend.label} secret key`,
    });
}
