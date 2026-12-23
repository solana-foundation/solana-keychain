import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { SignerErrorCode, throwSignerError } from '@solana/keychain-core';

export const MLDSA44_SEED_LEN = 32;
export const MLDSA44_SECRET_KEY_LEN = 2560;
export const MLDSA44_PUBLIC_KEY_LEN = 1312;
export const MLDSA44_SIGNATURE_LEN = 2420;

export const FALCON512_SEED_LEN = 48;
export const FALCON512_SECRET_KEY_LEN = 1281;
export const FALCON512_PUBLIC_KEY_LEN = 897;
export const FALCON512_SIGNATURE_LEN = 666;

export type PqcScheme = 'Falcon512' | 'MlDsa44';

/** A public key tagged with the scheme it belongs to. */
export type PqcPublicKey<TScheme extends PqcScheme = PqcScheme> = Readonly<{
    bytes: Uint8Array;
    scheme: TScheme;
}>;

/** A signature tagged with the scheme that produced it. */
export type PqcSignature<TScheme extends PqcScheme = PqcScheme> = Readonly<{
    bytes: Uint8Array;
    scheme: TScheme;
}>;

/**
 * Experimental post-quantum signer, independent of `SolanaSigner`.
 *
 * `message` is signed exactly as given; any domain framing is the caller's job. A signature
 * is returned only after it verifies under the signer's own public key.
 */
export interface PqcSigner<TScheme extends PqcScheme = PqcScheme> {
    pqcPublicKey(): PqcPublicKey<TScheme>;
    signPqc(message: Uint8Array): Promise<PqcSignature<TScheme>>;
}

/** What {@link generateMemoryPqcSigner} hands back once, for the caller to store. */
export type GeneratedMemoryPqcSigner<TScheme extends PqcScheme = PqcScheme> = Readonly<{
    /** The scheme's full secret key: the format that imports into other implementations. */
    secretKey: Uint8Array;
    /** The keygen seed. A Falcon-512 seed expands to the same key only in this package's Falcon implementation. */
    seed: Uint8Array;
    signer: PqcSigner<TScheme>;
}>;

/** A copy of `bytes`, which must be a 1,312-byte ML-DSA-44 public key. */
export function assertMlDsa44PublicKey(bytes: unknown): Uint8Array {
    if (!(bytes instanceof Uint8Array) || bytes.length !== MLDSA44_PUBLIC_KEY_LEN) {
        throwSignerError(SignerErrorCode.INVALID_PUBLIC_KEY, {
            message: `ML-DSA-44 public key must be ${MLDSA44_PUBLIC_KEY_LEN} bytes`,
        });
    }
    return new Uint8Array(bytes);
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
    return a.length === b.length && a.every((byte, index) => byte === b[index]);
}

function verifies(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
    try {
        return ml_dsa44.verify(signature, message, publicKey);
    } catch {
        return false;
    }
}

export function mlDsa44Signature(
    provider: string,
    bytes: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
): PqcSignature<'MlDsa44'> {
    if (bytes.length !== MLDSA44_SIGNATURE_LEN) {
        throwSignerError(SignerErrorCode.SIGNING_FAILED, {
            message: `Invalid signature length: expected ${MLDSA44_SIGNATURE_LEN} bytes, got ${bytes.length}`,
        });
    }
    if (!verifies(bytes, message, publicKey)) {
        throwSignerError(SignerErrorCode.SIGNING_FAILED, { message: `${provider} ML-DSA-44 signature did not verify` });
    }
    return { bytes, scheme: 'MlDsa44' };
}
