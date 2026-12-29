import { readFileSync } from 'node:fs';

import { falcon512padded } from '@noble/post-quantum/falcon.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import type { Signer } from '@noble/post-quantum/utils.js';
import { SignerError } from '@solana/keychain-core';
import { expect } from 'vitest';

import type { PqcScheme } from '../types.js';

export const NOBLE: Readonly<Record<PqcScheme, Signer>> = { Falcon512: falcon512padded, MlDsa44: ml_dsa44 };

const VECTOR_FIELD = { Falcon512: 'falcon512', MlDsa44: 'mlDsa44' } as const;

type SchemeVector = Record<'publicKey' | 'secretKey' | 'seed' | 'signature', Uint8Array>;

export type Vectors = {
    digest: Uint8Array;
    falcon512: SchemeVector;
    message: Uint8Array;
    mlDsa44: SchemeVector;
};

type HexSchemeVector = Record<keyof SchemeVector, string>;

type HexVectors = { digest: string; falcon512: HexSchemeVector; message: string; mlDsa44: HexSchemeVector };

export function hexToBytes(hex: string): Uint8Array {
    if (!/^(?:[0-9a-f]{2})*$/.test(hex)) {
        throw new Error('expected lowercase hex');
    }
    return new Uint8Array(Buffer.from(hex, 'hex'));
}

function schemeVector(raw: HexSchemeVector): SchemeVector {
    return {
        publicKey: hexToBytes(raw.publicKey),
        secretKey: hexToBytes(raw.secretKey),
        seed: hexToBytes(raw.seed),
        signature: hexToBytes(raw.signature),
    };
}

export function loadVectors(file: 'go.json' | 'rust.json' | 'typescript.json'): Vectors {
    const url = new URL(`./vectors/${file}`, import.meta.url);
    const raw = JSON.parse(readFileSync(url, 'utf8')) as HexVectors;
    return {
        digest: hexToBytes(raw.digest),
        falcon512: schemeVector(raw.falcon512),
        message: hexToBytes(raw.message),
        mlDsa44: schemeVector(raw.mlDsa44),
    };
}

export function vectorFor(vectors: Vectors, scheme: PqcScheme): SchemeVector {
    return vectors[VECTOR_FIELD[scheme]];
}

/**
 * Falcon-512 secret keys that decode but are not an NTRU basis. `flipped`, `zeroed` and
 * `longBasis` are ported from the Rust `falcon512::key_check` tests. `zeroedCapitalF` keeps a
 * valid, short `f` and `g` and breaks only the NTRU equation.
 */
export function malformedFalconKeys(
    validKey: Uint8Array,
): Record<'flipped' | 'longBasis' | 'zeroed' | 'zeroedCapitalF', Uint8Array> {
    const flipped = validKey.slice();
    flipped[100]! ^= 1;

    const zeroed = new Uint8Array(1281);
    zeroed[0] = 0x59;

    const longBasis = zeroed.slice();
    longBasis[1] = 2 << 2;
    longBasis[1 + (512 * 6) / 8] = 0b111111 << 2;
    longBasis[1 + (2 * 512 * 6) / 8] = 127;

    const zeroedCapitalF = validKey.slice();
    zeroedCapitalF.fill(0, 1 + (2 * 512 * 6) / 8);

    return { flipped, longBasis, zeroed, zeroedCapitalF };
}

export function catchSignerError(fn: () => unknown): SignerError {
    try {
        fn();
    } catch (error) {
        expect(error).toBeInstanceOf(SignerError);
        return error as SignerError;
    }
    throw new Error('expected a SignerError');
}

export async function catchSignerErrorAsync(promise: Promise<unknown>): Promise<SignerError> {
    const error = await promise.then(
        () => {
            throw new Error('expected a SignerError');
        },
        (reason: unknown) => reason,
    );
    expect(error).toBeInstanceOf(SignerError);
    return error as SignerError;
}
