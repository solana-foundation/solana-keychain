import { describe, expect, it } from 'vitest';

import { isShortNtruBasis } from '../falcon512-key-check.js';
import { FALCON512_SECRET_KEY_LEN, FALCON512_SEED_LEN } from '../types.js';
import { loadVectors, malformedFalconKeys, NOBLE } from './fixtures.js';

const rustSecretKey = loadVectors('rust.json').falcon512.secretKey;

describe('isShortNtruBasis', () => {
    it.each([0, 1, 42])('accepts a key from noble keygen with seed byte %i', seedByte => {
        const { secretKey } = NOBLE.Falcon512.keygen(new Uint8Array(FALCON512_SEED_LEN).fill(seedByte));
        expect(secretKey).toHaveLength(FALCON512_SECRET_KEY_LEN);
        expect(isShortNtruBasis(secretKey)).toBe(true);
    });

    it('accepts the key from the Rust golden vector', () => {
        expect(isShortNtruBasis(rustSecretKey)).toBe(true);
    });

    it.each(Object.entries(malformedFalconKeys(rustSecretKey)))('rejects the decodable non-NTRU key %s', (_, key) => {
        expect(key).toHaveLength(FALCON512_SECRET_KEY_LEN);
        expect(isShortNtruBasis(key)).toBe(false);
    });
});
