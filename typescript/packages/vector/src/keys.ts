import { type Key, verifierKey } from '@blueshift-gg/vector';
import type { PqcPublicKey } from '@solana/keychain-pqc';
import { PublicKey } from '@solana/web3.js';

// Copied from https://github.com/blueshift-gg/vector-mldsa44/blob/v0.1.0-rc.2/sdk/ts/src/index.ts
// and https://github.com/blueshift-gg/vector-falcon512/blob/v0.1.0-rc.2/sdk/ts/src/index.ts:
// @blueshift-gg/vector-mldsa44 and @blueshift-gg/vector-falcon512 are not on npm. Swap to them once published.

const MLDSA44 = /* @__PURE__ */ new PublicKey('MLDSA44TaUaTDm3hyxNPM5JTq4ZnjVLeRKicWeXuWzA');
const MLDSA44_PUBLIC_KEY_LEN = 1312;
const MLDSA44_IDENTITY_LEN = 21856;
export const MLDSA44_SIGNATURE_LEN = 2420;

const FALCON512 = /* @__PURE__ */ new PublicKey('Fa1con512JSkR6QYzxz7Sm3GVs6ETLwoSyexMSrMcHMb');
const FALCON512_PUBLIC_KEY_LEN = 897;
const FALCON512_PUBLIC_KEY_HEADER = 0x09;
const FALCON512_IDENTITY_LEN = 1024;
const FALCON512_SIGNATURE_HEADER = 0x39;
const FALCON512_SIGNATURE_MIN_LEN = 42;
export const FALCON512_SIGNATURE_LEN = 666;

const N = 512;
const Q = 12289;
const COEFFICIENT_BITS = 14;
const ROOT_INDEX_BITS = 9;

function pow(base: number, exponent: number): number {
    let result = 1;
    for (; exponent > 0; exponent >>= 1) {
        if (exponent & 1) result = (result * base) % Q;
        base = (base * base) % Q;
    }
    return result;
}

/** The prepared public key a Falcon-512 Vector account stores, as `solana-falcon512`'s `prepare_pubkey`. */
function falcon512Identity(wirePubkey: Uint8Array): Uint8Array | undefined {
    if (wirePubkey.length !== FALCON512_PUBLIC_KEY_LEN || wirePubkey[0] !== FALCON512_PUBLIC_KEY_HEADER) {
        return undefined;
    }
    const indices = Array.from({ length: N }, (_, i) => i);
    const psi = indices.find(candidate => pow(candidate, N) === Q - 1)!;
    const nInverse = pow(N, Q - 2);
    const bits = Array.from(wirePubkey.subarray(1), byte => byte.toString(2).padStart(8, '0')).join('');
    const h = indices.map(i => parseInt(bits.slice(COEFFICIENT_BITS * i, COEFFICIENT_BITS * (i + 1)), 2));
    if (h.some(coefficient => coefficient >= Q)) {
        return undefined;
    }
    const prepared = new Uint8Array(FALCON512_IDENTITY_LEN);
    const view = new DataView(prepared.buffer);
    indices.forEach(i => {
        const reversed = parseInt([...i.toString(2).padStart(ROOT_INDEX_BITS, '0')].reverse().join(''), 2);
        const root = pow(psi, 2 * reversed + 1);
        const value = h.reduceRight((sum, coefficient) => (sum * root + coefficient) % Q, 0);
        view.setUint16(2 * i, (value * nInverse) % Q, true);
    });
    return prepared;
}

function padFalcon512Signature(_: Uint8Array, detached: Uint8Array): Uint8Array {
    if (
        detached.length < FALCON512_SIGNATURE_MIN_LEN ||
        detached.length > FALCON512_SIGNATURE_LEN ||
        detached[0] !== FALCON512_SIGNATURE_HEADER
    ) {
        throw new Error('Not a compressed Falcon-512 signature');
    }
    const signature = new Uint8Array(FALCON512_SIGNATURE_LEN);
    signature.set(detached);
    return signature;
}

/** The Vector key of `publicKey`, or `undefined` for a key Vector does not support. */
export function vectorKey(publicKey: PqcPublicKey): Key | undefined {
    const bytes = publicKey.bytes;
    if (!(bytes instanceof Uint8Array)) {
        return undefined;
    }
    switch (publicKey.scheme) {
        case 'MlDsa44':
            return bytes.length === MLDSA44_PUBLIC_KEY_LEN
                ? verifierKey({
                      identity: bytes,
                      identityLength: MLDSA44_IDENTITY_LEN,
                      signatureLength: MLDSA44_SIGNATURE_LEN,
                      verifier: MLDSA44,
                  })
                : undefined;
        case 'Falcon512': {
            const identity = falcon512Identity(bytes);
            return identity
                ? verifierKey({
                      encode: padFalcon512Signature,
                      identity,
                      signatureLength: FALCON512_SIGNATURE_LEN,
                      verifier: FALCON512,
                  })
                : undefined;
        }
        default:
            return undefined;
    }
}
