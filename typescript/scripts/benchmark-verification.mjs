import { randomBytes } from 'node:crypto';
import { performance } from 'node:perf_hooks';

import { addressFromEd25519Key, assertSignatureValid } from '../packages/core/dist/index.js';

// Keep key generation and signing outside the timed section.
const algorithm = { name: 'Ed25519' };
const { privateKey, publicKey } = await crypto.subtle.generateKey(algorithm, false, ['sign', 'verify']);
const signerAddress = addressFromEd25519Key(new Uint8Array(await crypto.subtle.exportKey('raw', publicKey)));
const inputs = await Promise.all(
    Array.from({ length: 256 }, async () => {
        const data = randomBytes(256);
        const signature = new Uint8Array(await crypto.subtle.sign(algorithm, privateKey, data));
        return { data, signature, signerAddress };
    }),
);

console.log(`Node ${process.version}, ${inputs.length} valid 256-byte messages, median of 5 runs`);
await Promise.all(inputs.slice(0, 32).map(assertSignatureValid));
for (const concurrency of [1, 16]) {
    const times = [];
    for (let run = 0; run < 5; run++) {
        const start = performance.now();
        for (let i = 0; i < inputs.length; i += concurrency) {
            await Promise.all(inputs.slice(i, i + concurrency).map(assertSignatureValid));
        }
        times.push(performance.now() - start);
    }
    const median = times.sort((a, b) => a - b)[2];
    console.log(
        `Concurrency ${concurrency}   ${median.toFixed(2)} ms total   ${Math.round((inputs.length * 1000) / median)} checks/s`,
    );
}
