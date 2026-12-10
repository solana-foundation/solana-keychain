/**
 * Validity check for a Falcon-512 secret key passed in as raw bytes.
 *
 * The encoding stores `f`, `g` and `F` only, so any well-formed 1,281-byte buffer decodes,
 * including ones that are not a Falcon key at all. Signing with such a key either fails late
 * or samples from the wrong distribution. Keys from this package's keygen are always valid;
 * this only guards imported keys. It recomputes `G = g*F/f mod q`, then checks the NTRU
 * equation `f*G - g*F = q`, the coefficient range of `G`, and the basis-length bound keygen
 * enforces. Not constant-time: it runs once per imported key.
 */

const N = 512;
const Q = 12289;
const PSI = 49;
const F_G_BITS = 6;
const CAPITAL_F_BITS = 8;
const CAPITAL_G_MAX = 127;
const MAX_NORM_FACTOR = 1.17 * 1.17;

function mod(value: number): number {
    return ((value % Q) + Q) % Q;
}

function readBits(bytes: Uint8Array, start: number, width: number): number {
    let value = 0;
    for (let bit = start; bit < start + width; bit++) {
        value = (value << 1) | ((bytes[bit >> 3]! >> (7 - (bit & 7))) & 1);
    }
    return value;
}

function signedCoefficients(bytes: Uint8Array, start: number, width: number): number[] {
    return Array.from({ length: N }, (_, i) => {
        const raw = readBits(bytes, start + i * width, width);
        return raw >> (width - 1) === 1 ? raw - (1 << width) : raw;
    });
}

function negacyclicMul(a: number[], b: number[]): number[] {
    const product = new Array<number>(N).fill(0);
    for (let i = 0; i < N; i++) {
        for (let j = 0; j < N; j++) {
            if (i + j < N) {
                product[i + j]! += a[i]! * b[j]!;
            } else {
                product[i + j - N]! -= a[i]! * b[j]!;
            }
        }
    }
    return product;
}

function powMod(base: number, exponent: number): number {
    let result = 1;
    let factor = mod(base);
    for (let remaining = exponent; remaining > 0; remaining >>= 1) {
        if (remaining & 1) {
            result = (result * factor) % Q;
        }
        factor = (factor * factor) % Q;
    }
    return result;
}

/** The roots of `x^N + 1` modulo `q`. */
function rootsOfUnity(): number[] {
    return Array.from({ length: N }, (_, k) => powMod(PSI, 2 * k + 1));
}

function evaluate(poly: number[], roots: number[]): number[] {
    return roots.map(root => {
        let value = 0;
        for (let i = N - 1; i >= 0; i--) {
            value = mod(value * root + poly[i]!);
        }
        return value;
    });
}

/** Inverse of {@link evaluate}, with coefficients centered around zero. */
function interpolateBalanced(values: number[], roots: number[]): number[] {
    const nInverse = powMod(N, Q - 2);
    const rootInverses = roots.map(root => powMod(root, Q - 2));
    const powers = new Array<number>(N).fill(1);
    const coefficients = new Array<number>(N);
    for (let i = 0; i < N; i++) {
        let sum = 0;
        for (let k = 0; k < N; k++) {
            sum = (sum + values[k]! * powers[k]!) % Q;
            powers[k] = (powers[k]! * rootInverses[k]!) % Q;
        }
        const coefficient = (sum * nInverse) % Q;
        coefficients[i] = coefficient > Q >> 1 ? coefficient - Q : coefficient;
    }
    return coefficients;
}

/**
 * Squared Gram-Schmidt norm of `[[g, -f], [G, -F]]` (Falcon spec, algorithm 5, line 9):
 * `max(||(g, -f)||^2, sum q^2 / (|f(z)|^2 + |g(z)|^2) / N)` over the complex roots `z`
 * of `x^N + 1`.
 */
function gramSchmidtNormSquared(f: number[], g: number[]): number {
    const squaredModulus = (poly: number[], rootRe: number, rootIm: number) => {
        let re = 0;
        let im = 0;
        for (let i = N - 1; i >= 0; i--) {
            const nextRe = re * rootRe - im * rootIm + poly[i]!;
            im = re * rootIm + im * rootRe;
            re = nextRe;
        }
        return re * re + im * im;
    };
    let coefficients = 0;
    let dual = 0;
    for (let k = 0; k < N; k++) {
        coefficients += f[k]! * f[k]! + g[k]! * g[k]!;
        const angle = (Math.PI * (2 * k + 1)) / N;
        const rootRe = Math.cos(angle);
        const rootIm = Math.sin(angle);
        dual += (Q * Q) / (squaredModulus(f, rootRe, rootIm) + squaredModulus(g, rootRe, rootIm));
    }
    return Math.max(coefficients, dual / N);
}

/** `secretKey` must already be 1,281 bytes. */
export function isShortNtruBasis(secretKey: Uint8Array): boolean {
    const body = secretKey.subarray(1);
    const f = signedCoefficients(body, 0, F_G_BITS);
    const g = signedCoefficients(body, N * F_G_BITS, F_G_BITS);
    if (!(gramSchmidtNormSquared(f, g) <= MAX_NORM_FACTOR * Q)) {
        return false;
    }
    const capitalF = signedCoefficients(body, 2 * N * F_G_BITS, CAPITAL_F_BITS);

    const roots = rootsOfUnity();
    const fValues = evaluate(f, roots);
    if (fValues.includes(0)) {
        return false;
    }
    const gValues = evaluate(g, roots);
    const capitalFValues = evaluate(capitalF, roots);
    const capitalGValues = fValues.map(
        (fValue, k) => (((gValues[k]! * capitalFValues[k]!) % Q) * powMod(fValue, Q - 2)) % Q,
    );
    const capitalG = interpolateBalanced(capitalGValues, roots);
    if (capitalG.some(coefficient => Math.abs(coefficient) > CAPITAL_G_MAX)) {
        return false;
    }

    const fTimesCapitalG = negacyclicMul(f, capitalG);
    const gTimesCapitalF = negacyclicMul(g, capitalF);
    return fTimesCapitalG.every((left, i) => left - gTimesCapitalF[i]! === (i === 0 ? Q : 0));
}
