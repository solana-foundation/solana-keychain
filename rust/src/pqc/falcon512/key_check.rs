//! Validity check for a Falcon-512 secret key passed in as raw bytes.
//!
//! `fn-dsa` 0.3 decodes any well-formed 1,281-byte encoding without checking it, then hangs
//! forever signing with a corrupted key, and it keeps the arithmetic that could check one
//! private. Keys from `generate`/`from_seed` are always valid; this only guards `from_bytes`,
//! so keys made by other Falcon tools (which store the full key, not a seed) can be imported.
//! It recomputes `G = g*F/f mod q`, then checks the NTRU equation `f*G - g*F = q` and the
//! basis-length bound keygen enforces. Not constant-time: it runs once per imported key.

use fn_dsa::FN_DSA_LOGN_512;
use zeroize::Zeroizing;

const N: usize = 1 << FN_DSA_LOGN_512;
const Q: i64 = 12289;
const PSI: i64 = 49;
const F_G_BITS: usize = 6;
const CAPITAL_F_BITS: usize = 8;
const MAX_NORM_FACTOR: f64 = 1.17 * 1.17;

fn read_bits(bytes: &[u8], start: usize, width: usize) -> i64 {
    (start..start + width).fold(0, |value, bit| {
        (value << 1) | i64::from((bytes[bit / 8] >> (7 - bit % 8)) & 1)
    })
}

fn signed_coefficients(bytes: &[u8], start: usize, width: usize) -> Zeroizing<Vec<i64>> {
    Zeroizing::new(
        (0..N)
            .map(|i| {
                let raw = read_bits(bytes, start + i * width, width);
                if raw >> (width - 1) == 1 {
                    raw - (1 << width)
                } else {
                    raw
                }
            })
            .collect(),
    )
}

fn negacyclic_mul(a: &[i64], b: &[i64]) -> Zeroizing<Vec<i64>> {
    let mut product = Zeroizing::new(vec![0i64; N]);
    for (i, &x) in a.iter().enumerate() {
        for (j, &y) in b.iter().enumerate() {
            if i + j < N {
                product[i + j] += x * y;
            } else {
                product[i + j - N] -= x * y;
            }
        }
    }
    product
}

fn pow_mod(base: i64, mut exponent: i64) -> i64 {
    let (mut base, mut result) = (base.rem_euclid(Q), 1);
    while exponent > 0 {
        if exponent & 1 == 1 {
            result = result * base % Q;
        }
        base = base * base % Q;
        exponent >>= 1;
    }
    result
}

fn roots_of_unity() -> Vec<i64> {
    (0..N as i64).map(|k| pow_mod(PSI, 2 * k + 1)).collect()
}

fn evaluate(poly: &[i64], roots: &[i64]) -> Zeroizing<Vec<i64>> {
    Zeroizing::new(
        roots
            .iter()
            .map(|&root| {
                poly.iter()
                    .rev()
                    .fold(0, |acc, &c| (acc * root + c).rem_euclid(Q))
            })
            .collect(),
    )
}

fn interpolate_balanced(values: &[i64], roots: &[i64]) -> Zeroizing<Vec<i64>> {
    let n_inverse = pow_mod(N as i64, Q - 2);
    let root_inverses: Vec<i64> = roots.iter().map(|&r| pow_mod(r, Q - 2)).collect();
    let mut powers = vec![1i64; N];
    let mut coefficients = Zeroizing::new(vec![0i64; N]);
    for coefficient in coefficients.iter_mut() {
        let sum = values
            .iter()
            .zip(powers.iter())
            .fold(0, |acc, (v, p)| (acc + v * p) % Q);
        *coefficient = sum * n_inverse % Q;
        if *coefficient > Q / 2 {
            *coefficient -= Q;
        }
        for (power, inverse) in powers.iter_mut().zip(root_inverses.iter()) {
            *power = *power * inverse % Q;
        }
    }
    coefficients
}

/// Squared Gram-Schmidt norm of `[[g, -f], [G, -F]]` (Falcon spec, algorithm 5, line 9):
/// `max(||(g, -f)||^2, sum q^2 / (|f(z)|^2 + |g(z)|^2) / N)` over the complex roots `z`
/// of `x^N + 1`.
fn gram_schmidt_norm_squared(f: &[i64], g: &[i64]) -> f64 {
    let squared_modulus = |poly: &[i64], root: (f64, f64)| {
        let (re, im) = poly.iter().rev().fold((0.0, 0.0), |(re, im), &c| {
            (
                re * root.0 - im * root.1 + c as f64,
                re * root.1 + im * root.0,
            )
        });
        re * re + im * im
    };
    let q = Q as f64;
    let coefficients = f.iter().chain(g).map(|&c| (c * c) as f64).sum::<f64>();
    let dual = (0..N)
        .map(|k| {
            let angle = std::f64::consts::PI * (2 * k + 1) as f64 / N as f64;
            let root = (angle.cos(), angle.sin());
            q * q / (squared_modulus(f, root) + squared_modulus(g, root))
        })
        .sum::<f64>()
        / N as f64;
    coefficients.max(dual)
}

pub(super) fn is_short_ntru_basis(secret_key: &[u8]) -> bool {
    let body = &secret_key[1..];
    let f = signed_coefficients(body, 0, F_G_BITS);
    let g = signed_coefficients(body, N * F_G_BITS, F_G_BITS);
    if gram_schmidt_norm_squared(&f, &g) > MAX_NORM_FACTOR * Q as f64 {
        return false;
    }
    let capital_f = signed_coefficients(body, 2 * N * F_G_BITS, CAPITAL_F_BITS);

    let roots = roots_of_unity();
    let f_values = evaluate(&f, &roots);
    if f_values.contains(&0) {
        return false;
    }
    let g_values = evaluate(&g, &roots);
    let capital_f_values = evaluate(&capital_f, &roots);
    let capital_g_values = Zeroizing::new(
        f_values
            .iter()
            .zip(g_values.iter().zip(capital_f_values.iter()))
            .map(|(&fv, (&gv, &cfv))| gv * cfv % Q * pow_mod(fv, Q - 2) % Q)
            .collect::<Vec<i64>>(),
    );
    let capital_g = interpolate_balanced(&capital_g_values, &roots);

    let f_times_capital_g = negacyclic_mul(&f, &capital_g);
    let g_times_capital_f = negacyclic_mul(&g, &capital_f);
    f_times_capital_g
        .iter()
        .zip(g_times_capital_f.iter())
        .enumerate()
        .all(|(i, (left, right))| left - right == if i == 0 { Q } else { 0 })
}

#[cfg(test)]
mod tests {
    use fn_dsa::{sign_key_size, SigningKey, SigningKeyStandard};

    use super::*;
    use crate::error::SignerError;
    use crate::pqc::{Falcon512Signer, PQC_SEED_LEN};

    const SEED: [u8; PQC_SEED_LEN] = [42u8; PQC_SEED_LEN];

    fn keygen(seed: &[u8; PQC_SEED_LEN]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(super::super::keygen(seed).to_vec())
    }

    #[test]
    fn psi_is_a_primitive_1024th_root_of_unity() {
        assert_eq!(pow_mod(PSI, N as i64), Q - 1);
    }

    #[test]
    fn decodable_non_ntru_keys_are_rejected() {
        let mut flipped = keygen(&SEED).to_vec();
        flipped[100] ^= 1;
        assert!(SigningKeyStandard::decode(&flipped).is_some());

        let mut zeroed = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
        zeroed[0] = 0x59;

        let mut long_basis = zeroed.clone();
        long_basis[1] = 2 << 2;
        long_basis[1 + N * F_G_BITS / 8] = 0b111111 << 2;
        long_basis[1 + 2 * N * F_G_BITS / 8] = 127;
        assert!(SigningKeyStandard::decode(&long_basis).is_some());

        for key in [flipped, zeroed, long_basis] {
            assert!(matches!(
                Falcon512Signer::from_bytes(&key),
                Err(SignerError::InvalidPrivateKey(_))
            ));
        }
    }
}
