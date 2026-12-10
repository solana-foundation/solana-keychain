//! Falcon-512 signer holding its secret key in memory.

use async_trait::async_trait;
use falcon_rust::falcon512::{self, PublicKey, SecretKey};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use super::{PqcPublicKey, PqcSignature};
use crate::error::SignerError;
use crate::traits::PqcSigner;

const SECRET_KEY_LEN: usize = 1281;
const PUBLIC_KEY_LEN: usize = 897;
const SIGNATURE_LEN: usize = 666;
const PADDED_SIGNATURE_HEADER: u8 = 0x39;

pub struct Falcon512Signer {
    secret_key: SecretKey,
    public_key: [u8; PUBLIC_KEY_LEN],
}

impl std::fmt::Debug for Falcon512Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Falcon512Signer").finish_non_exhaustive()
    }
}

impl Falcon512Signer {
    /// Generates a key from OS randomness and returns the seed it was derived from.
    pub fn generate() -> (Self, Zeroizing<[u8; 32]>) {
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(seed.as_mut());
        (Self::from_seed(&seed), seed)
    }

    /// Expands `seed` the way `falcon-rust` does; other Falcon implementations derive different keys.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self::from_secret_key(SecretKey::generate_from_seed(*seed))
    }

    /// Accepts a 32-byte seed or a 1,281-byte Falcon-512 secret key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SignerError> {
        if bytes.len() == 32 {
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(bytes);
            return Ok(Self::from_seed(&seed));
        }
        if bytes.len() != SECRET_KEY_LEN {
            return Err(SignerError::InvalidPrivateKey(format!(
                "Falcon-512 key must be 32 or {SECRET_KEY_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let invalid =
            || SignerError::InvalidPrivateKey("Invalid Falcon-512 secret key".to_string());
        if !is_short_ntru_basis(bytes) {
            return Err(invalid());
        }
        SecretKey::from_bytes(bytes)
            .map(Self::from_secret_key)
            .map_err(|_| invalid())
    }

    fn from_secret_key(secret_key: SecretKey) -> Self {
        let mut public_key = [0u8; PUBLIC_KEY_LEN];
        public_key.copy_from_slice(&PublicKey::from_secret_key(&secret_key).to_bytes());
        Self {
            secret_key,
            public_key,
        }
    }
}

const N: usize = 512;
const Q: i64 = 12289;
const PSI: i64 = 49;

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

/// `falcon-rust` accepts any well-formed 1,281-byte encoding, then hangs signing or panics on
/// an invalid (bit-flipped, zeroed) key, so the NTRU equation is checked first.
fn is_short_ntru_basis(secret_key: &[u8]) -> bool {
    let body = &secret_key[1..];
    let f = signed_coefficients(body, 0, 6);
    let g = signed_coefficients(body, N * 6, 6);
    if gram_schmidt_norm_squared(&f, &g) > 1.3689 * Q as f64 {
        return false;
    }
    let capital_f = signed_coefficients(body, N * 12, 8);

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

fn pad_signature(compressed: &[u8]) -> Result<[u8; SIGNATURE_LEN], SignerError> {
    if compressed.len() > SIGNATURE_LEN {
        return Err(SignerError::SigningFailed(format!(
            "Falcon-512 signature is {} bytes, longer than {SIGNATURE_LEN}",
            compressed.len()
        )));
    }
    let mut padded = [0u8; SIGNATURE_LEN];
    padded[..compressed.len()].copy_from_slice(compressed);
    padded[0] = PADDED_SIGNATURE_HEADER;
    Ok(padded)
}

#[async_trait]
impl PqcSigner for Falcon512Signer {
    fn pqc_public_key(&self) -> PqcPublicKey {
        PqcPublicKey::Falcon512(self.public_key)
    }

    async fn sign_pqc(&self, message: &[u8]) -> Result<PqcSignature, SignerError> {
        let signature = falcon512::sign(message, &self.secret_key);
        pad_signature(&signature.to_bytes()).map(PqcSignature::Falcon512)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqc::PqcScheme;
    use vector_core::{signed, verify_signature, VerifyError, FALCON512};

    const DIGEST: [u8; 32] = [7u8; 32];
    const SEED: [u8; 32] = [42u8; 32];

    async fn sign_digest(signer: &Falcon512Signer, digest: &[u8; 32]) -> PqcSignature {
        signer.sign_pqc(&signed(digest)).await.unwrap()
    }

    fn verify(
        public_key: &PqcPublicKey,
        digest: &[u8; 32],
        signature: &PqcSignature,
    ) -> Result<(), VerifyError> {
        verify_signature(
            &FALCON512,
            public_key.as_bytes(),
            digest,
            signature.as_bytes(),
        )
    }

    #[tokio::test]
    async fn signatures_verify_with_vector_core() {
        let signer = Falcon512Signer::from_seed(&SEED);
        let public_key = signer.pqc_public_key();
        assert_eq!(public_key.scheme(), PqcScheme::Falcon512);
        assert_eq!(public_key.as_bytes().len(), 897);

        for i in 0..100u8 {
            let digest = [i; 32];
            let signature = sign_digest(&signer, &digest).await;
            assert_eq!(signature.scheme(), PqcScheme::Falcon512);
            assert_eq!(signature.as_bytes().len(), 666);
            assert_eq!(signature.as_bytes()[0], 0x39);
            assert_eq!(verify(&public_key, &digest, &signature), Ok(()), "{i}");
        }
    }

    #[tokio::test]
    async fn message_is_signed_as_given() {
        let signer = Falcon512Signer::from_seed(&SEED);
        let signature = signer.sign_pqc(&DIGEST).await.unwrap();
        assert_eq!(
            verify(&signer.pqc_public_key(), &DIGEST, &signature),
            Err(VerifyError::SignatureInvalid)
        );
    }

    #[tokio::test]
    async fn signature_rejected_for_other_digest_or_key() {
        let signer = Falcon512Signer::from_seed(&SEED);
        let signature = sign_digest(&signer, &DIGEST).await;
        let other = Falcon512Signer::from_seed(&[1u8; 32]);

        assert_eq!(
            verify(&signer.pqc_public_key(), &[8u8; 32], &signature),
            Err(VerifyError::SignatureInvalid)
        );
        assert_eq!(
            verify(&other.pqc_public_key(), &DIGEST, &signature),
            Err(VerifyError::SignatureInvalid)
        );
    }

    #[tokio::test]
    async fn full_secret_key_matches_seed() {
        let secret_key_bytes = SecretKey::generate_from_seed(SEED).to_bytes();
        assert_eq!(secret_key_bytes.len(), SECRET_KEY_LEN);
        let expected = Falcon512Signer::from_seed(&SEED).pqc_public_key();

        let from_secret_key = Falcon512Signer::from_bytes(&secret_key_bytes).unwrap();
        assert_eq!(from_secret_key.pqc_public_key(), expected);
        assert_eq!(
            Falcon512Signer::from_bytes(&SEED).unwrap().pqc_public_key(),
            expected
        );

        let signature = sign_digest(&from_secret_key, &DIGEST).await;
        assert_eq!(verify(&expected, &DIGEST, &signature), Ok(()));
    }

    #[test]
    fn from_seed_is_deterministic() {
        assert_eq!(
            Falcon512Signer::from_seed(&SEED).pqc_public_key(),
            Falcon512Signer::from_seed(&SEED).pqc_public_key()
        );
        assert_ne!(
            Falcon512Signer::from_seed(&SEED).pqc_public_key(),
            Falcon512Signer::from_seed(&[1u8; 32]).pqc_public_key()
        );
    }

    #[test]
    fn generate_returns_its_seed() {
        let (signer, seed) = Falcon512Signer::generate();
        assert_eq!(
            signer.pqc_public_key(),
            Falcon512Signer::from_seed(&seed).pqc_public_key()
        );
    }

    #[test]
    fn wrong_lengths_and_invalid_keys_are_rejected() {
        for len in [0, 31, 33, SECRET_KEY_LEN - 1, SECRET_KEY_LEN + 1] {
            let error = Falcon512Signer::from_bytes(&vec![1u8; len]).unwrap_err();
            assert!(matches!(error, SignerError::InvalidPrivateKey(_)), "{len}");
        }
        let error = Falcon512Signer::from_bytes(&[0u8; SECRET_KEY_LEN]).unwrap_err();
        assert!(matches!(error, SignerError::InvalidPrivateKey(_)));
    }

    #[test]
    fn pad_signature_pads_and_rejects_oversized() {
        let padded = pad_signature(&[0x59, 1, 2, 3]).unwrap();
        assert_eq!(padded[..4], [0x39, 1, 2, 3]);
        assert!(padded[4..].iter().all(|&b| b == 0));

        assert!(matches!(
            pad_signature(&[0u8; SIGNATURE_LEN + 1]),
            Err(SignerError::SigningFailed(_))
        ));
    }

    #[test]
    fn debug_prints_no_key_material() {
        let signer = Falcon512Signer::from_seed(&SEED);
        assert_eq!(format!("{signer:?}"), "Falcon512Signer { .. }");
    }

    #[test]
    fn psi_is_a_primitive_1024th_root_of_unity() {
        assert_eq!(pow_mod(PSI, N as i64), Q - 1);
    }

    #[test]
    fn decodable_non_ntru_keys_are_rejected() {
        let mut flipped = SecretKey::generate_from_seed(SEED).to_bytes();
        flipped[100] ^= 1;
        assert!(SecretKey::from_bytes(&flipped).is_ok());

        let mut zeroed = vec![0u8; SECRET_KEY_LEN];
        zeroed[0] = 0x59;

        let mut long_basis = zeroed.clone();
        long_basis[1] = 2 << 2;
        long_basis[1 + N * 6 / 8] = 0b111111 << 2;
        long_basis[1 + N * 12 / 8] = 127;
        assert!(SecretKey::from_bytes(&long_basis).is_ok());

        for key in [flipped, zeroed, long_basis] {
            assert!(matches!(
                Falcon512Signer::from_bytes(&key),
                Err(SignerError::InvalidPrivateKey(_))
            ));
        }
    }
}
