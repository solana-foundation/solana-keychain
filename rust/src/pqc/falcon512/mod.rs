use std::sync::Mutex;

use async_trait::async_trait;
use fn_dsa::{
    sign_key_size, signature_size, vrfy_key_size, CryptoRng, KeyPairGenerator,
    KeyPairGeneratorStandard, RngCore, RngError, SigningKey, SigningKeyStandard, DOMAIN_NONE,
    FN_DSA_LOGN_512, HASH_ID_ORIGINAL_FALCON,
};
use rand_core::OsRng;
use zeroize::Zeroizing;

mod key_check;

use super::{
    PqcPublicKey, PqcSignature, FALCON512_PUBLIC_KEY_LEN, FALCON512_SIGNATURE_LEN, PQC_SEED_LEN,
};
use crate::error::SignerError;
use crate::traits::PqcSigner;
use key_check::is_short_ntru_basis;

const SECRET_KEY_LEN: usize = sign_key_size(FN_DSA_LOGN_512);
const PUBLIC_KEY_LEN: usize = vrfy_key_size(FN_DSA_LOGN_512);
const SIGNATURE_LEN: usize = signature_size(FN_DSA_LOGN_512);
const _: () =
    assert!(PUBLIC_KEY_LEN == FALCON512_PUBLIC_KEY_LEN && SIGNATURE_LEN == FALCON512_SIGNATURE_LEN);

pub struct Falcon512Signer {
    secret_key: Mutex<Box<SigningKeyStandard>>,
    public_key: [u8; PUBLIC_KEY_LEN],
}

impl std::fmt::Debug for Falcon512Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Falcon512Signer").finish_non_exhaustive()
    }
}

struct SeedRng<'a>(&'a [u8]);

impl RngCore for SeedRng<'_> {
    fn next_u32(&mut self) -> u32 {
        rand_core::impls::next_u32_via_fill(self)
    }

    fn next_u64(&mut self) -> u64 {
        rand_core::impls::next_u64_via_fill(self)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let (head, rest) = self.0.split_at(dest.len());
        dest.copy_from_slice(head);
        self.0 = rest;
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for SeedRng<'_> {}

fn keygen(seed: &[u8; PQC_SEED_LEN]) -> Zeroizing<[u8; SECRET_KEY_LEN]> {
    let mut secret_key = Zeroizing::new([0u8; SECRET_KEY_LEN]);
    let mut public_key = [0u8; PUBLIC_KEY_LEN];
    KeyPairGeneratorStandard::default().keygen(
        FN_DSA_LOGN_512,
        &mut SeedRng(seed),
        secret_key.as_mut(),
        &mut public_key,
    );
    secret_key
}

impl Falcon512Signer {
    pub fn generate() -> (Self, Zeroizing<[u8; PQC_SEED_LEN]>) {
        let mut seed = Zeroizing::new([0u8; PQC_SEED_LEN]);
        OsRng.fill_bytes(seed.as_mut());
        (Self::from_seed(&seed), seed)
    }

    /// Expands `seed` the way `fn-dsa` 0.3 does; other Falcon implementations derive different keys.
    pub fn from_seed(seed: &[u8; PQC_SEED_LEN]) -> Self {
        Self::from_secret_key(
            SigningKeyStandard::decode(keygen(seed).as_ref())
                .expect("fn-dsa keygen output always decodes"),
        )
    }

    /// Accepts a seed or a Falcon-512 secret key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SignerError> {
        if bytes.len() == PQC_SEED_LEN {
            let mut seed = Zeroizing::new([0u8; PQC_SEED_LEN]);
            seed.copy_from_slice(bytes);
            return Ok(Self::from_seed(&seed));
        }
        if bytes.len() != SECRET_KEY_LEN {
            return Err(SignerError::InvalidPrivateKey(format!(
                "Falcon-512 key must be {PQC_SEED_LEN} or {SECRET_KEY_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let invalid =
            || SignerError::InvalidPrivateKey("Invalid Falcon-512 secret key".to_string());
        if !is_short_ntru_basis(bytes) {
            return Err(invalid());
        }
        SigningKeyStandard::decode(bytes)
            .map(Self::from_secret_key)
            .ok_or_else(invalid)
    }

    fn from_secret_key(secret_key: SigningKeyStandard) -> Self {
        let mut public_key = [0u8; PUBLIC_KEY_LEN];
        secret_key.to_verifying_key(&mut public_key);
        Self {
            secret_key: Mutex::new(Box::new(secret_key)),
            public_key,
        }
    }
}

#[async_trait]
impl PqcSigner for Falcon512Signer {
    fn pqc_public_key(&self) -> PqcPublicKey {
        PqcPublicKey::Falcon512(self.public_key)
    }

    async fn sign_pqc(&self, message: &[u8]) -> Result<PqcSignature, SignerError> {
        let mut signature = [0u8; SIGNATURE_LEN];
        self.secret_key
            .lock()
            .map_err(|_| SignerError::SigningFailed("Falcon-512 signer is poisoned".to_string()))?
            .sign(
                &mut OsRng,
                &DOMAIN_NONE,
                &HASH_ID_ORIGINAL_FALCON,
                message,
                &mut signature,
            );
        Ok(PqcSignature::Falcon512(signature))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqc::PqcScheme;
    use vector_core::{
        signed, verify_signature, VerifyError, FALCON512, SIGNED_LEN, SIGNED_PREFIX,
    };

    const DIGEST_LEN: usize = SIGNED_LEN - SIGNED_PREFIX.len();
    const DIGEST: [u8; DIGEST_LEN] = [7u8; DIGEST_LEN];
    const SEED: [u8; PQC_SEED_LEN] = [42u8; PQC_SEED_LEN];

    async fn sign_digest(signer: &Falcon512Signer, digest: &[u8; DIGEST_LEN]) -> PqcSignature {
        signer.sign_pqc(&signed(digest)).await.unwrap()
    }

    fn verify(
        public_key: &PqcPublicKey,
        digest: &[u8; DIGEST_LEN],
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
        assert_eq!(public_key.as_bytes().len(), FALCON512.identity_len);

        for i in 0..100u8 {
            let digest = [i; DIGEST_LEN];
            let signature = sign_digest(&signer, &digest).await;
            assert_eq!(signature.scheme(), PqcScheme::Falcon512);
            assert_eq!(signature.as_bytes().len(), FALCON512.signature_len);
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
        let other = Falcon512Signer::from_seed(&[1u8; PQC_SEED_LEN]);

        assert_eq!(
            verify(&signer.pqc_public_key(), &[8u8; DIGEST_LEN], &signature),
            Err(VerifyError::SignatureInvalid)
        );
        assert_eq!(
            verify(&other.pqc_public_key(), &DIGEST, &signature),
            Err(VerifyError::SignatureInvalid)
        );
    }

    #[tokio::test]
    async fn full_secret_key_matches_seed() {
        let secret_key_bytes = keygen(&SEED);
        assert_eq!(secret_key_bytes.len(), SECRET_KEY_LEN);
        let expected = Falcon512Signer::from_seed(&SEED).pqc_public_key();

        let from_secret_key = Falcon512Signer::from_bytes(secret_key_bytes.as_ref()).unwrap();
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
            Falcon512Signer::from_seed(&[1u8; PQC_SEED_LEN]).pqc_public_key()
        );
    }

    #[test]
    fn seed_expansion_matches_golden_key() {
        let signer = Falcon512Signer::from_seed(&SEED);
        let public_key = signer.pqc_public_key();
        let secret_key = keygen(&SEED);
        assert_eq!(
            public_key.as_bytes()[..16],
            [9, 107, 44, 77, 98, 187, 28, 237, 10, 81, 62, 232, 135, 43, 93, 147]
        );
        assert_eq!(
            public_key.as_bytes()[PUBLIC_KEY_LEN - 16..],
            [192, 34, 171, 40, 105, 32, 249, 131, 235, 173, 45, 72, 211, 163, 73, 237]
        );
        assert_eq!(
            secret_key[..16],
            [89, 220, 0, 0, 227, 255, 241, 244, 33, 3, 23, 192, 124, 252, 32, 129]
        );
        assert_eq!(
            secret_key[SECRET_KEY_LEN - 16..],
            [244, 234, 249, 20, 247, 244, 1, 8, 238, 1, 58, 232, 210, 31, 240, 241]
        );
        assert_eq!(
            Falcon512Signer::from_bytes(secret_key.as_ref())
                .unwrap()
                .pqc_public_key(),
            public_key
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
    fn debug_prints_no_key_material() {
        let signer = Falcon512Signer::from_seed(&SEED);
        assert_eq!(format!("{signer:?}"), "Falcon512Signer { .. }");
    }
}
