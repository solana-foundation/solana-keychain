use async_trait::async_trait;
use fips204::ml_dsa_44::{PrivateKey, KG, PK_LEN, SIG_LEN, SK_LEN};
use fips204::traits::{KeyGen, SerDes, Signer};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use super::{
    PqcPublicKey, PqcSignature, MLDSA44_PUBLIC_KEY_LEN, MLDSA44_SIGNATURE_LEN, PQC_SEED_LEN,
};
use crate::error::SignerError;
use crate::traits::PqcSigner;

const _: () = assert!(PK_LEN == MLDSA44_PUBLIC_KEY_LEN && SIG_LEN == MLDSA44_SIGNATURE_LEN);

pub struct MlDsa44Signer {
    secret_key: PrivateKey,
    public_key: [u8; PK_LEN],
}

impl std::fmt::Debug for MlDsa44Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsa44Signer").finish_non_exhaustive()
    }
}

impl MlDsa44Signer {
    pub fn generate() -> (Self, Zeroizing<[u8; PQC_SEED_LEN]>) {
        let mut seed = Zeroizing::new([0u8; PQC_SEED_LEN]);
        OsRng.fill_bytes(seed.as_mut());
        (Self::from_seed(&seed), seed)
    }

    pub fn from_seed(seed: &[u8; PQC_SEED_LEN]) -> Self {
        let (_, secret_key) = KG::keygen_from_seed(seed);
        Self::from_secret_key(secret_key)
    }

    /// Accepts a seed or a FIPS 204 secret key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SignerError> {
        if bytes.len() == PQC_SEED_LEN {
            let mut seed = Zeroizing::new([0u8; PQC_SEED_LEN]);
            seed.copy_from_slice(bytes);
            return Ok(Self::from_seed(&seed));
        }
        if bytes.len() != SK_LEN {
            return Err(SignerError::InvalidPrivateKey(format!(
                "ML-DSA-44 key must be {PQC_SEED_LEN} or {SK_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let mut raw = Zeroizing::new([0u8; SK_LEN]);
        raw.copy_from_slice(bytes);
        let secret_key = PrivateKey::try_from_bytes(*raw).map_err(|_| {
            SignerError::InvalidPrivateKey("Invalid ML-DSA-44 secret key".to_string())
        })?;
        Ok(Self::from_secret_key(secret_key))
    }

    fn from_secret_key(secret_key: PrivateKey) -> Self {
        let public_key = secret_key.get_public_key().into_bytes();
        Self {
            secret_key,
            public_key,
        }
    }
}

#[async_trait]
impl PqcSigner for MlDsa44Signer {
    fn pqc_public_key(&self) -> PqcPublicKey {
        PqcPublicKey::MlDsa44(self.public_key)
    }

    async fn sign_pqc(&self, message: &[u8]) -> Result<PqcSignature, SignerError> {
        self.secret_key
            .try_sign(message, &[])
            .map(PqcSignature::MlDsa44)
            .map_err(|_| SignerError::SigningFailed("ML-DSA-44 signing failed".to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqc::PqcScheme;
    use vector_core::{signed, verify_signature, VerifyError, MLDSA44, SIGNED_LEN, SIGNED_PREFIX};

    const DIGEST_LEN: usize = SIGNED_LEN - SIGNED_PREFIX.len();
    const DIGEST: [u8; DIGEST_LEN] = [7u8; DIGEST_LEN];
    const SEED: [u8; PQC_SEED_LEN] = [42u8; PQC_SEED_LEN];

    async fn sign_digest(signer: &MlDsa44Signer, digest: &[u8; DIGEST_LEN]) -> PqcSignature {
        signer.sign_pqc(&signed(digest)).await.unwrap()
    }

    fn verify(
        public_key: &PqcPublicKey,
        digest: &[u8; DIGEST_LEN],
        signature: &PqcSignature,
    ) -> Result<(), VerifyError> {
        verify_signature(
            &MLDSA44,
            public_key.as_bytes(),
            digest,
            signature.as_bytes(),
        )
    }

    #[tokio::test]
    async fn signature_verifies_with_vector_core() {
        let signer = MlDsa44Signer::from_seed(&SEED);
        let signature = sign_digest(&signer, &DIGEST).await;
        let public_key = signer.pqc_public_key();

        assert_eq!(signature.scheme(), PqcScheme::MlDsa44);
        assert_eq!(public_key.scheme(), PqcScheme::MlDsa44);
        assert_eq!(signature.as_bytes().len(), MLDSA44.signature_len);
        assert_eq!(public_key.as_bytes().len(), MLDSA44.identity_len);
        assert_eq!(verify(&public_key, &DIGEST, &signature), Ok(()));
    }

    #[tokio::test]
    async fn message_is_signed_as_given() {
        let signer = MlDsa44Signer::from_seed(&SEED);
        let signature = signer.sign_pqc(&DIGEST).await.unwrap();
        assert_eq!(
            verify(&signer.pqc_public_key(), &DIGEST, &signature),
            Err(VerifyError::SignatureInvalid)
        );
    }

    #[tokio::test]
    async fn signature_rejected_for_other_digest_or_key() {
        let signer = MlDsa44Signer::from_seed(&SEED);
        let signature = sign_digest(&signer, &DIGEST).await;
        let other = MlDsa44Signer::from_seed(&[1u8; PQC_SEED_LEN]);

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
        let (_, secret_key) = KG::keygen_from_seed(&SEED);
        let secret_key_bytes = secret_key.into_bytes();
        let expected = MlDsa44Signer::from_seed(&SEED).pqc_public_key();

        let from_secret_key = MlDsa44Signer::from_bytes(&secret_key_bytes).unwrap();
        assert_eq!(from_secret_key.pqc_public_key(), expected);
        assert_eq!(
            MlDsa44Signer::from_bytes(&SEED).unwrap().pqc_public_key(),
            expected
        );

        let signature = sign_digest(&from_secret_key, &DIGEST).await;
        assert_eq!(verify(&expected, &DIGEST, &signature), Ok(()));
    }

    #[test]
    fn from_seed_is_deterministic() {
        assert_eq!(
            MlDsa44Signer::from_seed(&SEED).pqc_public_key(),
            MlDsa44Signer::from_seed(&SEED).pqc_public_key()
        );
        assert_ne!(
            MlDsa44Signer::from_seed(&SEED).pqc_public_key(),
            MlDsa44Signer::from_seed(&[1u8; PQC_SEED_LEN]).pqc_public_key()
        );
    }

    #[test]
    fn generate_returns_its_seed() {
        let (signer, seed) = MlDsa44Signer::generate();
        assert_eq!(
            signer.pqc_public_key(),
            MlDsa44Signer::from_seed(&seed).pqc_public_key()
        );
    }

    #[test]
    fn wrong_lengths_are_rejected() {
        for len in [0, 31, 33, SK_LEN - 1, SK_LEN + 1] {
            let error = MlDsa44Signer::from_bytes(&vec![1u8; len]).unwrap_err();
            assert!(matches!(error, SignerError::InvalidPrivateKey(_)), "{len}");
        }
    }

    #[test]
    fn debug_prints_no_key_material() {
        let signer = MlDsa44Signer::from_seed(&SEED);
        assert_eq!(format!("{signer:?}"), "MlDsa44Signer { .. }");
    }
}
