//! Experimental post-quantum signers. See `README.md` in this directory.

#[cfg(any(feature = "aws_kms_pqc", feature = "gcp_kms_pqc"))]
use fips204::{
    ml_dsa_44::{PublicKey, PK_LEN, SIG_LEN},
    traits::{SerDes, Verifier},
};

#[cfg(any(feature = "aws_kms_pqc", feature = "gcp_kms_pqc"))]
use crate::error::SignerError;

#[cfg(feature = "aws_kms_pqc")]
mod aws_kms;
#[cfg(feature = "memory_pqc")]
mod falcon512;
#[cfg(feature = "gcp_kms_pqc")]
mod gcp_kms;
#[cfg(feature = "memory_pqc")]
mod memory;
#[cfg(feature = "memory_pqc")]
mod mldsa44;

#[cfg(feature = "aws_kms_pqc")]
pub use aws_kms::{AwsKmsPqcSigner, AwsKmsPqcSignerConfig};
#[cfg(feature = "memory_pqc")]
pub use falcon512::Falcon512Signer;
#[cfg(feature = "gcp_kms_pqc")]
pub use gcp_kms::{GcpKmsPqcSigner, GcpKmsPqcSignerConfig};
#[cfg(feature = "memory_pqc")]
pub use memory::MemoryPqcSigner;
#[cfg(feature = "memory_pqc")]
pub use mldsa44::MlDsa44Signer;

pub const PQC_SEED_LEN: usize = 32;
pub const MLDSA44_PUBLIC_KEY_LEN: usize = 1312;
pub const MLDSA44_SIGNATURE_LEN: usize = 2420;
pub const FALCON512_PUBLIC_KEY_LEN: usize = 897;
pub const FALCON512_SIGNATURE_LEN: usize = 666;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqcScheme {
    MlDsa44,
    Falcon512,
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqcSignature {
    MlDsa44([u8; MLDSA44_SIGNATURE_LEN]),
    Falcon512([u8; FALCON512_SIGNATURE_LEN]),
}

impl PqcSignature {
    pub fn scheme(&self) -> PqcScheme {
        match self {
            Self::MlDsa44(_) => PqcScheme::MlDsa44,
            Self::Falcon512(_) => PqcScheme::Falcon512,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::MlDsa44(bytes) => bytes,
            Self::Falcon512(bytes) => bytes,
        }
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqcPublicKey {
    MlDsa44([u8; MLDSA44_PUBLIC_KEY_LEN]),
    Falcon512([u8; FALCON512_PUBLIC_KEY_LEN]),
}

impl PqcPublicKey {
    pub fn scheme(&self) -> PqcScheme {
        match self {
            Self::MlDsa44(_) => PqcScheme::MlDsa44,
            Self::Falcon512(_) => PqcScheme::Falcon512,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::MlDsa44(bytes) => bytes,
            Self::Falcon512(bytes) => bytes,
        }
    }
}

#[cfg(any(feature = "aws_kms_pqc", feature = "gcp_kms_pqc"))]
pub(crate) fn parse_mldsa44_public_key(
    raw: [u8; MLDSA44_PUBLIC_KEY_LEN],
) -> Result<PublicKey, SignerError> {
    const _: () = assert!(PK_LEN == MLDSA44_PUBLIC_KEY_LEN && SIG_LEN == MLDSA44_SIGNATURE_LEN);

    PublicKey::try_from_bytes(raw)
        .map_err(|_| SignerError::InvalidPublicKey("Invalid ML-DSA-44 public key".to_string()))
}

#[cfg(any(feature = "aws_kms_pqc", feature = "gcp_kms_pqc"))]
pub(crate) fn verify_mldsa44_signature(
    verifying_key: &PublicKey,
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<PqcSignature, SignerError> {
    let signature: [u8; MLDSA44_SIGNATURE_LEN] = signature_bytes.try_into().map_err(|_| {
        SignerError::SigningFailed(format!(
            "ML-DSA-44 signature must be {MLDSA44_SIGNATURE_LEN} bytes, got {}",
            signature_bytes.len()
        ))
    })?;

    if !verifying_key.verify(message, &signature, &[]) {
        return Err(SignerError::SigningFailed(
            "Signature verification failed: the returned signature does not match the public key"
                .to_string(),
        ));
    }

    Ok(PqcSignature::MlDsa44(signature))
}

#[cfg(all(test, feature = "_pqc"))]
pub(crate) mod test_verify {
    use fips204::ml_dsa_44::PublicKey;
    use fips204::traits::{SerDes, Verifier};
    use solana_falcon512::{Falcon512Pubkey, Falcon512Signature};
    pub use vector_interface::{signed, SIGNED_LEN, SIGNED_PREFIX};

    use super::PqcScheme;

    pub const DIGEST_LEN: usize = SIGNED_LEN - SIGNED_PREFIX.len();

    #[derive(Debug, PartialEq, Eq)]
    pub struct SignatureInvalid;

    pub fn verify_signature(
        scheme: PqcScheme,
        public_key: &[u8],
        digest: &[u8; DIGEST_LEN],
        signature: &[u8],
    ) -> Result<(), SignatureInvalid> {
        let message = signed(digest);
        let valid = match scheme {
            PqcScheme::MlDsa44 => {
                let key = public_key
                    .try_into()
                    .ok()
                    .and_then(|key| PublicKey::try_from_bytes(key).ok());
                let signature = signature.try_into().ok();
                key.zip(signature)
                    .is_some_and(|(key, signature)| key.verify(&message, &signature, &[]))
            }
            PqcScheme::Falcon512 => {
                let key = public_key
                    .try_into()
                    .ok()
                    .map(Falcon512Pubkey::<false>::from_bytes);
                let signature = Falcon512Signature::try_from_slice(signature).ok();
                key.zip(signature)
                    .is_some_and(|(key, signature)| signature.verify(&message, &key))
            }
        };
        valid.then_some(()).ok_or(SignatureInvalid)
    }
}
