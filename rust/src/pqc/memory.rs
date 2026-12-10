use async_trait::async_trait;
use zeroize::Zeroizing;

use super::{Falcon512Signer, MlDsa44Signer, PqcPublicKey, PqcScheme, PqcSignature, PQC_SEED_LEN};
use crate::error::SignerError;
use crate::traits::PqcSigner;

#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum MemoryPqcSigner {
    MlDsa44(MlDsa44Signer),
    Falcon512(Falcon512Signer),
}

impl MemoryPqcSigner {
    pub fn generate(scheme: PqcScheme) -> (Self, Zeroizing<[u8; PQC_SEED_LEN]>) {
        match scheme {
            PqcScheme::MlDsa44 => {
                let (signer, seed) = MlDsa44Signer::generate();
                (Self::MlDsa44(signer), seed)
            }
            PqcScheme::Falcon512 => {
                let (signer, seed) = Falcon512Signer::generate();
                (Self::Falcon512(signer), seed)
            }
        }
    }

    pub fn from_seed(scheme: PqcScheme, seed: &[u8; PQC_SEED_LEN]) -> Self {
        match scheme {
            PqcScheme::MlDsa44 => Self::MlDsa44(MlDsa44Signer::from_seed(seed)),
            PqcScheme::Falcon512 => Self::Falcon512(Falcon512Signer::from_seed(seed)),
        }
    }

    /// Accepts a 32-byte seed or the scheme's full secret key.
    pub fn from_bytes(scheme: PqcScheme, bytes: &[u8]) -> Result<Self, SignerError> {
        Ok(match scheme {
            PqcScheme::MlDsa44 => Self::MlDsa44(MlDsa44Signer::from_bytes(bytes)?),
            PqcScheme::Falcon512 => Self::Falcon512(Falcon512Signer::from_bytes(bytes)?),
        })
    }
}

#[async_trait]
impl PqcSigner for MemoryPqcSigner {
    fn pqc_public_key(&self) -> PqcPublicKey {
        match self {
            Self::MlDsa44(signer) => signer.pqc_public_key(),
            Self::Falcon512(signer) => signer.pqc_public_key(),
        }
    }

    async fn sign_pqc(&self, message: &[u8]) -> Result<PqcSignature, SignerError> {
        match self {
            Self::MlDsa44(signer) => signer.sign_pqc(message).await,
            Self::Falcon512(signer) => signer.sign_pqc(message).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; PQC_SEED_LEN] = [42u8; PQC_SEED_LEN];

    #[tokio::test]
    async fn scheme_selects_backend() {
        for scheme in [PqcScheme::MlDsa44, PqcScheme::Falcon512] {
            let signer = MemoryPqcSigner::from_bytes(scheme, &SEED).unwrap();
            assert_eq!(signer.pqc_public_key().scheme(), scheme);
            assert_eq!(signer.sign_pqc(b"msg").await.unwrap().scheme(), scheme);
            assert_eq!(
                signer.pqc_public_key(),
                MemoryPqcSigner::from_seed(scheme, &SEED).pqc_public_key()
            );
        }
    }

    #[test]
    fn generated_seed_rebuilds_same_key() {
        for scheme in [PqcScheme::MlDsa44, PqcScheme::Falcon512] {
            let (signer, seed) = MemoryPqcSigner::generate(scheme);
            assert_eq!(
                signer.pqc_public_key(),
                MemoryPqcSigner::from_seed(scheme, &seed).pqc_public_key()
            );
        }
    }
}
