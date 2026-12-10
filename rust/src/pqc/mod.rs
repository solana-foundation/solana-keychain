//! Experimental post-quantum signers. See `README.md` in this directory.

#[cfg(feature = "memory_pqc")]
mod falcon512;
#[cfg(feature = "memory_pqc")]
mod memory;
#[cfg(feature = "memory_pqc")]
mod mldsa44;

#[cfg(all(test, feature = "memory_pqc"))]
mod cross_language_tests;

#[cfg(feature = "memory_pqc")]
pub use falcon512::Falcon512Signer;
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
