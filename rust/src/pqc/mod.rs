//! Experimental post-quantum signers. See `README.md` in this directory.

#[cfg(feature = "pqc_falcon512")]
mod falcon512;
#[cfg(feature = "pqc_mldsa44")]
mod mldsa44;

#[cfg(feature = "pqc_falcon512")]
pub use falcon512::Falcon512Signer;
#[cfg(feature = "pqc_mldsa44")]
pub use mldsa44::MlDsa44Signer;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqcScheme {
    MlDsa44,
    Falcon512,
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqcSignature {
    MlDsa44([u8; 2420]),
    Falcon512([u8; 666]),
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
    MlDsa44([u8; 1312]),
    Falcon512([u8; 897]),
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
