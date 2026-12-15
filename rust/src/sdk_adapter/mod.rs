//! SDK adapter layer for supporting multiple Solana SDK versions
//!
//! This module provides a unified interface over Solana SDK v3, v4, and v5,
//! abstracting away breaking changes between versions.

#[cfg(feature = "sdk-v3")]
mod v3;
#[cfg(feature = "sdk-v4")]
mod v4;
#[cfg(feature = "sdk-v5")]
mod v5;

#[cfg(feature = "sdk-v3")]
pub use v3::*;

#[cfg(feature = "sdk-v4")]
pub use v4::*;

#[cfg(feature = "sdk-v5")]
pub use v5::*;

#[cfg(any(
    all(feature = "sdk-v3", feature = "sdk-v4"),
    all(feature = "sdk-v3", feature = "sdk-v5"),
    all(feature = "sdk-v4", feature = "sdk-v5"),
))]
compile_error!("Cannot enable more than one of sdk-v3, sdk-v4, sdk-v5. Choose one.");

#[cfg(not(any(feature = "sdk-v3", feature = "sdk-v4", feature = "sdk-v5")))]
compile_error!("Must enable one of sdk-v3, sdk-v4, or sdk-v5 feature.");
