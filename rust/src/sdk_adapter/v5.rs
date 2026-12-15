//! Adapter for Solana SDK v5.x

#[allow(unused_imports)]
pub use solana_sdk_v5::hash::Hash;
#[allow(unused_imports)]
pub use solana_sdk_v5::instruction::{AccountMeta, Instruction};
#[allow(unused_imports)]
pub use solana_sdk_v5::message::v0::{self, MessageAddressTableLookup};
#[allow(unused_imports)]
pub use solana_sdk_v5::message::v1;
#[allow(unused_imports)]
pub use solana_sdk_v5::message::{Message, VersionedMessage};
pub use solana_sdk_v5::pubkey::Pubkey;
pub use solana_sdk_v5::signature::{Keypair, Signature};
#[allow(unused_imports)]
pub use solana_sdk_v5::signer::Signer;
#[allow(unused_imports)]
pub use solana_sdk_v5::transaction::Transaction;
pub use solana_sdk_v5::transaction::VersionedTransaction;

/// Parse a keypair from bytes (v5 adapter)
pub fn keypair_from_bytes(bytes: &[u8]) -> Result<Keypair, String> {
    Keypair::try_from(bytes).map_err(|e| format!("Invalid keypair bytes: {}", e))
}

/// Get the public key from a keypair (v5 adapter)
pub fn keypair_pubkey(keypair: &Keypair) -> Pubkey {
    keypair.pubkey()
}

/// Derive a keypair from a 32-byte seed (v5 adapter)
#[allow(dead_code)]
pub fn keypair_from_seed(seed: &[u8]) -> Result<Keypair, String> {
    solana_sdk_v5::signer::keypair::keypair_from_seed(seed).map_err(|e| e.to_string())
}

/// Sign a message with a keypair (v5 adapter)
pub fn keypair_sign_message(keypair: &Keypair, message: &[u8]) -> Signature {
    keypair.sign_message(message)
}
