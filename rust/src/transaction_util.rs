use crate::error::SignerError;
#[cfg(any(feature = "vector", feature = "programmatic"))]
use crate::sdk_adapter::{AccountMeta, Instruction, VersionedMessage};
use crate::sdk_adapter::{Pubkey, Signature, VersionedTransaction};
use crate::traits::{SignTransactionResult, SignedTransaction};
use base64::{engine::general_purpose::STANDARD, Engine};

/// Holds the provider transaction ids cancellation prevents returning, one per
/// in-flight call.
#[cfg(any(feature = "crossmint", feature = "fordefi"))]
#[derive(Clone, Debug, Default)]
pub struct PendingTransactionId(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

#[cfg(any(feature = "crossmint", feature = "fordefi"))]
impl PendingTransactionId {
    pub fn new() -> Self {
        Self::default()
    }

    /// The most recent id left behind by a cancelled call.
    pub fn get(&self) -> Option<String> {
        self.ids().pop()
    }

    /// Every id still in flight, oldest first.
    pub fn ids(&self) -> Vec<String> {
        self.0
            .lock()
            .map(|slot| slot.clone())
            .unwrap_or_else(|_| Vec::new())
    }

    pub(crate) fn set(&self, provider_tx_id: &str) {
        if let Ok(mut slot) = self.0.lock() {
            slot.push(provider_tx_id.to_string());
        }
    }

    pub(crate) fn clear(&self, provider_tx_id: &str) {
        if let Ok(mut slot) = self.0.lock() {
            if let Some(index) = slot.iter().position(|id| id == provider_tx_id) {
                slot.remove(index);
            }
        }
    }
}

/// A UUID derived from SHA-256(message bytes), so a retry of the same bytes
/// reuses the key and the provider deduplicates the create.
#[cfg(any(feature = "crossmint", feature = "fordefi"))]
pub(crate) fn idempotency_key_from_message(message_bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(message_bytes);
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    key[6] = (key[6] & 0x0f) | 0x40;
    key[8] = (key[8] & 0x3f) | 0x80;
    let hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Classifies ambiguous creates while preserving their provider id and idempotency key.
#[cfg(any(feature = "crossmint", feature = "fordefi"))]
pub(crate) fn unconfirmed_unless_rejected(
    status: Option<u16>,
    provider_tx_id: Option<String>,
    idempotency_key: Option<&str>,
    error: SignerError,
) -> SignerError {
    if matches!(status, Some(status) if (400..500).contains(&status) && status != 408) {
        return error;
    }
    SignerError::BroadcastUnconfirmed {
        provider_tx_id,
        provider_status: status.filter(|status| *status >= 400),
        idempotency_key: idempotency_key.map(str::to_string),
        transaction_signature: None,
        detail: error.detail_string(),
    }
}

#[cfg(feature = "fireblocks")]
pub(crate) fn is_v1_message(transaction: &VersionedTransaction) -> bool {
    #[cfg(any(feature = "sdk-v4", feature = "sdk-v5"))]
    {
        matches!(
            transaction.message,
            crate::sdk_adapter::VersionedMessage::V1(_)
        )
    }
    #[cfg(not(any(feature = "sdk-v4", feature = "sdk-v5")))]
    {
        let _ = transaction;
        false
    }
}

/// Serialize a transaction to canonical wire bytes.
#[cfg(any(feature = "sdk-v4", feature = "sdk-v5"))]
pub(crate) fn serialize_wire_transaction(
    transaction: &VersionedTransaction,
) -> Result<Vec<u8>, SignerError> {
    wincode::serialize(transaction).map_err(|e| {
        SignerError::SerializationError(format!("Failed to serialize transaction: {e}"))
    })
}

#[cfg(not(any(feature = "sdk-v4", feature = "sdk-v5")))]
pub(crate) fn serialize_wire_transaction(
    transaction: &VersionedTransaction,
) -> Result<Vec<u8>, SignerError> {
    bincode::serialize(transaction).map_err(|e| {
        SignerError::SerializationError(format!("Failed to serialize transaction: {e}"))
    })
}

/// Deserialize canonical wire bytes.
#[cfg(any(feature = "sdk-v4", feature = "sdk-v5"))]
pub(crate) fn deserialize_wire_transaction(
    bytes: &[u8],
) -> Result<VersionedTransaction, SignerError> {
    wincode::deserialize(bytes).map_err(|e| {
        SignerError::SerializationError(format!("Failed to deserialize transaction: {e}"))
    })
}

#[cfg(not(any(feature = "sdk-v4", feature = "sdk-v5")))]
pub(crate) fn deserialize_wire_transaction(
    bytes: &[u8],
) -> Result<VersionedTransaction, SignerError> {
    bincode::deserialize(bytes).map_err(|e| {
        SignerError::SerializationError(format!("Failed to deserialize transaction: {e}"))
    })
}

pub struct TransactionUtil;

impl TransactionUtil {
    /// Encodes a Transaction to a base64 serialized String
    pub fn serialize_transaction(
        transaction: &VersionedTransaction,
    ) -> Result<String, SignerError> {
        Ok(STANDARD.encode(serialize_wire_transaction(transaction)?))
    }

    /// Get the position of a pubkey in the transaction's signing keypair positions.
    /// Returns the index where this signer's signature should be placed.
    pub fn get_signing_keypair_position(
        transaction: &VersionedTransaction,
        pubkey: &Pubkey,
    ) -> Result<usize, SignerError> {
        let num_required_signatures = transaction.message.header().num_required_signatures as usize;

        if transaction.message.static_account_keys().len() < num_required_signatures {
            return Err(SignerError::SigningFailed(
                "Invalid account index: not enough account keys".to_string(),
            ));
        }

        let signed_keys = &transaction.message.static_account_keys()[0..num_required_signatures];

        signed_keys.iter().position(|x| x == pubkey).ok_or_else(|| {
            SignerError::SigningFailed(format!(
                "Pubkey {} not found in transaction signers",
                pubkey
            ))
        })
    }

    /// Add a signature to the transaction at the correct position.
    pub fn add_signature_to_transaction(
        transaction: &mut VersionedTransaction,
        pubkey: &Pubkey,
        signature: Signature,
    ) -> Result<(), SignerError> {
        let position = Self::get_signing_keypair_position(transaction, pubkey)?;

        let num_required_signatures = transaction.message.header().num_required_signatures as usize;
        if transaction.signatures.len() < num_required_signatures {
            transaction
                .signatures
                .resize(num_required_signatures, Signature::default());
        }

        transaction.signatures[position] = signature;

        Ok(())
    }

    /// Returns true when all required signature slots are populated with non-default values.
    pub fn has_all_required_signatures(transaction: &VersionedTransaction) -> bool {
        let num_required_signatures = transaction.message.header().num_required_signatures as usize;
        if transaction.signatures.len() < num_required_signatures {
            return false;
        }

        transaction
            .signatures
            .iter()
            .take(num_required_signatures)
            .all(|sig| *sig != Signature::default())
    }

    /// Classify a signed transaction result based on whether all required signatures are present.
    pub fn classify_signed_transaction(
        transaction: &VersionedTransaction,
        signed_transaction: SignedTransaction,
    ) -> SignTransactionResult {
        if Self::has_all_required_signatures(transaction) {
            SignTransactionResult::Complete(signed_transaction)
        } else {
            SignTransactionResult::Partial(signed_transaction)
        }
    }
}

/// The instructions of `message` with the flags its header gives them.
/// `message` must have passed `sanitize` and have no address table lookups.
#[cfg(any(feature = "vector", feature = "programmatic"))]
pub(crate) fn decompile(message: &VersionedMessage) -> Vec<Instruction> {
    let keys = message.static_account_keys();
    let header = message.header();
    let signers = usize::from(header.num_required_signatures);
    let writable_signers = signers - usize::from(header.num_readonly_signed_accounts);
    let writable_end = keys.len() - usize::from(header.num_readonly_unsigned_accounts);
    message
        .instructions()
        .iter()
        .map(|ix| Instruction {
            program_id: keys[usize::from(ix.program_id_index)],
            accounts: ix
                .accounts
                .iter()
                .map(|&index| {
                    let index = usize::from(index);
                    AccountMeta {
                        pubkey: keys[index],
                        is_signer: index < signers,
                        is_writable: index < writable_signers
                            || (index >= signers && index < writable_end),
                    }
                })
                .collect(),
            data: ix.data.clone(),
        })
        .collect()
}

#[cfg(any(feature = "vector", feature = "programmatic"))]
pub(crate) fn same_instructions(placed: &[Instruction], built: &[Instruction]) -> bool {
    placed.len() == built.len()
        && placed.iter().zip(built).all(|(placed, built)| {
            placed.program_id == built.program_id
                && placed.data == built.data
                && placed
                    .accounts
                    .iter()
                    .map(|meta| meta.pubkey)
                    .eq(built.accounts.iter().map(|meta| meta.pubkey))
        })
}

#[cfg(test)]
mod tests;
