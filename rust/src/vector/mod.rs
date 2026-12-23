//! Experimental Vector account signer. See `README.md` in this directory.

use std::sync::Arc;

use fips204::ml_dsa_44;
use fips204::traits::{SerDes, Verifier};
use solana_falcon512::{Falcon512Pubkey, Falcon512Signature};
use solana_sdk_v4::message::v1::{Message as V1Message, MAX_TRANSACTION_SIZE};
use vector_falcon512::Falcon512;
use vector_mldsa44::MlDsa44;
use vector_signer::{prepare, Account, Approval, Options, ID as PROGRAM_ID};

use crate::error::SignerError;
use crate::pqc::{PqcPublicKey, PqcSignature};
use crate::sdk_adapter::{
    AccountMeta, Instruction, Pubkey, Signature, VersionedMessage, VersionedTransaction,
};
use crate::traits::{ModifyingSigner, PqcSigner, SignTransactionResult, SolanaSigner};
use crate::transaction_util::{serialize_wire_transaction, TransactionUtil};

pub const DEFAULT_VALID_FOR_SLOTS: u64 = 150;

/// How long a signed `Advance` stays valid.
///
/// `Never` leaves a signed transaction that fails or is dropped valid until
/// the account's nonce moves: anyone holding its bytes can land it later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VectorExpiry {
    /// Valid through the nonce source's slot plus this many slots.
    ValidForSlots(u64),
    Never,
}

impl Default for VectorExpiry {
    fn default() -> Self {
        Self::ValidForSlots(DEFAULT_VALID_FOR_SLOTS)
    }
}

/// The on-chain state a Vector signature depends on: the account's nonce and
/// the current slot, which `ValidForSlots` counts from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VectorState {
    pub nonce: [u8; 32],
    pub slot: u64,
}

/// Supplies [`VectorState`] for a Vector account. Keychain makes no network
/// calls for Vector: back this with an RPC client, Kora, a cache or anything
/// else. It is trusted for the nonce and slot it returns.
#[async_trait::async_trait]
pub trait VectorNonceSource: Send + Sync {
    async fn vector_state(&self, vector: &Pubkey) -> Result<VectorState, SignerError>;
}

pub struct VectorSignerConfig<S: PqcSigner> {
    pub signer: S,
    pub nonce_source: Arc<dyn VectorNonceSource>,
    pub expiry: VectorExpiry,
}

/// Signs for a Vector account: a program-owned PDA controlled by a
/// post-quantum key.
///
/// [`ModifyingSigner::modify_and_sign_transaction`] wraps every instruction of
/// the caller's V1 transaction into one Vector `Passthrough`, puts a signed
/// `Advance` before it, and replaces the transaction with the result. Run it
/// before the fee payer signs and continue from the returned transaction.
pub struct VectorSigner<S: PqcSigner> {
    signer: S,
    identity: PqcPublicKey,
    account: VectorAccount,
    nonce_source: Arc<dyn VectorNonceSource>,
    expiry: VectorExpiry,
}

impl<S: PqcSigner> std::fmt::Debug for VectorSigner<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VectorSigner")
            .field("vector_pda", &self.account.address())
            .finish_non_exhaustive()
    }
}

enum VectorAccount {
    MlDsa44(Account<MlDsa44>),
    Falcon512(Account<Falcon512>),
}

impl VectorAccount {
    fn new(identity: &PqcPublicKey) -> Result<Self, SignerError> {
        Ok(match identity {
            PqcPublicKey::MlDsa44(key) => Self::MlDsa44(Account::new(MlDsa44::new(*key))),
            PqcPublicKey::Falcon512(key) => {
                Self::Falcon512(Account::new(Falcon512::try_from(key).map_err(|_| {
                    SignerError::InvalidPublicKey("Invalid Falcon-512 public key".to_string())
                })?))
            }
        })
    }

    fn address(&self) -> Pubkey {
        match self {
            Self::MlDsa44(account) => account.address(),
            Self::Falcon512(account) => account.address(),
        }
    }

    fn system_address(&self) -> Pubkey {
        match self {
            Self::MlDsa44(account) => account.system_address(),
            Self::Falcon512(account) => account.system_address(),
        }
    }

    fn at(&self, nonce: [u8; 32]) -> Approval {
        match self {
            Self::MlDsa44(account) => account.at(nonce, ()),
            Self::Falcon512(account) => account.at(nonce, ()),
        }
    }
}

fn verifies(identity: &PqcPublicKey, message: &[u8], signature: &PqcSignature) -> bool {
    match (identity, signature) {
        (PqcPublicKey::MlDsa44(key), PqcSignature::MlDsa44(signature)) => {
            ml_dsa_44::PublicKey::try_from_bytes(*key)
                .is_ok_and(|key| key.verify(message, signature, &[]))
        }
        (PqcPublicKey::Falcon512(key), PqcSignature::Falcon512(signature)) => {
            Falcon512Signature::from_ref(signature)
                .verify(message, &Falcon512Pubkey::<false>::from_bytes(*key))
        }
        _ => false,
    }
}

fn rejected(reason: &str) -> SignerError {
    SignerError::SigningFailed(format!("Vector signing rejected: {reason}"))
}

/// The instructions of `message` with the flags its header gives them.
/// `message` must have passed [`V1Message::validate`].
fn decompile(message: &V1Message) -> Vec<Instruction> {
    let keys = &message.account_keys;
    let signers = usize::from(message.header.num_required_signatures);
    let writable_signers = signers - usize::from(message.header.num_readonly_signed_accounts);
    let writable_end = keys.len() - usize::from(message.header.num_readonly_unsigned_accounts);
    message
        .instructions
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

fn same_instructions(placed: &[Instruction], signed: &[Instruction]) -> bool {
    placed.len() == signed.len()
        && placed.iter().zip(signed).all(|(placed, signed)| {
            placed.program_id == signed.program_id
                && placed.data == signed.data
                && placed
                    .accounts
                    .iter()
                    .map(|meta| meta.pubkey)
                    .eq(signed.accounts.iter().map(|meta| meta.pubkey))
        })
}

impl<S: PqcSigner> VectorSigner<S> {
    pub fn from_config(config: VectorSignerConfig<S>) -> Result<Self, SignerError> {
        let identity = config.signer.pqc_public_key();
        let account = VectorAccount::new(&identity)?;

        Ok(Self {
            signer: config.signer,
            identity,
            account,
            nonce_source: config.nonce_source,
            expiry: config.expiry,
        })
    }

    /// The vector account's system PDA, which a `Passthrough` can sign as for
    /// what only a System-owned account can do, such as a System transfer.
    pub fn system_address(&self) -> Pubkey {
        self.account.system_address()
    }

    async fn rewrite_and_sign(
        &self,
        tx: &VersionedTransaction,
    ) -> Result<VersionedTransaction, SignerError> {
        let VersionedMessage::V1(message) = &tx.message else {
            return Err(rejected("Vector signs V1 transactions only"));
        };
        message
            .validate()
            .map_err(|_| rejected("the V1 message is invalid"))?;
        let vector = self.account.address();
        let system = self.account.system_address();
        let fee_payer = message.account_keys[0];
        if fee_payer == vector || fee_payer == system {
            return Err(rejected(
                "the fee payer cannot be the Vector account or its system PDA",
            ));
        }

        let instructions = decompile(message);
        if instructions.iter().any(|ix| ix.program_id == PROGRAM_ID) {
            return Err(rejected(
                "the transaction already contains a Vector instruction",
            ));
        }
        let signs_as_vector = instructions
            .iter()
            .flat_map(|ix| &ix.accounts)
            .any(|meta| meta.is_signer && (meta.pubkey == vector || meta.pubkey == system));
        if !signs_as_vector {
            return Err(rejected(
                "neither the Vector account nor its system PDA signs any instruction",
            ));
        }

        let state = self.nonce_source.vector_state(&vector).await?;
        let valid_until = match self.expiry {
            VectorExpiry::ValidForSlots(slots) => state
                .slot
                .checked_add(slots)
                .ok_or_else(|| SignerError::ConfigError("expiry slot overflows".to_string()))?,
            VectorExpiry::Never => u64::MAX,
        };

        let options = Options {
            before: &[],
            after: &[],
            valid_until,
        };
        let prepared = prepare(
            &[self.account.at(state.nonce)],
            &fee_payer,
            &instructions,
            &options,
        )
        .map_err(|error| rejected(&error.to_string()))?;
        let [signed] = prepared.messages.as_slice() else {
            return Err(rejected("expected one message to sign"));
        };
        let signature = self.signer.sign_pqc(signed).await?;
        if !verifies(&self.identity, signed, &signature) {
            return Err(SignerError::SigningFailed(
                "Vector signature does not verify against the PQC public key".to_string(),
            ));
        }
        let wrapped = prepared
            .finish(&[signature.as_bytes()])
            .map_err(|error| rejected(&error.to_string()))?;

        let rewritten = V1Message::try_compile_with_config(
            &fee_payer,
            &wrapped,
            message.lifetime_specifier,
            message.config,
        )
        .map_err(|_| rejected("the rewritten transaction does not compile"))?;
        rewritten
            .validate()
            .map_err(|_| rejected("the rewritten transaction exceeds V1 limits"))?;
        if !same_instructions(&decompile(&rewritten), &wrapped) {
            return Err(rejected(
                "the rewritten transaction differs from the signed instructions",
            ));
        }

        let rewritten_tx = VersionedTransaction {
            signatures: vec![
                Signature::default();
                usize::from(rewritten.header.num_required_signatures)
            ],
            message: VersionedMessage::V1(rewritten),
        };
        if serialize_wire_transaction(&rewritten_tx)?.len() > MAX_TRANSACTION_SIZE {
            return Err(rejected(
                "the rewritten transaction exceeds the V1 size limit",
            ));
        }
        Ok(rewritten_tx)
    }
}

#[async_trait::async_trait]
impl<S: PqcSigner> SolanaSigner for VectorSigner<S> {
    fn pubkey(&self) -> Pubkey {
        self.account.address()
    }

    async fn sign_message(&self, _message: &[u8]) -> Result<Signature, SignerError> {
        Err(SignerError::SigningFailed(
            "Vector sign_message is not supported: a Vector account signs transactions only"
                .to_string(),
        ))
    }

    async fn is_available(&self) -> bool {
        true
    }
}

#[async_trait::async_trait]
impl<S: PqcSigner> ModifyingSigner for VectorSigner<S> {
    async fn modify_and_sign_transaction(
        &self,
        tx: &mut VersionedTransaction,
    ) -> Result<SignTransactionResult, SignerError> {
        let rewritten = self.rewrite_and_sign(tx).await?;
        let encoded = TransactionUtil::serialize_transaction(&rewritten)?;
        *tx = rewritten;
        Ok(SignTransactionResult::Partial((
            encoded,
            Signature::default(),
        )))
    }
}

#[cfg(all(test, feature = "memory_pqc"))]
mod tests;
