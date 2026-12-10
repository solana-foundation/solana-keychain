//! Experimental Vector account signer. See `README.md` in this directory.

use std::sync::Arc;

use solana_sdk_v4::message::v1::{Message as V1Message, MAX_TRANSACTION_SIZE};
use vector_core::{
    advance_message, create_multi_advance_instruction, create_multi_passthrough_instruction,
    find_system_pda, find_vector_pda, signed, signer_digest, verify_advance, AdvanceEntry,
    AdvanceSigner, PassthroughSigner, Scheme, SignerNonce, FALCON512, MLDSA44, NEVER_EXPIRES,
    PROGRAM_ID,
};

use crate::error::SignerError;
use crate::pqc::{PqcPublicKey, PqcScheme};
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
    scheme: &'static Scheme,
    vector_pda: Pubkey,
    system_pda: Pubkey,
    nonce_source: Arc<dyn VectorNonceSource>,
    expiry: VectorExpiry,
}

impl<S: PqcSigner> std::fmt::Debug for VectorSigner<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VectorSigner")
            .field("vector_pda", &self.vector_pda)
            .finish_non_exhaustive()
    }
}

pub(crate) fn vector_scheme(scheme: PqcScheme) -> &'static Scheme {
    match scheme {
        PqcScheme::MlDsa44 => &MLDSA44,
        PqcScheme::Falcon512 => &FALCON512,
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

impl<S: PqcSigner> VectorSigner<S> {
    pub fn from_config(config: VectorSignerConfig<S>) -> Result<Self, SignerError> {
        let identity = config.signer.pqc_public_key();
        let scheme = vector_scheme(identity.scheme());
        let (vector_pda, _) = find_vector_pda(scheme, identity.as_bytes());
        let (system_pda, _) = find_system_pda(&vector_pda);

        Ok(Self {
            signer: config.signer,
            identity,
            scheme,
            vector_pda,
            system_pda,
            nonce_source: config.nonce_source,
            expiry: config.expiry,
        })
    }

    /// The vector account's system PDA, which a `Passthrough` can sign as for
    /// what only a System-owned account can do, such as a System transfer.
    pub fn system_address(&self) -> Pubkey {
        self.system_pda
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
        let fee_payer = message.account_keys[0];
        if fee_payer == self.vector_pda || fee_payer == self.system_pda {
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
        let signs_as = |address: &Pubkey| {
            instructions
                .iter()
                .flat_map(|ix| &ix.accounts)
                .any(|meta| meta.pubkey == *address && meta.is_signer)
        };
        let mut passthrough_signers = Vec::with_capacity(2);
        if signs_as(&self.vector_pda) {
            passthrough_signers.push(PassthroughSigner::vector(
                self.scheme,
                self.identity.as_bytes(),
            ));
        }
        if signs_as(&self.system_pda) {
            passthrough_signers.push(PassthroughSigner::system(
                self.scheme,
                self.identity.as_bytes(),
            ));
        }
        if passthrough_signers.is_empty() {
            return Err(rejected(
                "neither the Vector account nor its system PDA signs any instruction",
            ));
        }

        let state = self.nonce_source.vector_state(&self.vector_pda).await?;
        let valid_until = match self.expiry {
            VectorExpiry::ValidForSlots(slots) => state
                .slot
                .checked_add(slots)
                .ok_or_else(|| SignerError::ConfigError("expiry slot overflows".to_string()))?,
            VectorExpiry::Never => NEVER_EXPIRES,
        };

        let passthrough = create_multi_passthrough_instruction(&passthrough_signers, &instructions);
        let advance_signer = AdvanceSigner::new(self.scheme, self.identity.as_bytes());
        let advance_digest = signer_digest(
            &advance_message(
                valid_until,
                &[advance_signer],
                &[],
                std::slice::from_ref(&passthrough),
                Some(&fee_payer),
            ),
            &state.nonce,
            &self.vector_pda,
            &[],
        );
        let signature = self.signer.sign_pqc(&signed(&advance_digest)).await?;
        if signature.scheme() != self.identity.scheme() {
            return Err(SignerError::SigningFailed(
                "PQC signer returned a signature of another scheme".to_string(),
            ));
        }
        let advance = create_multi_advance_instruction(
            valid_until,
            &[(advance_signer, signature.as_bytes())],
        );

        let rewritten = V1Message::try_compile_with_config(
            &fee_payer,
            &[advance.clone(), passthrough],
            message.lifetime_specifier,
            message.config,
        )
        .map_err(|_| rejected("the rewritten transaction does not compile"))?;
        rewritten
            .validate()
            .map_err(|_| rejected("the rewritten transaction exceeds V1 limits"))?;

        let placed = decompile(&rewritten);
        let [placed_advance, placed_passthrough] = placed.as_slice() else {
            return Err(rejected(
                "the rewritten transaction has an unexpected shape",
            ));
        };
        let same_accounts = placed_advance
            .accounts
            .iter()
            .map(|meta| meta.pubkey)
            .eq(advance.accounts.iter().map(|meta| meta.pubkey));
        if placed_advance.program_id != PROGRAM_ID
            || placed_advance.data != advance.data
            || !same_accounts
        {
            return Err(rejected(
                "the rewritten Advance differs from the signed one",
            ));
        }
        verify_advance(
            valid_until,
            &[AdvanceEntry::new(
                advance_signer,
                SignerNonce::Vector(state.nonce),
                signature.as_bytes(),
            )],
            &[],
            std::slice::from_ref(placed_passthrough),
            Some(&fee_payer),
            None,
        )
        .map_err(|_| {
            SignerError::SigningFailed(
                "Vector signature does not verify over the rewritten transaction".to_string(),
            )
        })?;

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
        self.vector_pda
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
