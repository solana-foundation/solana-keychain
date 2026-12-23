//! Experimental SPL Programmatic Signer. See `README.md` in this directory.

use std::sync::Arc;

use solana_sdk_ids::{
    bpf_loader, bpf_loader_deprecated, compute_budget, ed25519_program, native_loader,
    secp256k1_program, secp256r1_program,
};
use spl_ed25519_programmatic_signer_interface::instruction::{
    is_allowed_self_instruction, AuthoritySignature,
};
use spl_ed25519_programmatic_signer_interface::ID as PROGRAM_ID;
use spl_programmatic_signer_core::instruction::execute;
use spl_programmatic_signer_core::message::execution_message;
use spl_programmatic_signer_core::pda::ProgrammaticSigner as ProgrammaticPda;
use spl_programmatic_signer_core::state::Nonce;

use crate::error::SignerError;
use crate::sdk_adapter::{
    v0, v1, Instruction, Message, Pubkey, Signature, VersionedMessage, VersionedTransaction,
};
use crate::signature_util::verify_or_reject;
use crate::traits::{ModifyingSigner, SignTransactionResult, SolanaSigner};
use crate::transaction_util::{
    decompile, same_instructions, serialize_wire_transaction, TransactionUtil,
};

const PACKET_DATA_SIZE: usize = 1232;

const CPI_FORBIDDEN_PROGRAMS: [Pubkey; 6] = [
    native_loader::ID,
    bpf_loader::ID,
    bpf_loader_deprecated::ID,
    ed25519_program::ID,
    secp256k1_program::ID,
    secp256r1_program::ID,
];

/// The raw state of a programmatic-signer nonce account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgrammaticNonceAccount {
    pub owner: Pubkey,
    pub data: Vec<u8>,
}

/// Supplies the nonce account an `Execute` consumes. Keychain makes no network
/// calls: back this with an RPC client, a cache or anything else. The returned
/// owner, layout and authority are checked; the nonce value is trusted.
#[async_trait::async_trait]
pub trait ProgrammaticNonceSource: Send + Sync {
    async fn nonce_account(
        &self,
        address: &Pubkey,
    ) -> Result<ProgrammaticNonceAccount, SignerError>;
}

pub struct ProgrammaticSignerConfig<S: SolanaSigner> {
    /// The ed25519 key that authorizes the programmatic signer PDA.
    pub authority: S,
    /// A nonce account owned by the program whose stored authority is the PDA.
    pub nonce_account: Pubkey,
    pub nonce_source: Arc<dyn ProgrammaticNonceSource>,
}

/// Signs for an SPL Programmatic Signer PDA, a program-derived address
/// controlled by an ed25519 authority key.
///
/// [`ModifyingSigner::modify_and_sign_transaction`] wraps the instructions of
/// the caller's transaction into one `Execute` authorized by the authority's
/// signature, and replaces the transaction with the result. Only Compute Budget
/// instructions and a leading durable nonce advance stay outside it, unsigned
/// by the authority. Run it before any other signer and continue from the
/// returned transaction.
pub struct ProgrammaticSigner<S: SolanaSigner> {
    authority: S,
    pda: Pubkey,
    nonce_account: Pubkey,
    nonce_source: Arc<dyn ProgrammaticNonceSource>,
}

impl<S: SolanaSigner> std::fmt::Debug for ProgrammaticSigner<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProgrammaticSigner")
            .field("pda", &self.pda)
            .field("nonce_account", &self.nonce_account)
            .finish_non_exhaustive()
    }
}

fn rejected(reason: &str) -> SignerError {
    SignerError::SigningFailed(format!("Programmatic signing rejected: {reason}"))
}

fn validate_input(message: &VersionedMessage) -> Result<(), SignerError> {
    if message
        .address_table_lookups()
        .is_some_and(|lookups| !lookups.is_empty())
    {
        return Err(rejected(
            "address lookup tables are not supported: the authority must see every key",
        ));
    }
    message
        .sanitize()
        .map_err(|_| rejected("the message is invalid"))?;
    let is_referenced = |signer: u8| {
        message
            .instructions()
            .iter()
            .any(|ix| ix.accounts.contains(&signer))
    };
    if !(1..message.header().num_required_signatures).all(is_referenced) {
        return Err(rejected(
            "a required signer other than the fee payer is not used by any instruction",
        ));
    }
    if exceeds_size_limit(&unsigned(message.clone()))? {
        return Err(rejected("the transaction exceeds the size limit"));
    }
    Ok(())
}

fn unsigned(message: VersionedMessage) -> VersionedTransaction {
    let signatures = usize::from(message.header().num_required_signatures);
    VersionedTransaction {
        signatures: vec![Signature::default(); signatures],
        message,
    }
}

fn size_limit(message: &VersionedMessage) -> usize {
    match message {
        VersionedMessage::Legacy(_) | VersionedMessage::V0(_) => PACKET_DATA_SIZE,
        VersionedMessage::V1(_) => v1::MAX_TRANSACTION_SIZE,
    }
}

fn exceeds_size_limit(tx: &VersionedTransaction) -> Result<bool, SignerError> {
    Ok(serialize_wire_transaction(tx)?.len() > size_limit(&tx.message))
}

/// Keeps the original lifetime and, for V1, its transaction config.
fn recompile(
    original: &VersionedMessage,
    fee_payer: &Pubkey,
    instructions: &[Instruction],
) -> Result<VersionedMessage, SignerError> {
    let compile_failed = |_| rejected("the rewritten transaction does not compile");
    let rewritten = match original {
        VersionedMessage::Legacy(message) => VersionedMessage::Legacy(Message::new_with_blockhash(
            instructions,
            Some(fee_payer),
            &message.recent_blockhash,
        )),
        VersionedMessage::V0(message) => VersionedMessage::V0(
            v0::Message::try_compile(fee_payer, instructions, &[], message.recent_blockhash)
                .map_err(compile_failed)?,
        ),
        VersionedMessage::V1(message) => VersionedMessage::V1(
            v1::Message::try_compile_with_config(
                fee_payer,
                instructions,
                message.lifetime_specifier,
                message.config,
            )
            .map_err(compile_failed)?,
        ),
    };
    rewritten
        .sanitize()
        .map_err(|_| rejected("the rewritten transaction is invalid"))?;
    Ok(rewritten)
}

impl<S: SolanaSigner> ProgrammaticSigner<S> {
    pub fn from_config(config: ProgrammaticSignerConfig<S>) -> Self {
        let pda = ProgrammaticPda::derive_address(&PROGRAM_ID, &config.authority.pubkey());
        Self {
            authority: config.authority,
            pda,
            nonce_account: config.nonce_account,
            nonce_source: config.nonce_source,
        }
    }

    pub fn nonce_account(&self) -> Pubkey {
        self.nonce_account
    }

    async fn current_nonce(&self) -> Result<Nonce, SignerError> {
        let account = self.nonce_source.nonce_account(&self.nonce_account).await?;
        if account.owner != PROGRAM_ID {
            return Err(rejected(
                "the nonce account is not owned by the programmatic signer program",
            ));
        }
        let nonce = Nonce::view(&account.data)
            .map_err(|_| rejected("the nonce account is not an initialized nonce"))?;
        if nonce.authority != self.pda {
            return Err(rejected(
                "the nonce account's authority is not the programmatic signer",
            ));
        }
        Ok(nonce.clone())
    }

    async fn rewrite_and_sign(
        &self,
        tx: &VersionedTransaction,
    ) -> Result<VersionedTransaction, SignerError> {
        validate_input(&tx.message)?;
        let authority = self.authority.pubkey();
        let keys = tx.message.static_account_keys();
        let fee_payer = keys[0];
        if fee_payer == self.pda {
            return Err(rejected("the fee payer cannot be the programmatic signer"));
        }
        if keys.contains(&authority) {
            return Err(rejected(
                "the authority key cannot appear in the transaction it authorizes",
            ));
        }

        let mut instructions = decompile(&tx.message);
        if instructions
            .iter()
            .any(|ix| ix.program_id == PROGRAM_ID && !is_allowed_self_instruction(&ix.data))
        {
            return Err(rejected(
                "the transaction already invokes the programmatic signer program with an \
                 instruction Execute cannot run",
            ));
        }
        let signed_by_pda = |ix: &Instruction| {
            ix.accounts
                .iter()
                .any(|meta| meta.is_signer && meta.pubkey == self.pda)
        };
        if instructions
            .iter()
            .any(|ix| CPI_FORBIDDEN_PROGRAMS.contains(&ix.program_id))
        {
            return Err(rejected(
                "a precompile or loader instruction cannot run inside Execute",
            ));
        }
        let durable_nonce_advance = tx.uses_durable_nonce().then(|| instructions.remove(0));
        let (compute_budget, payload): (Vec<_>, Vec<_>) = instructions
            .into_iter()
            .partition(|ix| ix.program_id == compute_budget::ID);
        if durable_nonce_advance
            .iter()
            .chain(&compute_budget)
            .any(signed_by_pda)
        {
            return Err(rejected(
                "the programmatic signer cannot sign a durable nonce advance or a compute \
                 budget instruction, which stay outside Execute",
            ));
        }
        if !payload.iter().any(signed_by_pda) {
            return Err(rejected("the programmatic signer signs no instruction"));
        }

        let nonce = self.current_nonce().await?;
        let message = execution_message(
            &PROGRAM_ID,
            &self.nonce_account,
            &self.pda,
            nonce.nonce,
            &payload,
            &[authority],
        )
        .map_err(|error| rejected(&error.to_string()))?;
        let message_bytes = message.serialize();
        let signer_keys =
            &message.account_keys[..usize::from(message.header.num_required_signatures)];
        let authority_index = signer_keys
            .iter()
            .position(|key| *key == authority)
            .ok_or_else(|| rejected("the authority is not a signer of the execution message"))?;
        let relay_signers = signer_keys
            .iter()
            .enumerate()
            .filter(|(_, key)| **key != authority && **key != self.pda)
            .map(|(index, _)| index as u8)
            .collect::<Vec<_>>();

        let outer_instructions = durable_nonce_advance
            .into_iter()
            .chain(compute_budget)
            .collect::<Vec<_>>();
        let rewrite = |signature: Signature| {
            let mut wrapped = outer_instructions.clone();
            wrapped.push(execute(
                &PROGRAM_ID,
                vec![AuthoritySignature {
                    account_index: authority_index as u8,
                    signature,
                }],
                relay_signers.clone(),
                &message,
            ));
            let rewritten = unsigned(recompile(&tx.message, &fee_payer, &wrapped)?);
            let outer_signers =
                &rewritten.message.static_account_keys()[..rewritten.signatures.len()];
            if outer_signers.contains(&self.pda) || outer_signers.contains(&authority) {
                return Err(rejected(
                    "the rewritten transaction requires a signature it can never carry",
                ));
            }
            if !same_instructions(&decompile(&rewritten.message), &wrapped) {
                return Err(rejected(
                    "the rewritten transaction differs from the wrapped instructions",
                ));
            }
            if exceeds_size_limit(&rewritten)? {
                return Err(rejected("the rewritten transaction exceeds the size limit"));
            }
            Ok(rewritten)
        };

        rewrite(Signature::default())?;
        let signature = self.authority.sign_message(&message_bytes).await?;
        verify_or_reject(&signature, &authority, &message_bytes)?;
        rewrite(signature)
    }
}

#[async_trait::async_trait]
impl<S: SolanaSigner> SolanaSigner for ProgrammaticSigner<S> {
    fn pubkey(&self) -> Pubkey {
        self.pda
    }

    async fn sign_message(&self, _message: &[u8]) -> Result<Signature, SignerError> {
        Err(SignerError::SigningFailed(
            "Programmatic sign_message is not supported: a programmatic signer PDA signs \
             transactions only"
                .to_string(),
        ))
    }

    async fn is_available(&self) -> bool {
        self.authority.is_available().await
    }
}

#[async_trait::async_trait]
impl<S: SolanaSigner> ModifyingSigner for ProgrammaticSigner<S> {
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

#[cfg(all(test, feature = "memory"))]
mod tests;
