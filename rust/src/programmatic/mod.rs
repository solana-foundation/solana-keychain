//! Experimental SPL Programmatic Signer. See `README.md` in this directory.

use std::sync::Arc;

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
    v0, v1, AccountMeta, Instruction, Message, Pubkey, Signature, VersionedMessage,
    VersionedTransaction,
};
use crate::signature_util::verify_or_reject;
use crate::traits::{ModifyingSigner, SignTransactionResult, SolanaSigner};
use crate::transaction_util::{serialize_wire_transaction, TransactionUtil};

const PACKET_DATA_SIZE: usize = 1232;

const CPI_FORBIDDEN_PROGRAMS: [Pubkey; 4] = [
    Pubkey::from_str_const("ComputeBudget111111111111111111111111111111"),
    Pubkey::from_str_const("Ed25519SigVerify111111111111111111111111111"),
    Pubkey::from_str_const("KeccakSecp256k11111111111111111111111111111"),
    Pubkey::from_str_const("Secp256r1SigVerify1111111111111111111111111"),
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
/// [`ModifyingSigner::modify_and_sign_transaction`] wraps the instructions the
/// PDA signs, from the first to the last, into one `Execute` authorized by the
/// authority's signature, and replaces the transaction with the result. Run it
/// before any other signer and continue from the returned transaction.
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

/// The instructions of a message with the flags its header gives them.
fn decompile(message: &VersionedMessage) -> Vec<Instruction> {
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

fn same_instructions(placed: &[Instruction], built: &[Instruction]) -> bool {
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

fn validated_input(message: &VersionedMessage) -> Result<(), SignerError> {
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
        .map_err(|_| rejected("the message is invalid"))
}

/// Compiles `instructions` into a message of the same version as `original`,
/// keeping its lifetime and, for V1, its transaction config.
fn recompile(
    original: &VersionedMessage,
    fee_payer: &Pubkey,
    instructions: &[Instruction],
) -> Result<(VersionedMessage, usize), SignerError> {
    let compile_failed = |_| rejected("the rewritten transaction does not compile");
    Ok(match original {
        VersionedMessage::Legacy(message) => (
            VersionedMessage::Legacy(Message::new_with_blockhash(
                instructions,
                Some(fee_payer),
                &message.recent_blockhash,
            )),
            PACKET_DATA_SIZE,
        ),
        VersionedMessage::V0(message) => (
            VersionedMessage::V0(
                v0::Message::try_compile(fee_payer, instructions, &[], message.recent_blockhash)
                    .map_err(compile_failed)?,
            ),
            PACKET_DATA_SIZE,
        ),
        VersionedMessage::V1(message) => {
            let rewritten = v1::Message::try_compile_with_config(
                fee_payer,
                instructions,
                message.lifetime_specifier,
                message.config,
            )
            .map_err(compile_failed)?;
            rewritten
                .validate()
                .map_err(|_| rejected("the rewritten transaction exceeds V1 limits"))?;
            (VersionedMessage::V1(rewritten), v1::MAX_TRANSACTION_SIZE)
        }
    })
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
        validated_input(&tx.message)?;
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

        let instructions = decompile(&tx.message);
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
        let (Some(first), Some(last)) = (
            instructions.iter().position(signed_by_pda),
            instructions.iter().rposition(signed_by_pda),
        ) else {
            return Err(rejected("the programmatic signer signs no instruction"));
        };
        let payload = &instructions[first..=last];
        if payload
            .iter()
            .any(|ix| CPI_FORBIDDEN_PROGRAMS.contains(&ix.program_id))
        {
            return Err(rejected(
                "a compute budget or precompile instruction sits between the programmatic \
                 signer's instructions and cannot run inside Execute",
            ));
        }

        let nonce = self.current_nonce().await?;
        let message = execution_message(
            &PROGRAM_ID,
            &self.nonce_account,
            &self.pda,
            nonce.nonce,
            payload,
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
        let relay_signers = (0..signer_keys.len())
            .filter(|&index| signer_keys[index] != authority && signer_keys[index] != self.pda)
            .map(|index| index as u8)
            .collect::<Vec<_>>();

        let signature = self.authority.sign_message(&message_bytes).await?;
        verify_or_reject(&signature, &authority, &message_bytes)?;
        let execute_ix = execute(
            &PROGRAM_ID,
            vec![AuthoritySignature {
                account_index: authority_index as u8,
                signature,
            }],
            relay_signers,
            &message,
        );

        let wrapped = instructions[..first]
            .iter()
            .cloned()
            .chain(std::iter::once(execute_ix))
            .chain(instructions[last + 1..].iter().cloned())
            .collect::<Vec<_>>();
        let (rewritten, size_limit) = recompile(&tx.message, &fee_payer, &wrapped)?;
        let outer_signers = &rewritten.static_account_keys()
            [..usize::from(rewritten.header().num_required_signatures)];
        if outer_signers.contains(&self.pda) || outer_signers.contains(&authority) {
            return Err(rejected(
                "the rewritten transaction requires a signature it can never carry",
            ));
        }
        if !same_instructions(&decompile(&rewritten), &wrapped) {
            return Err(rejected(
                "the rewritten transaction differs from the wrapped instructions",
            ));
        }

        let rewritten_tx = VersionedTransaction {
            signatures: vec![Signature::default(); outer_signers.len()],
            message: rewritten,
        };
        if serialize_wire_transaction(&rewritten_tx)?.len() > size_limit {
            return Err(rejected("the rewritten transaction exceeds the size limit"));
        }
        Ok(rewritten_tx)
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
