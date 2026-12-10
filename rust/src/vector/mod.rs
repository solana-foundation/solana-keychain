//! Experimental Vector account signer. See `README.md` in this directory.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use solana_sdk_v4::message::v1::{Message as V1Message, MAX_TRANSACTION_SIZE};
use vector_core::{
    advance_message, create_multi_advance_instruction, create_multi_passthrough_instruction,
    find_system_pda, find_vector_pda, signed, signer_digest, vector_seed, verify_advance,
    AdvanceEntry, AdvanceSigner, PassthroughSigner, Scheme, SignerNonce, VectorAccount, FALCON512,
    MLDSA44, NEVER_EXPIRES, PROGRAM_ID,
};

use crate::error::SignerError;
use crate::http_client_config::HttpClientConfig;
use crate::pqc::{PqcPublicKey, PqcScheme};
use crate::remote_util::{normalize_base_url, parse_json_response};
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
    /// Valid through the RPC's current slot plus this many slots.
    ValidForSlots(u64),
    Never,
}

impl Default for VectorExpiry {
    fn default() -> Self {
        Self::ValidForSlots(DEFAULT_VALID_FOR_SLOTS)
    }
}

pub struct VectorSignerConfig<S: PqcSigner> {
    pub signer: S,
    pub rpc_url: String,
    pub expiry: VectorExpiry,
    pub http_client_config: Option<HttpClientConfig>,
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
    rpc_url: String,
    expiry: VectorExpiry,
    client: reqwest::Client,
}

impl<S: PqcSigner> std::fmt::Debug for VectorSigner<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VectorSigner")
            .field("vector_pda", &self.vector_pda)
            .finish_non_exhaustive()
    }
}

pub(crate) struct VectorAccountState {
    pub(crate) nonce: [u8; 32],
    pub(crate) slot: u64,
}

#[derive(Deserialize)]
struct RpcResponse {
    result: Option<RpcResult>,
}

#[derive(Deserialize)]
struct RpcResult {
    context: RpcContext,
    value: Option<RpcAccount>,
}

#[derive(Deserialize)]
struct RpcContext {
    slot: u64,
}

#[derive(Deserialize)]
struct RpcAccount {
    data: (String, String),
    owner: String,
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
        let client = config
            .http_client_config
            .unwrap_or_default()
            .build_client()?;
        Self::with_client(config, client)
    }

    fn with_client(
        config: VectorSignerConfig<S>,
        client: reqwest::Client,
    ) -> Result<Self, SignerError> {
        let rpc_url = normalize_base_url(&config.rpc_url);
        let parsed = reqwest::Url::parse(&rpc_url)
            .map_err(|_| SignerError::ConfigError("rpc_url must be a valid URL".to_string()))?;

        #[cfg(test)]
        let test_loopback_http = parsed.scheme() == "http"
            && matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "::1"));
        #[cfg(not(test))]
        let test_loopback_http = false;

        if parsed.scheme() != "https" && !test_loopback_http {
            return Err(SignerError::ConfigError(
                "rpc_url must use HTTPS".to_string(),
            ));
        }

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
            rpc_url,
            expiry: config.expiry,
            client,
        })
    }

    /// The vector account's system PDA, which a `Passthrough` can sign as for
    /// what only a System-owned account can do, such as a System transfer.
    pub fn system_address(&self) -> Pubkey {
        self.system_pda
    }

    pub(crate) async fn fetch_account(&self) -> Result<VectorAccountState, SignerError> {
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "getAccountInfo",
            "params": [
                self.vector_pda.to_string(),
                { "encoding": "base64", "commitment": "confirmed" }
            ]
        });
        let response = self
            .client
            .post(&self.rpc_url)
            .json(&request)
            .send()
            .await
            .map_err(|error| SignerError::from(error.without_url()))?;
        let response: RpcResponse = parse_json_response(response, "Vector getAccountInfo").await?;
        let result = response.result.ok_or_else(|| {
            SignerError::remote_api("Vector getAccountInfo returned an RPC error")
        })?;
        let account = result.value.ok_or_else(|| {
            rejected("the Vector account does not exist; initialize it before signing")
        })?;

        if account.owner != PROGRAM_ID.to_string() {
            return Err(rejected("the account is not owned by the Vector program"));
        }
        if account.data.1 != "base64" {
            return Err(SignerError::SerializationError(
                "Vector getAccountInfo returned an unexpected encoding".to_string(),
            ));
        }
        let data = STANDARD.decode(&account.data.0).map_err(|_| {
            SignerError::SerializationError(
                "Vector getAccountInfo returned invalid base64".to_string(),
            )
        })?;
        if data.len() != self.scheme.account_len {
            return Err(rejected(
                "the Vector account is not fully registered for its scheme",
            ));
        }
        let header = VectorAccount::header(&data)
            .map_err(|_| rejected("the Vector account header is invalid"))?;
        if header.scheme != self.scheme.id {
            return Err(rejected("the Vector account scheme does not match the key"));
        }
        let (_, bump) = find_vector_pda(self.scheme, self.identity.as_bytes());
        if header.seed != vector_seed(self.identity.as_bytes()) || header.bump != bump {
            return Err(rejected("the Vector account does not belong to this key"));
        }

        Ok(VectorAccountState {
            nonce: header.nonce,
            slot: result.context.slot,
        })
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

        let account = self.fetch_account().await?;
        let valid_until = match self.expiry {
            VectorExpiry::ValidForSlots(slots) => account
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
            &account.nonce,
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
                SignerNonce::Vector(account.nonce),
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
        self.fetch_account().await.is_ok()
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
