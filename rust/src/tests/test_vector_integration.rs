pub const VECTOR_DEVNET_FEE_PAYER: &str = "VECTOR_DEVNET_FEE_PAYER";

#[cfg(all(feature = "vector", feature = "memory", feature = "memory_pqc"))]
#[cfg(test)]
mod tests {
    use std::env;
    use std::str::FromStr;
    use std::sync::Arc;

    use dotenvy::dotenv;
    use solana_sdk_v4::message::v1::{Message as V1Message, TransactionConfig};
    use vector_falcon512::Falcon512;
    use vector_mldsa44::MlDsa44;
    use vector_signer::{create_close_instruction, prepare, Account, Options, VectorAccount};

    use super::*;
    use crate::error::SignerError;
    use crate::memory::MemorySigner;
    use crate::pqc::{MemoryPqcSigner, PqcPublicKey, PqcScheme};
    use crate::sdk_adapter::{
        AccountMeta, Instruction, Pubkey, Signature, VersionedMessage, VersionedTransaction,
    };
    use crate::tests::rpc_util::{
        confirm_transaction, get_account_info, get_rpc_blockhash, send_raw_transaction,
    };
    use crate::traits::{ModifyingSigner, PqcSigner, SolanaSigner, TransactionSigner};
    use crate::transaction_util::TransactionUtil;
    use crate::vector::{
        VectorExpiry, VectorNonceSource, VectorSigner, VectorSignerConfig, VectorState,
    };

    const DEFAULT_RPC_URL: &str = "https://api.devnet.solana.com";
    const SYSTEM_PDA_FUNDING: u64 = 1_000_000;
    const COMPUTE_UNIT_LIMIT: u32 = 1_400_000;
    const LOADED_ACCOUNTS_DATA_SIZE_LIMIT: u32 = 64 * 1024 * 1024;
    const CONFIRM_TIMEOUT_SECS: u64 = 90;
    const ACCOUNT_POLL_ATTEMPTS: u32 = 30;
    const ACCOUNT_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

    struct RpcNonceSource {
        rpc_url: String,
    }

    #[async_trait::async_trait]
    impl VectorNonceSource for RpcNonceSource {
        async fn vector_state(&self, vector: &Pubkey) -> Result<VectorState, SignerError> {
            let (account, slot) = get_account_info(&self.rpc_url, &vector.to_string())
                .await
                .map_err(|error| SignerError::remote_api(error.to_string()))?;
            let (_, data) =
                account.ok_or_else(|| SignerError::remote_api("Vector account missing"))?;
            let account = VectorAccount::load_unchecked(&data)
                .map_err(|_| SignerError::remote_api("Vector account header invalid"))?;
            Ok(VectorState {
                nonce: account.nonce,
                slot,
            })
        }
    }

    fn system_transfer(from: Pubkey, to: Pubkey, lamports: u64) -> Instruction {
        let mut data = vec![2, 0, 0, 0];
        data.extend_from_slice(&lamports.to_le_bytes());
        Instruction {
            program_id: Pubkey::from_str("11111111111111111111111111111111").unwrap(),
            accounts: vec![AccountMeta::new(from, true), AccountMeta::new(to, false)],
            data,
        }
    }

    async fn v1_transaction(
        rpc_url: &str,
        fee_payer: &Pubkey,
        instructions: &[Instruction],
    ) -> VersionedTransaction {
        let blockhash = get_rpc_blockhash(rpc_url).await.unwrap();
        let config = TransactionConfig::empty()
            .with_compute_unit_limit(COMPUTE_UNIT_LIMIT)
            .with_loaded_accounts_data_size_limit(LOADED_ACCOUNTS_DATA_SIZE_LIMIT);
        let message =
            V1Message::try_compile_with_config(fee_payer, instructions, blockhash, config).unwrap();
        VersionedTransaction {
            signatures: vec![
                Signature::default();
                usize::from(message.header.num_required_signatures)
            ],
            message: VersionedMessage::V1(message),
        }
    }

    async fn pay_and_land(rpc_url: &str, fee_payer: &MemorySigner, mut tx: VersionedTransaction) {
        fee_payer.sign_transaction(&mut tx).await.unwrap();
        let encoded = TransactionUtil::serialize_transaction(&tx).unwrap();
        let signature = send_raw_transaction(rpc_url, &encoded).await.unwrap();
        confirm_transaction(rpc_url, &signature, Some(&encoded), CONFIRM_TIMEOUT_SECS)
            .await
            .unwrap();
    }

    /// Poll the account until `done` accepts its nonce (`None` when it is
    /// missing or invalid), riding out RPC nodes that lag behind a landed
    /// transaction.
    async fn wait_for_account(
        source: &RpcNonceSource,
        vector: &Pubkey,
        done: impl Fn(Option<[u8; 32]>) -> bool,
    ) -> Option<[u8; 32]> {
        for _ in 0..ACCOUNT_POLL_ATTEMPTS {
            let nonce = source
                .vector_state(vector)
                .await
                .ok()
                .map(|state| state.nonce);
            if done(nonce) {
                return nonce;
            }
            tokio::time::sleep(ACCOUNT_POLL_INTERVAL).await;
        }
        panic!("{vector} did not reach the expected state");
    }

    async fn transfer_then_close<S: PqcSigner>(make: impl Fn() -> S) {
        dotenv().ok();
        let Ok(fee_payer_key) = env::var(VECTOR_DEVNET_FEE_PAYER) else {
            eprintln!("skipping Vector integration test: {VECTOR_DEVNET_FEE_PAYER} is not set");
            return;
        };
        let rpc_url = env::var("SOLANA_RPC_URL").unwrap_or_else(|_| DEFAULT_RPC_URL.to_string());
        let fee_payer = MemorySigner::from_private_key_string(&fee_payer_key).unwrap();
        let payer = fee_payer.pubkey();

        let pqc = make();
        let identity = pqc.pqc_public_key();
        let source = Arc::new(RpcNonceSource {
            rpc_url: rpc_url.clone(),
        });
        let signer = VectorSigner::from_config(VectorSignerConfig {
            signer: make(),
            nonce_source: source.clone(),
            expiry: VectorExpiry::default(),
        })
        .unwrap();
        let vector = signer.pubkey();
        let system = signer.system_address();
        let mut setup = match &identity {
            PqcPublicKey::MlDsa44(key) => Account::new(MlDsa44::new(*key)).initialize(&payer),
            PqcPublicKey::Falcon512(key) => {
                Account::new(Falcon512::try_from(key).unwrap()).initialize(&payer)
            }
        }
        .unwrap();
        setup.push(system_transfer(payer, system, SYSTEM_PDA_FUNDING));
        let tx = v1_transaction(&rpc_url, &payer, &setup).await;
        pay_and_land(&rpc_url, &fee_payer, tx).await;
        let initial_nonce = wait_for_account(&source, &vector, |nonce| {
            nonce.is_some_and(|nonce| nonce != [0; 32])
        })
        .await;

        let mut tx = v1_transaction(
            &rpc_url,
            &payer,
            &[system_transfer(system, payer, SYSTEM_PDA_FUNDING)],
        )
        .await;
        signer.modify_and_sign_transaction(&mut tx).await.unwrap();
        pay_and_land(&rpc_url, &fee_payer, tx).await;

        let nonce = wait_for_account(&source, &vector, |nonce| {
            nonce.is_some() && nonce != initial_nonce
        })
        .await
        .unwrap();
        let approval = match &identity {
            PqcPublicKey::MlDsa44(key) => Account::new(MlDsa44::new(*key)).at(nonce, ()),
            PqcPublicKey::Falcon512(key) => {
                Account::new(Falcon512::try_from(key).unwrap()).at(nonce, ())
            }
        };
        let prepared = prepare(
            &[approval],
            &payer,
            &[create_close_instruction(&vector, &payer)],
            &Options {
                before: &[],
                after: &[],
                valid_until: u64::MAX,
            },
        )
        .unwrap();
        let signature = pqc.sign_pqc(&prepared.messages[0]).await.unwrap();
        let close = prepared.finish(&[signature.as_bytes()]).unwrap();
        let tx = v1_transaction(&rpc_url, &payer, &close).await;
        pay_and_land(&rpc_url, &fee_payer, tx).await;

        wait_for_account(&source, &vector, |nonce| nonce.is_none()).await;
    }

    async fn run(scheme: PqcScheme) {
        let (_, seed) = MemoryPqcSigner::generate(scheme);
        transfer_then_close(|| MemoryPqcSigner::from_seed(scheme, &seed)).await;
    }

    #[tokio::test]
    async fn mldsa44_transfer_then_close() {
        run(PqcScheme::MlDsa44).await;
    }

    #[tokio::test]
    async fn falcon512_transfer_then_close() {
        run(PqcScheme::Falcon512).await;
    }
}
