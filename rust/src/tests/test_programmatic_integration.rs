pub const PROGRAMMATIC_DEVNET_FEE_PAYER: &str = "PROGRAMMATIC_DEVNET_FEE_PAYER";
pub const PROGRAMMATIC_DEVNET_FEE_PAYER_FILE: &str = "PROGRAMMATIC_DEVNET_FEE_PAYER_FILE";

#[cfg(all(feature = "programmatic", feature = "memory"))]
#[cfg(test)]
mod tests {
    use std::env;
    use std::str::FromStr;
    use std::sync::Arc;

    use dotenvy::dotenv;
    use solana_sdk_v5::rent::Rent;
    use spl_ed25519_programmatic_signer_interface::ID as PROGRAM_ID;
    use spl_programmatic_signer_core::instruction::{close_nonce, initialize_nonce};
    use spl_programmatic_signer_core::state::Nonce;

    use super::*;
    use crate::error::SignerError;
    use crate::memory::MemorySigner;
    use crate::programmatic::{
        ProgrammaticNonceAccount, ProgrammaticNonceSource, ProgrammaticSigner,
        ProgrammaticSignerConfig,
    };
    use crate::sdk_adapter::{
        v1, AccountMeta, Instruction, Keypair, Pubkey, Signature, Signer, VersionedMessage,
        VersionedTransaction,
    };
    use crate::tests::rpc_util::{
        confirm_transaction, get_account_owner_and_data, get_rpc_blockhash, send_raw_transaction,
    };
    use crate::traits::{ModifyingSigner, SolanaSigner, TransactionSigner};
    use crate::transaction_util::TransactionUtil;

    const DEFAULT_RPC_URL: &str = "https://api.devnet.solana.com";
    const SYSTEM_PROGRAM: Pubkey = Pubkey::from_str_const("11111111111111111111111111111111");
    const PDA_FUNDING: u64 = 2_000_000;
    const FIRST_TRANSFER: u64 = 1_000_000;
    const COMPUTE_UNIT_LIMIT: u32 = 400_000;
    const LOADED_ACCOUNTS_DATA_SIZE_LIMIT: u32 = 64 * 1024 * 1024;
    const CONFIRM_TIMEOUT_SECS: u64 = 90;
    const ACCOUNT_POLL_ATTEMPTS: u32 = 30;
    const ACCOUNT_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

    struct RpcNonceSource {
        rpc_url: String,
    }

    #[async_trait::async_trait]
    impl ProgrammaticNonceSource for RpcNonceSource {
        async fn nonce_account(
            &self,
            address: &Pubkey,
        ) -> Result<ProgrammaticNonceAccount, SignerError> {
            let (owner, data) = get_account_owner_and_data(&self.rpc_url, &address.to_string())
                .await
                .map_err(|error| SignerError::remote_api(error.to_string()))?
                .ok_or_else(|| SignerError::remote_api("nonce account missing"))?;
            let owner = Pubkey::from_str(&owner)
                .map_err(|_| SignerError::remote_api("nonce account owner invalid"))?;
            Ok(ProgrammaticNonceAccount { owner, data })
        }
    }

    fn system_transfer(from: Pubkey, to: Pubkey, lamports: u64) -> Instruction {
        let mut data = vec![2, 0, 0, 0];
        data.extend_from_slice(&lamports.to_le_bytes());
        Instruction {
            program_id: SYSTEM_PROGRAM,
            accounts: vec![AccountMeta::new(from, true), AccountMeta::new(to, false)],
            data,
        }
    }

    fn create_account(payer: Pubkey, account: Pubkey, lamports: u64, space: u64) -> Instruction {
        let mut data = vec![0, 0, 0, 0];
        data.extend_from_slice(&lamports.to_le_bytes());
        data.extend_from_slice(&space.to_le_bytes());
        data.extend_from_slice(PROGRAM_ID.as_ref());
        Instruction {
            program_id: SYSTEM_PROGRAM,
            accounts: vec![
                AccountMeta::new(payer, true),
                AccountMeta::new(account, true),
            ],
            data,
        }
    }

    async fn v1_transaction(
        rpc_url: &str,
        fee_payer: &Pubkey,
        instructions: &[Instruction],
    ) -> VersionedTransaction {
        let blockhash = get_rpc_blockhash(rpc_url).await.unwrap();
        let config = v1::TransactionConfig::empty()
            .with_compute_unit_limit(COMPUTE_UNIT_LIMIT)
            .with_loaded_accounts_data_size_limit(LOADED_ACCOUNTS_DATA_SIZE_LIMIT);
        let message =
            v1::Message::try_compile_with_config(fee_payer, instructions, blockhash, config)
                .unwrap();
        VersionedTransaction {
            signatures: vec![
                Signature::default();
                usize::from(message.header.num_required_signatures)
            ],
            message: VersionedMessage::V1(message),
        }
    }

    async fn land(rpc_url: &str, signers: &[&MemorySigner], mut tx: VersionedTransaction) {
        for signer in signers {
            signer.sign_transaction(&mut tx).await.unwrap();
        }
        let encoded = TransactionUtil::serialize_transaction(&tx).unwrap();
        let signature = send_raw_transaction(rpc_url, &encoded).await.unwrap();
        confirm_transaction(rpc_url, &signature, Some(&encoded), CONFIRM_TIMEOUT_SECS)
            .await
            .unwrap();
    }

    /// Poll the nonce account until `done` accepts its nonce (`None` when it
    /// is missing), riding out RPC nodes that lag behind a landed transaction.
    async fn wait_for_nonce(
        rpc_url: &str,
        nonce_account: &Pubkey,
        done: impl Fn(Option<[u8; 32]>) -> bool,
    ) -> Option<[u8; 32]> {
        for _ in 0..ACCOUNT_POLL_ATTEMPTS {
            let nonce = get_account_owner_and_data(rpc_url, &nonce_account.to_string())
                .await
                .unwrap()
                .and_then(|(_, data)| Nonce::view(&data).ok().map(|n| n.nonce.to_bytes()));
            if done(nonce) {
                return nonce;
            }
            tokio::time::sleep(ACCOUNT_POLL_INTERVAL).await;
        }
        panic!("{nonce_account} did not reach the expected state");
    }

    fn fee_payer_from_env() -> Option<MemorySigner> {
        if let Ok(path) = env::var(PROGRAMMATIC_DEVNET_FEE_PAYER_FILE) {
            return Some(MemorySigner::from_private_key_file(&path).unwrap());
        }
        env::var(PROGRAMMATIC_DEVNET_FEE_PAYER)
            .ok()
            .map(|key| MemorySigner::from_private_key_string(&key).unwrap())
    }

    #[tokio::test]
    async fn transfer_then_close_nonce() {
        dotenv().ok();
        let Some(fee_payer) = fee_payer_from_env() else {
            eprintln!(
                "skipping programmatic integration test: neither \
                 {PROGRAMMATIC_DEVNET_FEE_PAYER} nor {PROGRAMMATIC_DEVNET_FEE_PAYER_FILE} is set"
            );
            return;
        };
        let rpc_url = env::var("SOLANA_RPC_URL").unwrap_or_else(|_| DEFAULT_RPC_URL.to_string());
        let payer = fee_payer.pubkey();

        let nonce_keypair = Keypair::new();
        let nonce_account = nonce_keypair.pubkey();
        let nonce_signer = MemorySigner::new(nonce_keypair);
        let signer = ProgrammaticSigner::from_config(ProgrammaticSignerConfig {
            authority: MemorySigner::new(Keypair::new()),
            nonce_account,
            nonce_source: Arc::new(RpcNonceSource {
                rpc_url: rpc_url.clone(),
            }),
        });
        let pda = signer.pubkey();

        let setup = [
            create_account(
                payer,
                nonce_account,
                Rent::default().minimum_balance(Nonce::LEN),
                Nonce::LEN as u64,
            ),
            initialize_nonce(&PROGRAM_ID, &nonce_account, &pda),
            system_transfer(payer, pda, PDA_FUNDING),
        ];
        let tx = v1_transaction(&rpc_url, &payer, &setup).await;
        land(&rpc_url, &[&fee_payer, &nonce_signer], tx).await;
        let initial = wait_for_nonce(&rpc_url, &nonce_account, |nonce| nonce.is_some()).await;

        let mut tx = v1_transaction(
            &rpc_url,
            &payer,
            &[system_transfer(pda, payer, FIRST_TRANSFER)],
        )
        .await;
        signer.modify_and_sign_transaction(&mut tx).await.unwrap();
        land(&rpc_url, &[&fee_payer], tx).await;
        wait_for_nonce(&rpc_url, &nonce_account, |nonce| {
            nonce.is_some() && nonce != initial
        })
        .await;

        let mut tx = v1_transaction(
            &rpc_url,
            &payer,
            &[
                system_transfer(pda, payer, PDA_FUNDING - FIRST_TRANSFER),
                close_nonce(&PROGRAM_ID, &pda, &nonce_account, &payer),
            ],
        )
        .await;
        signer.modify_and_sign_transaction(&mut tx).await.unwrap();
        land(&rpc_url, &[&fee_payer], tx).await;
        wait_for_nonce(&rpc_url, &nonce_account, |nonce| nonce.is_none()).await;
    }
}
