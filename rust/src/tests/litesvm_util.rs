use crate::sdk_adapter::{Hash, Pubkey, VersionedTransaction};
use crate::transaction_util::serialize_wire_transaction;
use std::error::Error;

#[cfg(feature = "sdk-v3")]
use litesvm_v3::LiteSVM;
#[cfg(any(feature = "sdk-v4", feature = "sdk-v5"))]
use litesvm_v4::LiteSVM;

// No litesvm release tracks solana-transaction 5 yet, so under sdk-v5 the
// bincode hop below re-decodes into litesvm's solana-transaction 4 type.
#[cfg(not(feature = "sdk-v5"))]
use crate::sdk_adapter::VersionedTransaction as LiteSvmTransaction;
#[cfg(feature = "sdk-v5")]
use solana_transaction_v4::versioned::VersionedTransaction as LiteSvmTransaction;

pub async fn start_litesvm(payer: &Pubkey) -> Result<LiteSVM, Box<dyn Error>> {
    let mut svm = LiteSVM::new()
        .with_sysvars()
        .with_default_programs()
        .with_sigverify(true);

    svm.airdrop(payer, 1_000_000_000).unwrap();

    Ok(svm)
}

pub async fn get_latest_blockhash(litesvm: &LiteSVM) -> Result<Hash, Box<dyn Error>> {
    Ok(litesvm.latest_blockhash())
}

pub async fn simulate_transaction(
    litesvm: &LiteSVM,
    transaction: &VersionedTransaction,
) -> Result<(), Box<dyn Error>> {
    let tx_bytes =
        serialize_wire_transaction(transaction).expect("Failed to serialize transaction");

    let tx_for_litesvm: LiteSvmTransaction =
        bincode::deserialize(&tx_bytes).expect("Failed to deserialize transaction");

    let result = litesvm.simulate_transaction(tx_for_litesvm);

    assert!(result.is_ok(), "Failed to simulate transaction");

    Ok(())
}
