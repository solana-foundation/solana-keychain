use crate::sdk_adapter::{Hash, Pubkey, VersionedTransaction};
use crate::transaction_util::serialize_wire_transaction;
use std::error::Error;

#[cfg(feature = "sdk-v2")]
use litesvm::LiteSVM;
#[cfg(feature = "sdk-v3")]
use litesvm_v3::LiteSVM;
#[cfg(feature = "sdk-v4")]
use litesvm_v4::LiteSVM;

// litesvm-v3/v4 use the same solana-transaction major as their paired
// solana-sdk, so the adapter's type is the right one there. litesvm 0.7 (sdk-v2)
// is still on SDK 2 types, so it gets its own. The bincode hop below re-decodes
// the transaction through litesvm's own crate graph.
#[cfg(not(feature = "sdk-v2"))]
use crate::sdk_adapter::VersionedTransaction as LiteSvmTransaction;
#[cfg(feature = "sdk-v2")]
use litesvm_transaction_v2::versioned::VersionedTransaction as LiteSvmTransaction;

pub async fn start_litesvm(payer: &Pubkey) -> Result<LiteSVM, Box<dyn Error>> {
    let mut svm = LiteSVM::new()
        .with_sysvars()
        .with_default_programs()
        .with_sigverify(true);

    #[cfg(feature = "sdk-v2")]
    svm.airdrop(&payer.to_bytes().into(), 1_000_000_000)
        .unwrap();
    #[cfg(not(feature = "sdk-v2"))]
    svm.airdrop(payer, 1_000_000_000).unwrap();

    Ok(svm)
}

pub async fn get_latest_blockhash(litesvm: &LiteSVM) -> Result<Hash, Box<dyn Error>> {
    #[cfg(feature = "sdk-v2")]
    return Ok(Hash::new_from_array(litesvm.latest_blockhash().to_bytes()));
    #[cfg(not(feature = "sdk-v2"))]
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
