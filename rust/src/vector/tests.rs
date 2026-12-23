use std::collections::HashSet;

use solana_sdk_v4::message::v1::TransactionConfig;

use super::*;
use crate::pqc::{MemoryPqcSigner, PqcScheme, PqcSignature, PQC_SEED_LEN};
use crate::sdk_adapter::{AccountMeta, Hash, Instruction, Keypair, Signer};
use crate::test_util::create_test_transaction;

const SCHEMES: [PqcScheme; 2] = [PqcScheme::MlDsa44, PqcScheme::Falcon512];
const SEED: [u8; PQC_SEED_LEN] = [42u8; PQC_SEED_LEN];
const OTHER_SEED: [u8; PQC_SEED_LEN] = [1u8; PQC_SEED_LEN];
const STATE: VectorState = VectorState {
    nonce: [9u8; 32],
    slot: 1_000,
};
const SOURCE_FAILURE: &str = "nonce source unavailable";
const SYSTEM_PROGRAM: Pubkey = Pubkey::from_str_const("11111111111111111111111111111111");
const VERIFY: usize = 0;
const ADVANCE: usize = 1;
const DISCRIMINATOR_LEN: usize = 1;
const VALID_UNTIL_LEN: usize = 8;

fn fee_payer() -> Pubkey {
    Keypair::new().pubkey()
}

fn pqc(scheme: PqcScheme) -> MemoryPqcSigner {
    MemoryPqcSigner::from_seed(scheme, &SEED)
}

fn transfer(from: Pubkey, to: Pubkey) -> Instruction {
    let mut data = vec![2, 0, 0, 0];
    data.extend_from_slice(&1_000u64.to_le_bytes());
    Instruction {
        program_id: SYSTEM_PROGRAM,
        accounts: vec![AccountMeta::new(from, true), AccountMeta::new(to, false)],
        data,
    }
}

fn v1_transaction(fee_payer: &Pubkey, instructions: &[Instruction]) -> VersionedTransaction {
    let config = TransactionConfig::empty()
        .with_compute_unit_limit(400_000)
        .with_loaded_accounts_data_size_limit(1 << 20);
    let message =
        V1Message::try_compile_with_config(fee_payer, instructions, Hash::new_unique(), config)
            .unwrap();
    VersionedTransaction {
        signatures: vec![Signature::default(); usize::from(message.header.num_required_signatures)],
        message: VersionedMessage::V1(message),
    }
}

struct StubNonceSource(Option<VectorState>);

#[async_trait::async_trait]
impl VectorNonceSource for StubNonceSource {
    async fn vector_state(&self, _vector: &Pubkey) -> Result<VectorState, SignerError> {
        self.0
            .ok_or_else(|| SignerError::remote_api(SOURCE_FAILURE))
    }
}

fn vector_signer<S: PqcSigner>(
    signer: S,
    state: Option<VectorState>,
    expiry: VectorExpiry,
) -> VectorSigner<S> {
    VectorSigner::from_config(VectorSignerConfig {
        signer,
        nonce_source: Arc::new(StubNonceSource(state)),
        expiry,
    })
    .unwrap()
}

fn registered_signer(scheme: PqcScheme, expiry: VectorExpiry) -> VectorSigner<MemoryPqcSigner> {
    vector_signer(pqc(scheme), Some(STATE), expiry)
}

fn system_transfer_tx<S: PqcSigner>(signer: &VectorSigner<S>) -> VersionedTransaction {
    let fee_payer = fee_payer();
    v1_transaction(&fee_payer, &[transfer(signer.system_address(), fee_payer)])
}

fn v1_message(tx: &VersionedTransaction) -> &V1Message {
    let VersionedMessage::V1(message) = &tx.message else {
        panic!("expected a V1 transaction");
    };
    message
}

fn instructions_of(tx: &VersionedTransaction) -> Vec<Instruction> {
    let message = v1_message(tx);
    message
        .instructions
        .iter()
        .map(|ix| Instruction {
            program_id: message.account_keys[usize::from(ix.program_id_index)],
            accounts: ix
                .accounts
                .iter()
                .map(|&index| {
                    let index = usize::from(index);
                    AccountMeta {
                        pubkey: message.account_keys[index],
                        is_signer: message.is_signer(index),
                        is_writable: message
                            .is_maybe_writable_with_reserved_addresses(index, None::<&HashSet<_>>),
                    }
                })
                .collect(),
            data: ix.data.clone(),
        })
        .collect()
}

fn valid_until_of(tx: &VersionedTransaction) -> u64 {
    let advance = &instructions_of(tx)[ADVANCE];
    let valid_until = &advance.data[DISCRIMINATOR_LEN..DISCRIMINATOR_LEN + VALID_UNTIL_LEN];
    u64::from_le_bytes(valid_until.try_into().unwrap())
}

async fn rewrite<S: PqcSigner>(
    signer: &VectorSigner<S>,
    instructions: &[Instruction],
) -> VersionedTransaction {
    let mut tx = v1_transaction(&fee_payer(), instructions);
    signer.modify_and_sign_transaction(&mut tx).await.unwrap();
    tx
}

async fn rejection<S: PqcSigner>(
    signer: &VectorSigner<S>,
    tx: VersionedTransaction,
) -> SignerError {
    let mut submitted = tx.clone();
    let error = signer
        .modify_and_sign_transaction(&mut submitted)
        .await
        .expect_err("expected the transaction to be rejected");
    assert_eq!(submitted, tx);
    error
}

struct MismatchedSigner {
    claimed: MemoryPqcSigner,
    signing: MemoryPqcSigner,
}

#[async_trait::async_trait]
impl PqcSigner for MismatchedSigner {
    fn pqc_public_key(&self) -> PqcPublicKey {
        self.claimed.pqc_public_key()
    }

    async fn sign_pqc(&self, message: &[u8]) -> Result<PqcSignature, SignerError> {
        self.signing.sign_pqc(message).await
    }
}

async fn mismatched_rejection(claimed: MemoryPqcSigner, signing: MemoryPqcSigner) -> SignerError {
    let signer = vector_signer(
        MismatchedSigner { claimed, signing },
        Some(STATE),
        VectorExpiry::default(),
    );
    rejection(&signer, system_transfer_tx(&signer)).await
}

#[tokio::test]
async fn test_vector_returns_the_rewritten_transaction_unsigned() {
    for scheme in SCHEMES {
        let signer = registered_signer(scheme, VectorExpiry::default());
        let mut tx = system_transfer_tx(&signer);
        let original = v1_message(&tx).clone();

        let result = signer.modify_and_sign_transaction(&mut tx).await.unwrap();

        let SignTransactionResult::Partial((encoded, signature)) = result else {
            panic!("expected a partial result: the fee payer still signs");
        };
        assert_eq!(signature, Signature::default());
        assert_eq!(
            encoded,
            TransactionUtil::serialize_transaction(&tx).unwrap()
        );
        let message = v1_message(&tx);
        assert_eq!(message.account_keys[0], original.account_keys[0]);
        assert_eq!(message.lifetime_specifier, original.lifetime_specifier);
        assert_eq!(message.config, original.config);
        assert_eq!(message.header.num_required_signatures, 1);
        assert_eq!(tx.signatures, vec![Signature::default()]);
    }
}

#[tokio::test]
async fn test_vector_signature_is_bound_to_the_returned_transaction() {
    for scheme in SCHEMES {
        let identity = pqc(scheme).pqc_public_key();
        let signer = registered_signer(scheme, VectorExpiry::default());
        let tx = rewrite(
            &signer,
            &[transfer(signer.system_address(), Pubkey::new_unique())],
        )
        .await;

        let verify = &instructions_of(&tx)[VERIFY];
        let digest: [u8; 32] = verify.accounts[1].pubkey.to_bytes();
        let signature = match scheme {
            PqcScheme::MlDsa44 => PqcSignature::MlDsa44(verify.data[..].try_into().unwrap()),
            PqcScheme::Falcon512 => PqcSignature::Falcon512(verify.data[..].try_into().unwrap()),
        };
        assert!(verifies(
            &identity,
            &vector_signer::signed(&digest),
            &signature
        ));
    }
}

#[tokio::test]
async fn test_vector_signs_for_the_vector_account_its_system_pda_or_both() {
    for scheme in SCHEMES {
        let signer = registered_signer(scheme, VectorExpiry::default());
        let to = Pubkey::new_unique();
        for inner in [
            vec![transfer(signer.pubkey(), to)],
            vec![transfer(signer.system_address(), to)],
            vec![
                transfer(signer.pubkey(), to),
                transfer(signer.system_address(), to),
            ],
        ] {
            rewrite(&signer, &inner).await;
        }
    }
}

#[tokio::test]
async fn test_vector_valid_until_is_source_slot_plus_valid_for_slots() {
    for scheme in SCHEMES {
        let signer = registered_signer(scheme, VectorExpiry::ValidForSlots(25));
        let tx = rewrite(
            &signer,
            &[transfer(signer.system_address(), Pubkey::new_unique())],
        )
        .await;
        assert_eq!(valid_until_of(&tx), STATE.slot + 25);
    }
}

#[tokio::test]
async fn test_vector_default_expiry_is_default_valid_for_slots() {
    for scheme in SCHEMES {
        let signer = registered_signer(scheme, VectorExpiry::default());
        let tx = rewrite(
            &signer,
            &[transfer(signer.system_address(), Pubkey::new_unique())],
        )
        .await;
        assert_eq!(valid_until_of(&tx), STATE.slot + DEFAULT_VALID_FOR_SLOTS);
    }
}

#[tokio::test]
async fn test_vector_never_expiry_never_expires() {
    for scheme in SCHEMES {
        let signer = registered_signer(scheme, VectorExpiry::Never);
        let tx = rewrite(
            &signer,
            &[transfer(signer.system_address(), Pubkey::new_unique())],
        )
        .await;
        assert_eq!(valid_until_of(&tx), u64::MAX);
    }
}

#[tokio::test]
async fn test_vector_rejects_overflowing_expiry() {
    for scheme in SCHEMES {
        let signer = registered_signer(scheme, VectorExpiry::ValidForSlots(u64::MAX));
        let error = rejection(&signer, system_transfer_tx(&signer)).await;
        assert!(matches!(error, SignerError::ConfigError(_)));
    }
}

#[tokio::test]
async fn test_vector_already_signed_input_comes_back_unsigned() {
    for scheme in SCHEMES {
        let signer = registered_signer(scheme, VectorExpiry::default());
        let mut tx = system_transfer_tx(&signer);
        tx.signatures = vec![Signature::from([7u8; 64]); tx.signatures.len()];

        signer.modify_and_sign_transaction(&mut tx).await.unwrap();

        assert_eq!(tx.signatures, vec![Signature::default()]);
    }
}

#[tokio::test]
async fn test_vector_rejects_legacy_transaction() {
    for scheme in SCHEMES {
        let signer = registered_signer(scheme, VectorExpiry::default());
        let mut legacy = create_test_transaction(&signer.system_address());
        legacy.signatures = vec![Signature::default()];
        let error = rejection(&signer, legacy).await;
        assert!(matches!(error, SignerError::SigningFailed(_)));
    }
}

#[tokio::test]
async fn test_vector_rejects_vector_account_fee_payer() {
    for scheme in SCHEMES {
        let signer = registered_signer(scheme, VectorExpiry::default());
        let vector = signer.pubkey();
        let tx = v1_transaction(&vector, &[transfer(vector, Pubkey::new_unique())]);
        let error = rejection(&signer, tx).await;
        assert!(matches!(error, SignerError::SigningFailed(_)));
    }
}

#[tokio::test]
async fn test_vector_rejects_system_pda_fee_payer() {
    for scheme in SCHEMES {
        let signer = registered_signer(scheme, VectorExpiry::default());
        let system = signer.system_address();
        let tx = v1_transaction(&system, &[transfer(system, Pubkey::new_unique())]);
        let error = rejection(&signer, tx).await;
        assert!(matches!(error, SignerError::SigningFailed(_)));
    }
}

#[tokio::test]
async fn test_vector_rejects_transaction_with_vector_instruction() {
    for scheme in SCHEMES {
        let signer = registered_signer(scheme, VectorExpiry::default());
        let mut vector_instruction = transfer(signer.system_address(), Pubkey::new_unique());
        vector_instruction.program_id = PROGRAM_ID;
        let tx = v1_transaction(&fee_payer(), &[vector_instruction]);
        let error = rejection(&signer, tx).await;
        assert!(matches!(error, SignerError::SigningFailed(_)));
    }
}

#[tokio::test]
async fn test_vector_rejects_transaction_without_vector_signer() {
    for scheme in SCHEMES {
        let signer = registered_signer(scheme, VectorExpiry::default());
        let fee_payer = fee_payer();
        let tx = v1_transaction(&fee_payer, &[transfer(fee_payer, signer.system_address())]);
        let error = rejection(&signer, tx).await;
        assert!(matches!(error, SignerError::SigningFailed(_)));
    }
}

#[tokio::test]
async fn test_vector_returns_nonce_source_error_and_leaves_tx_untouched() {
    for scheme in SCHEMES {
        let signer = vector_signer(pqc(scheme), None, VectorExpiry::default());
        let error = rejection(&signer, system_transfer_tx(&signer)).await;
        assert!(
            matches!(error, SignerError::RemoteApiError { ref detail, .. } if detail == SOURCE_FAILURE)
        );
    }
}

#[tokio::test]
async fn test_vector_rejects_signature_from_another_key() {
    for scheme in SCHEMES {
        let error =
            mismatched_rejection(pqc(scheme), MemoryPqcSigner::from_seed(scheme, &OTHER_SEED))
                .await;
        assert!(matches!(error, SignerError::SigningFailed(_)));
    }
}

#[tokio::test]
async fn test_vector_rejects_signature_of_another_scheme() {
    let error = mismatched_rejection(pqc(PqcScheme::MlDsa44), pqc(PqcScheme::Falcon512)).await;
    assert!(matches!(error, SignerError::SigningFailed(_)));
}

#[tokio::test]
async fn test_vector_is_available_without_asking_the_nonce_source() {
    let signer = vector_signer(pqc(PqcScheme::MlDsa44), None, VectorExpiry::default());
    assert!(signer.is_available().await);
}

#[tokio::test]
async fn test_vector_sign_message_is_unsupported() {
    let signer = registered_signer(PqcScheme::MlDsa44, VectorExpiry::default());
    assert!(matches!(
        signer.sign_message(b"hello").await,
        Err(SignerError::SigningFailed(_))
    ));
}
