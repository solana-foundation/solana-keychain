use std::collections::HashSet;

use solana_sdk_v4::message::v1::TransactionConfig;
use vector_core::{verify_signature, VALID_UNTIL_LEN};
use wiremock::matchers::{body_partial_json, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::*;
use crate::pqc::PQC_SEED_LEN;
use crate::sdk_adapter::Hash;
use crate::test_util::create_test_transaction;

const SEED: [u8; PQC_SEED_LEN] = [42u8; PQC_SEED_LEN];
const NONCE: [u8; 32] = [9u8; 32];
const SLOT: u64 = 1_000;
const SYSTEM_PROGRAM: Pubkey = Pubkey::from_str_const("11111111111111111111111111111111");

fn transfer(from: Pubkey, to: Pubkey) -> Instruction {
    let mut data = vec![2, 0, 0, 0];
    data.extend_from_slice(&1_000u64.to_le_bytes());
    Instruction {
        program_id: SYSTEM_PROGRAM,
        accounts: vec![AccountMeta::new(from, true), AccountMeta::new(to, false)],
        data,
    }
}

fn config() -> TransactionConfig {
    TransactionConfig::empty()
        .with_compute_unit_limit(400_000)
        .with_loaded_accounts_data_size_limit(1 << 20)
}

fn v1_transaction(fee_payer: &Pubkey, instructions: &[Instruction]) -> VersionedTransaction {
    let message =
        V1Message::try_compile_with_config(fee_payer, instructions, Hash::new_unique(), config())
            .unwrap();
    VersionedTransaction {
        signatures: vec![Signature::default(); usize::from(message.header.num_required_signatures)],
        message: VersionedMessage::V1(message),
    }
}

fn account_data(scheme: &Scheme, identity: &[u8]) -> Vec<u8> {
    let (vector, bump) = find_vector_pda(scheme, identity);
    let (_, system_bump) = find_system_pda(&vector);
    let mut data = vec![0u8; scheme.account_len];
    data[..32].copy_from_slice(&NONCE);
    data[32..64].copy_from_slice(&vector_seed(identity));
    data[72] = scheme.id;
    data[73] = bump;
    data[74] = system_bump;
    data
}

fn rpc_body(owner: &str, data: &[u8]) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "context": { "slot": SLOT },
            "value": {
                "data": [STANDARD.encode(data), "base64"],
                "owner": owner,
                "lamports": 1,
                "executable": false,
                "rentEpoch": 0,
                "space": data.len()
            }
        }
    })
}

async fn mock_rpc(body: serde_json::Value) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_partial_json(
            serde_json::json!({ "method": "getAccountInfo" }),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&server)
        .await;
    server
}

async fn signer_for<S: PqcSigner>(
    pqc: S,
    expiry: VectorExpiry,
    body: impl FnOnce(&Scheme, &[u8]) -> serde_json::Value,
) -> (VectorSigner<S>, MockServer) {
    let identity = pqc.pqc_public_key();
    let scheme = vector_scheme(identity.scheme());
    let server = mock_rpc(body(scheme, identity.as_bytes())).await;
    let signer = VectorSigner::with_client(
        VectorSignerConfig {
            signer: pqc,
            rpc_url: server.uri(),
            expiry,
            http_client_config: None,
        },
        reqwest::Client::new(),
    )
    .unwrap();
    (signer, server)
}

fn valid_account(scheme: &Scheme, identity: &[u8]) -> serde_json::Value {
    rpc_body(&PROGRAM_ID.to_string(), &account_data(scheme, identity))
}

fn v1_message(tx: &VersionedTransaction) -> &V1Message {
    let VersionedMessage::V1(message) = &tx.message else {
        panic!("expected a V1 transaction");
    };
    message
}

fn instructions_of(message: &V1Message) -> Vec<Instruction> {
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

fn valid_until_of(advance: &Instruction) -> u64 {
    u64::from_le_bytes(advance.data[1..1 + VALID_UNTIL_LEN].try_into().unwrap())
}

fn verify_returned(
    tx: &VersionedTransaction,
    scheme: &Scheme,
    identity: &[u8],
) -> Result<(), vector_core::VerifyError> {
    let message = v1_message(tx);
    let instructions = instructions_of(message);
    let advance = &instructions[0];
    let valid_until = valid_until_of(advance);
    let signature = &advance.data[1 + VALID_UNTIL_LEN..];
    let (vector, _) = find_vector_pda(scheme, identity);
    let digest = signer_digest(
        &advance_message(
            valid_until,
            &[AdvanceSigner::new(scheme, identity)],
            &[],
            &instructions[1..],
            Some(&message.account_keys[0]),
        ),
        &NONCE,
        &vector,
        &[],
    );
    verify_signature(scheme, identity, &digest, signature)
}

async fn rewrite_shape<S: PqcSigner>(pqc: S) {
    let (signer, _server) = signer_for(pqc, VectorExpiry::default(), valid_account).await;
    let fee_payer = Pubkey::new_unique();
    let mut tx = v1_transaction(&fee_payer, &[transfer(signer.system_address(), fee_payer)]);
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
    assert_eq!(message.account_keys[0], fee_payer);
    assert_eq!(message.lifetime_specifier, original.lifetime_specifier);
    assert_eq!(message.config, original.config);
    assert_eq!(message.header.num_required_signatures, 1);
    assert!(tx.signatures.iter().all(|s| *s == Signature::default()));

    let instructions = instructions_of(message);
    assert_eq!(instructions.len(), 2);
    assert_eq!(instructions[0].program_id, PROGRAM_ID);
    assert_eq!(instructions[0].data[0], vector_core::ADVANCE_DISCRIMINATOR);
    assert_eq!(instructions[1].program_id, PROGRAM_ID);
    assert_eq!(
        instructions[1].data[0],
        vector_core::PASSTHROUGH_DISCRIMINATOR
    );
}

async fn signature_binds_returned_bytes<S: PqcSigner>(pqc: S) {
    let identity = pqc.pqc_public_key();
    let scheme = vector_scheme(identity.scheme());
    let (signer, _server) = signer_for(pqc, VectorExpiry::default(), valid_account).await;
    let fee_payer = Pubkey::new_unique();
    let mut tx = v1_transaction(&fee_payer, &[transfer(signer.system_address(), fee_payer)]);

    signer.modify_and_sign_transaction(&mut tx).await.unwrap();
    assert_eq!(verify_returned(&tx, scheme, identity.as_bytes()), Ok(()));

    let VersionedMessage::V1(message) = &mut tx.message else {
        unreachable!()
    };
    *message.instructions[1].data.last_mut().unwrap() ^= 1;
    assert_eq!(
        verify_returned(&tx, scheme, identity.as_bytes()),
        Err(vector_core::VerifyError::SignatureInvalid)
    );
}

/// The passthrough's data: discriminator, signer count, then one `system`
/// flag per signer.
fn passthrough_signers(tx: &VersionedTransaction) -> Vec<u8> {
    let data = &v1_message(tx).instructions[1].data;
    let count = usize::from(data[1]);
    data[2..2 + count].to_vec()
}

async fn passthrough_signers_follow_flags<S: PqcSigner>(pqc: S) {
    let (signer, _server) = signer_for(pqc, VectorExpiry::default(), valid_account).await;
    let fee_payer = Pubkey::new_unique();
    let vector = signer.pubkey();
    let system = signer.system_address();
    let cases = [
        (vec![transfer(vector, fee_payer)], vec![0u8]),
        (vec![transfer(system, fee_payer)], vec![1u8]),
        (
            vec![transfer(vector, fee_payer), transfer(system, fee_payer)],
            vec![0u8, 1u8],
        ),
    ];
    for (instructions, expected) in cases {
        let mut tx = v1_transaction(&fee_payer, &instructions);
        signer.modify_and_sign_transaction(&mut tx).await.unwrap();
        assert_eq!(passthrough_signers(&tx), expected);
    }
}

async fn expiry_sets_valid_until<S: PqcSigner>(make: impl Fn() -> S) {
    let fee_payer = Pubkey::new_unique();
    for (expiry, expected) in [
        (VectorExpiry::ValidForSlots(25), SLOT + 25),
        (VectorExpiry::default(), SLOT + DEFAULT_VALID_FOR_SLOTS),
        (VectorExpiry::Never, NEVER_EXPIRES),
    ] {
        let (signer, _server) = signer_for(make(), expiry, valid_account).await;
        let mut tx = v1_transaction(&fee_payer, &[transfer(signer.system_address(), fee_payer)]);
        signer.modify_and_sign_transaction(&mut tx).await.unwrap();
        let advance = &instructions_of(v1_message(&tx))[0];
        assert_eq!(valid_until_of(advance), expected);
    }
}

async fn already_signed_input_is_reset<S: PqcSigner>(pqc: S) {
    let (signer, _server) = signer_for(pqc, VectorExpiry::default(), valid_account).await;
    let fee_payer = Pubkey::new_unique();
    let mut tx = v1_transaction(&fee_payer, &[transfer(signer.system_address(), fee_payer)]);
    tx.signatures = vec![Signature::from([7u8; 64]); tx.signatures.len()];

    signer.modify_and_sign_transaction(&mut tx).await.unwrap();

    assert_eq!(tx.signatures.len(), 1);
    assert_eq!(tx.signatures[0], Signature::default());
}

async fn assert_rejected_unchanged<S: PqcSigner>(
    signer: &VectorSigner<S>,
    tx: VersionedTransaction,
) {
    let mut submitted = tx.clone();
    let result = signer.modify_and_sign_transaction(&mut submitted).await;
    assert!(result.is_err());
    assert_eq!(submitted, tx);
}

async fn transaction_shape_rejections<S: PqcSigner>(pqc: S) {
    let (signer, _server) = signer_for(pqc, VectorExpiry::default(), valid_account).await;
    let fee_payer = Pubkey::new_unique();
    let vector = signer.pubkey();
    let system = signer.system_address();

    let mut legacy = create_test_transaction(&system);
    legacy.signatures = vec![Signature::default()];
    let mut vector_instruction = transfer(system, fee_payer);
    vector_instruction.program_id = PROGRAM_ID;

    for tx in [
        legacy,
        v1_transaction(&vector, &[transfer(vector, fee_payer)]),
        v1_transaction(&system, &[transfer(system, fee_payer)]),
        v1_transaction(&fee_payer, &[vector_instruction]),
        v1_transaction(&fee_payer, &[transfer(fee_payer, system)]),
    ] {
        assert_rejected_unchanged(&signer, tx).await;
    }
}

async fn account_rejections<S: PqcSigner>(make: impl Fn() -> S) {
    let cases: [fn(&Scheme, &[u8]) -> serde_json::Value; 6] = [
        |_, _| serde_json::json!({ "jsonrpc": "2.0", "id": 1, "result": { "context": { "slot": SLOT }, "value": null } }),
        |_, _| serde_json::json!({ "jsonrpc": "2.0", "id": 1, "error": { "code": -32602, "message": "bad" } }),
        |scheme, identity| rpc_body(&SYSTEM_PROGRAM.to_string(), &account_data(scheme, identity)),
        |scheme, identity| {
            let mut data = account_data(scheme, identity);
            data[72] ^= 0x7f;
            rpc_body(&PROGRAM_ID.to_string(), &data)
        },
        |scheme, identity| {
            let mut data = account_data(scheme, identity);
            data[32] ^= 1;
            rpc_body(&PROGRAM_ID.to_string(), &data)
        },
        |scheme, identity| {
            let mut data = account_data(scheme, identity);
            data.pop();
            rpc_body(&PROGRAM_ID.to_string(), &data)
        },
    ];
    let fee_payer = Pubkey::new_unique();
    for body in cases {
        let (signer, _server) = signer_for(make(), VectorExpiry::default(), body).await;
        let tx = v1_transaction(&fee_payer, &[transfer(signer.system_address(), fee_payer)]);
        assert_rejected_unchanged(&signer, tx).await;
        assert!(!signer.is_available().await);
    }
}

/// Claims one key and signs with another, so the signature it returns
/// cannot verify.
struct MismatchedSigner<S> {
    claimed: S,
    signing: S,
}

#[async_trait::async_trait]
impl<S: PqcSigner> PqcSigner for MismatchedSigner<S> {
    fn pqc_public_key(&self) -> PqcPublicKey {
        self.claimed.pqc_public_key()
    }

    async fn sign_pqc(&self, message: &[u8]) -> Result<crate::pqc::PqcSignature, SignerError> {
        self.signing.sign_pqc(message).await
    }
}

async fn unverifiable_signature_is_rejected<S: PqcSigner>(claimed: S, signing: S) {
    let (signer, _server) = signer_for(
        MismatchedSigner { claimed, signing },
        VectorExpiry::default(),
        valid_account,
    )
    .await;
    let fee_payer = Pubkey::new_unique();
    let tx = v1_transaction(&fee_payer, &[transfer(signer.system_address(), fee_payer)]);
    let mut submitted = tx.clone();

    let result = signer.modify_and_sign_transaction(&mut submitted).await;

    assert!(matches!(result, Err(SignerError::SigningFailed(_))));
    assert_eq!(submitted, tx);
}

async fn addresses_and_unsupported_methods<S: PqcSigner>(pqc: S) {
    let identity = pqc.pqc_public_key();
    let scheme = vector_scheme(identity.scheme());
    let (signer, _server) = signer_for(pqc, VectorExpiry::default(), valid_account).await;
    let (vector, _) = find_vector_pda(scheme, identity.as_bytes());

    assert_eq!(signer.pubkey(), vector);
    assert_eq!(signer.system_address(), find_system_pda(&vector).0);
    assert!(signer.is_available().await);
    assert!(matches!(
        signer.sign_message(b"hello").await,
        Err(SignerError::SigningFailed(_))
    ));
}

mod mldsa44 {
    use super::*;
    use crate::pqc::MlDsa44Signer;

    fn make() -> MlDsa44Signer {
        MlDsa44Signer::from_seed(&SEED)
    }

    #[tokio::test]
    async fn rewrites_into_advance_then_passthrough() {
        rewrite_shape(make()).await;
    }

    #[tokio::test]
    async fn signature_is_bound_to_the_returned_transaction() {
        signature_binds_returned_bytes(make()).await;
    }

    #[tokio::test]
    async fn passthrough_signers_follow_the_pda_flags() {
        passthrough_signers_follow_flags(make()).await;
    }

    #[tokio::test]
    async fn valid_until_follows_the_expiry() {
        expiry_sets_valid_until(make).await;
    }

    #[tokio::test]
    async fn already_signed_input_comes_back_unsigned() {
        already_signed_input_is_reset(make()).await;
    }

    #[tokio::test]
    async fn invalid_transactions_are_rejected_untouched() {
        transaction_shape_rejections(make()).await;
    }

    #[tokio::test]
    async fn invalid_accounts_are_rejected_untouched() {
        account_rejections(make).await;
    }

    #[tokio::test]
    async fn addresses_and_message_signing() {
        addresses_and_unsupported_methods(make()).await;
    }

    #[tokio::test]
    async fn unverifiable_signature_is_rejected_untouched() {
        unverifiable_signature_is_rejected(make(), MlDsa44Signer::from_seed(&[1u8; PQC_SEED_LEN]))
            .await;
    }
}

mod falcon512 {
    use super::*;
    use crate::pqc::Falcon512Signer;

    fn make() -> Falcon512Signer {
        Falcon512Signer::from_seed(&SEED)
    }

    #[tokio::test]
    async fn rewrites_into_advance_then_passthrough() {
        rewrite_shape(make()).await;
    }

    #[tokio::test]
    async fn signature_is_bound_to_the_returned_transaction() {
        signature_binds_returned_bytes(make()).await;
    }

    #[tokio::test]
    async fn passthrough_signers_follow_the_pda_flags() {
        passthrough_signers_follow_flags(make()).await;
    }

    #[tokio::test]
    async fn valid_until_follows_the_expiry() {
        expiry_sets_valid_until(make).await;
    }

    #[tokio::test]
    async fn already_signed_input_comes_back_unsigned() {
        already_signed_input_is_reset(make()).await;
    }

    #[tokio::test]
    async fn invalid_transactions_are_rejected_untouched() {
        transaction_shape_rejections(make()).await;
    }

    #[tokio::test]
    async fn invalid_accounts_are_rejected_untouched() {
        account_rejections(make).await;
    }

    #[tokio::test]
    async fn addresses_and_message_signing() {
        addresses_and_unsupported_methods(make()).await;
    }

    #[tokio::test]
    async fn unverifiable_signature_is_rejected_untouched() {
        unverifiable_signature_is_rejected(
            make(),
            Falcon512Signer::from_seed(&[1u8; PQC_SEED_LEN]),
        )
        .await;
    }
}

#[test]
fn non_https_rpc_url_is_rejected() {
    use crate::pqc::MlDsa44Signer;

    for rpc_url in [
        "http://rpc.example.com",
        "ftp://rpc.example.com",
        "not a url",
    ] {
        let result = VectorSigner::from_config(VectorSignerConfig {
            signer: MlDsa44Signer::from_seed(&SEED),
            rpc_url: rpc_url.to_string(),
            expiry: VectorExpiry::default(),
            http_client_config: None,
        });
        assert!(
            matches!(result, Err(SignerError::ConfigError(_))),
            "{rpc_url}"
        );
    }
    assert!(VectorSigner::from_config(VectorSignerConfig {
        signer: MlDsa44Signer::from_seed(&SEED),
        rpc_url: "https://rpc.example.com".to_string(),
        expiry: VectorExpiry::default(),
        http_client_config: None,
    })
    .is_ok());
}
