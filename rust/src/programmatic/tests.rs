use spl_ed25519_programmatic_signer_interface::instruction::Instruction as ProgramInstruction;
use spl_ed25519_programmatic_signer_interface::signing::sign_execution_message;
use spl_programmatic_signer_core::instruction::close_nonce;

use super::*;
use crate::memory::MemorySigner;
use solana_sdk_ids::{system_program, sysvar::recent_blockhashes};

use crate::sdk_adapter::{AccountMeta, Hash, Keypair, Signer};
use crate::signature_util::verifies;
use crate::test_util::{create_test_transaction_with_lookups, create_transfer_instruction};

const SOURCE_FAILURE: &str = "nonce source unavailable";
const NONCE: [u8; 32] = [9u8; 32];
const MEMO_PROGRAM: Pubkey = Pubkey::from_str_const("MemoSq4gqABAXKb96qnH8TuaS7Ex4b4X5GaX2NfwWuZ");

#[derive(Clone, Copy)]
enum Version {
    Legacy,
    V0,
    V1,
}

const VERSIONS: [Version; 3] = [Version::Legacy, Version::V0, Version::V1];

struct StubNonceSource(Option<ProgrammaticNonceAccount>);

#[async_trait::async_trait]
impl ProgrammaticNonceSource for StubNonceSource {
    async fn nonce_account(
        &self,
        _address: &Pubkey,
    ) -> Result<ProgrammaticNonceAccount, SignerError> {
        self.0
            .clone()
            .ok_or_else(|| SignerError::remote_api(SOURCE_FAILURE))
    }
}

/// Reports one key but signs with another, like a backend that signed the
/// wrong bytes or with the wrong key.
struct MismatchedSigner {
    claimed: Pubkey,
    actual: Keypair,
}

#[async_trait::async_trait]
impl SolanaSigner for MismatchedSigner {
    fn pubkey(&self) -> Pubkey {
        self.claimed
    }

    async fn sign_message(&self, message: &[u8]) -> Result<Signature, SignerError> {
        Ok(self.actual.sign_message(message))
    }

    async fn is_available(&self) -> bool {
        true
    }
}

fn nonce_data(authority: &Pubkey) -> Vec<u8> {
    let mut data = NONCE.to_vec();
    data.extend_from_slice(authority.as_ref());
    data.extend_from_slice(&42u64.to_le_bytes());
    data
}

fn pda_of(authority: &Pubkey) -> Pubkey {
    ProgrammaticPda::derive_address(&PROGRAM_ID, authority)
}

fn valid_nonce_account(authority: &Pubkey) -> ProgrammaticNonceAccount {
    ProgrammaticNonceAccount {
        owner: PROGRAM_ID,
        data: nonce_data(&pda_of(authority)),
    }
}

fn signer_with<S: SolanaSigner>(
    authority: S,
    nonce: Option<ProgrammaticNonceAccount>,
) -> ProgrammaticSigner<S> {
    ProgrammaticSigner::from_config(ProgrammaticSignerConfig {
        authority,
        nonce_account: Pubkey::new_unique(),
        nonce_source: Arc::new(StubNonceSource(nonce)),
    })
}

fn setup() -> (Keypair, ProgrammaticSigner<MemorySigner>) {
    let keypair = Keypair::new();
    let nonce = valid_nonce_account(&keypair.pubkey());
    let authority = MemorySigner::new(keypair.insecure_clone());
    (keypair, signer_with(authority, Some(nonce)))
}

fn transfer(from: Pubkey, to: Pubkey) -> Instruction {
    create_transfer_instruction(&from, &to, 1_000)
}

fn compute_unit_price() -> Instruction {
    let mut data = vec![3];
    data.extend_from_slice(&1u64.to_le_bytes());
    Instruction {
        program_id: compute_budget::ID,
        accounts: vec![],
        data,
    }
}

fn advance_durable_nonce(authority: Pubkey) -> Instruction {
    Instruction {
        program_id: system_program::ID,
        accounts: vec![
            AccountMeta::new(Pubkey::new_unique(), false),
            AccountMeta::new_readonly(recent_blockhashes::ID, false),
            AccountMeta::new_readonly(authority, true),
        ],
        data: vec![4, 0, 0, 0],
    }
}

fn memo(text: &str) -> Instruction {
    Instruction {
        program_id: MEMO_PROGRAM,
        accounts: vec![],
        data: text.as_bytes().to_vec(),
    }
}

fn transaction(
    version: Version,
    fee_payer: &Pubkey,
    instructions: &[Instruction],
) -> VersionedTransaction {
    let blockhash = Hash::new_unique();
    let message = match version {
        Version::Legacy => VersionedMessage::Legacy(Message::new_with_blockhash(
            instructions,
            Some(fee_payer),
            &blockhash,
        )),
        Version::V0 => VersionedMessage::V0(
            v0::Message::try_compile(fee_payer, instructions, &[], blockhash).unwrap(),
        ),
        Version::V1 => VersionedMessage::V1(
            v1::Message::try_compile_with_config(
                fee_payer,
                instructions,
                blockhash,
                v1::TransactionConfig::empty().with_compute_unit_limit(400_000),
            )
            .unwrap(),
        ),
    };
    VersionedTransaction {
        signatures: vec![
            Signature::default();
            usize::from(message.header().num_required_signatures)
        ],
        message,
    }
}

fn transfer_tx<S: SolanaSigner>(
    version: Version,
    signer: &ProgrammaticSigner<S>,
    fee_payer: &Pubkey,
) -> VersionedTransaction {
    transaction(version, fee_payer, &[transfer(signer.pubkey(), *fee_payer)])
}

struct ProgramView {
    message: v1::Message,
    signatures: Vec<AuthoritySignature>,
    relay_signers: Vec<u8>,
}

/// Rebuilds the signed message the way the program's `Execute` does: from the
/// instruction's accounts and data, with the default transaction config.
fn program_view(execute_ix: &Instruction) -> ProgramView {
    let ProgramInstruction::Execute {
        signatures,
        relay_signers,
        header,
        expected_nonce,
        instructions,
    } = ProgramInstruction::try_from_bytes(&execute_ix.data).unwrap()
    else {
        panic!("expected an Execute instruction");
    };
    ProgramView {
        message: v1::Message::new(
            header,
            v1::TransactionConfig::default(),
            expected_nonce,
            execute_ix.accounts.iter().map(|meta| meta.pubkey).collect(),
            instructions,
        ),
        signatures,
        relay_signers,
    }
}

fn execute_of(tx: &VersionedTransaction) -> Instruction {
    let mut executes = decompile(&tx.message)
        .into_iter()
        .filter(|ix| ix.program_id == PROGRAM_ID);
    let execute_ix = executes.next().expect("no Execute instruction");
    assert!(
        executes.next().is_none(),
        "more than one Execute instruction"
    );
    execute_ix
}

fn rejection(result: Result<SignTransactionResult, SignerError>) -> String {
    match result {
        Err(SignerError::SigningFailed(message)) => message,
        other => panic!("expected a signing rejection, got {other:?}"),
    }
}

#[tokio::test]
async fn authority_signature_verifies_over_the_message_the_program_rebuilds() {
    for version in VERSIONS {
        let (keypair, signer) = setup();
        let fee_payer = Pubkey::new_unique();
        let mut tx = transfer_tx(version, &signer, &fee_payer);

        signer.modify_and_sign_transaction(&mut tx).await.unwrap();

        let view = program_view(&execute_of(&tx));
        view.message.validate().unwrap();
        let bytes = view.message.serialize();
        let [entry] = view.signatures.as_slice() else {
            panic!("expected one authority signature");
        };
        let authority_index = usize::from(entry.account_index);
        assert_eq!(view.message.account_keys[authority_index], keypair.pubkey());
        assert!(authority_index < usize::from(view.message.header.num_required_signatures));
        assert!(verifies(&entry.signature, &keypair.pubkey(), &bytes));
        assert_eq!(view.message.lifetime_specifier, Hash::new_from_array(NONCE));
        assert_eq!(
            sign_execution_message(&view.message, &[&keypair]).unwrap(),
            view.signatures,
        );
    }
}

#[tokio::test]
async fn execution_message_consumes_the_configured_nonce_under_the_pda() {
    let (keypair, signer) = setup();
    let mut tx = transfer_tx(Version::V1, &signer, &Pubkey::new_unique());

    signer.modify_and_sign_transaction(&mut tx).await.unwrap();

    let message = program_view(&execute_of(&tx)).message;
    let consume = &message.instructions[0];
    assert_eq!(
        message.account_keys[usize::from(consume.program_id_index)],
        PROGRAM_ID
    );
    let accounts = consume
        .accounts
        .iter()
        .map(|&index| message.account_keys[usize::from(index)])
        .collect::<Vec<_>>();
    assert_eq!(
        accounts,
        [pda_of(&keypair.pubkey()), signer.nonce_account()]
    );
    assert_eq!(message.instructions.len(), 2);
}

#[tokio::test]
async fn returns_the_rewritten_transaction_as_partial() {
    let (_, signer) = setup();
    let mut tx = transfer_tx(Version::V1, &signer, &Pubkey::new_unique());

    let result = signer.modify_and_sign_transaction(&mut tx).await.unwrap();

    let SignTransactionResult::Partial((encoded, signature)) = result else {
        panic!("expected a partial result");
    };
    assert_eq!(
        encoded,
        TransactionUtil::serialize_transaction(&tx).unwrap()
    );
    assert_eq!(signature, Signature::default());
    assert!(tx.signatures.iter().all(|s| *s == Signature::default()));
}

#[tokio::test]
async fn keeps_the_version_fee_payer_and_lifetime() {
    for version in VERSIONS {
        let (_, signer) = setup();
        let fee_payer = Pubkey::new_unique();
        let mut tx = transfer_tx(version, &signer, &fee_payer);
        let original = tx.message.clone();

        signer.modify_and_sign_transaction(&mut tx).await.unwrap();

        assert_eq!(
            std::mem::discriminant(&tx.message),
            std::mem::discriminant(&original)
        );
        assert_eq!(tx.message.static_account_keys()[0], fee_payer);
        assert_eq!(tx.message.recent_blockhash(), original.recent_blockhash());
        if let (VersionedMessage::V1(rewritten), VersionedMessage::V1(original)) =
            (&tx.message, &original)
        {
            assert_eq!(rewritten.config, original.config);
        }
    }
}

#[tokio::test]
async fn outer_transaction_needs_only_the_fee_payer_and_relay_signers() {
    for version in VERSIONS {
        let (keypair, signer) = setup();
        let fee_payer = Pubkey::new_unique();
        let cosigner = Pubkey::new_unique();
        let mut tx = transaction(
            version,
            &fee_payer,
            &[
                transfer(signer.pubkey(), fee_payer),
                transfer(fee_payer, cosigner),
                transfer(cosigner, fee_payer),
                transfer(signer.pubkey(), fee_payer),
            ],
        );

        signer.modify_and_sign_transaction(&mut tx).await.unwrap();

        let header = tx.message.header();
        let outer_signers =
            &tx.message.static_account_keys()[..usize::from(header.num_required_signatures)];
        assert_eq!(outer_signers.len(), 2);
        assert!(outer_signers.contains(&fee_payer));
        assert!(outer_signers.contains(&cosigner));
        assert!(!outer_signers.contains(&signer.pubkey()));
        assert!(!outer_signers.contains(&keypair.pubkey()));

        let execute_ix = execute_of(&tx);
        let view = program_view(&execute_ix);
        let relayed = view
            .relay_signers
            .iter()
            .map(|&index| view.message.account_keys[usize::from(index)])
            .collect::<Vec<_>>();
        assert_eq!(relayed.len(), 2);
        assert!(relayed.contains(&fee_payer));
        assert!(relayed.contains(&cosigner));
        for meta in &execute_ix.accounts {
            assert_eq!(meta.is_signer, relayed.contains(&meta.pubkey));
        }
    }
}

#[tokio::test]
async fn authority_signs_instructions_that_do_not_mention_the_pda() {
    for version in VERSIONS {
        let (_, signer) = setup();
        let counterparty = Pubkey::new_unique();
        let pda = signer.pubkey();
        let swap = [
            memo("before"),
            transfer(pda, counterparty),
            compute_unit_price(),
            transfer(counterparty, Pubkey::new_unique()),
            memo("guard"),
        ];
        let mut tx = transaction(version, &counterparty, &swap);

        signer.modify_and_sign_transaction(&mut tx).await.unwrap();

        let outer = decompile(&tx.message);
        assert_eq!(outer.len(), 2);
        assert_eq!(outer[0].program_id, compute_budget::ID);
        let message = program_view(&outer[1]).message;
        let signed = &decompile(&VersionedMessage::V1(message))[1..];
        let expected = [&swap[0], &swap[1], &swap[3], &swap[4]].map(Clone::clone);
        assert!(same_instructions(signed, &expected));
    }
}

#[tokio::test]
async fn keeps_a_durable_nonce_advance_first() {
    for version in VERSIONS {
        let (_, signer) = setup();
        let fee_payer = Pubkey::new_unique();
        let advance = advance_durable_nonce(fee_payer);
        let mut tx = transaction(
            version,
            &fee_payer,
            &[
                advance.clone(),
                compute_unit_price(),
                transfer(signer.pubkey(), fee_payer),
            ],
        );

        signer.modify_and_sign_transaction(&mut tx).await.unwrap();

        assert!(tx.uses_durable_nonce());
        let outer = decompile(&tx.message);
        assert_eq!(outer.len(), 3);
        assert_eq!(outer[0].data, advance.data);
        assert_eq!(outer[1].program_id, compute_budget::ID);
        assert_eq!(outer[2].program_id, PROGRAM_ID);
    }
}

#[tokio::test]
async fn wraps_the_nonce_management_instructions_the_program_allows() {
    let (_, signer) = setup();
    let fee_payer = Pubkey::new_unique();
    let pda = signer.pubkey();
    let close = close_nonce(&PROGRAM_ID, &pda, &signer.nonce_account(), &fee_payer);
    let mut tx = transaction(
        Version::V1,
        &fee_payer,
        &[transfer(pda, fee_payer), close.clone()],
    );

    signer.modify_and_sign_transaction(&mut tx).await.unwrap();

    let message = program_view(&execute_of(&tx)).message;
    let payload = &message.instructions[1..];
    assert_eq!(payload.len(), 2);
    assert_eq!(payload[1].data, close.data);
}

#[tokio::test]
async fn rejects_a_signature_that_does_not_verify() {
    let keypair = Keypair::new();
    let authority = MismatchedSigner {
        claimed: keypair.pubkey(),
        actual: Keypair::new(),
    };
    let nonce = valid_nonce_account(&keypair.pubkey());
    let signer = signer_with(authority, Some(nonce));
    let mut tx = transfer_tx(Version::V1, &signer, &Pubkey::new_unique());
    let original = tx.clone();

    let message = rejection(signer.modify_and_sign_transaction(&mut tx).await);

    assert!(
        message.contains("Signature verification failed"),
        "{message}"
    );
    assert_eq!(tx, original);
}

#[tokio::test]
async fn rejects_transactions_it_cannot_wrap() {
    let (keypair, signer) = setup();
    let pda = signer.pubkey();
    let fee_payer = Pubkey::new_unique();
    let with_lookups = create_test_transaction_with_lookups(&fee_payer);
    let cases = [
        (
            "address lookup tables",
            with_lookups,
            "address lookup tables are not supported",
        ),
        (
            "PDA fee payer",
            transaction(Version::V1, &pda, &[transfer(pda, fee_payer)]),
            "fee payer cannot be the programmatic signer",
        ),
        (
            "authority in the transaction",
            transaction(
                Version::V1,
                &fee_payer,
                &[
                    transfer(pda, fee_payer),
                    transfer(keypair.pubkey(), fee_payer),
                ],
            ),
            "authority key cannot appear",
        ),
        (
            "no PDA signature",
            transaction(Version::V1, &fee_payer, &[memo("hi")]),
            "signs no instruction",
        ),
        (
            "PDA only as a writable account",
            transaction(Version::V1, &fee_payer, &[transfer(fee_payer, pda)]),
            "signs no instruction",
        ),
        (
            "already wrapped",
            transaction(
                Version::V1,
                &fee_payer,
                &[
                    transfer(pda, fee_payer),
                    Instruction {
                        program_id: PROGRAM_ID,
                        accounts: vec![],
                        data: vec![4],
                    },
                ],
            ),
            "already invokes the programmatic signer program",
        ),
        (
            "PDA as durable nonce authority",
            transaction(
                Version::V1,
                &fee_payer,
                &[advance_durable_nonce(pda), transfer(pda, fee_payer)],
            ),
            "cannot sign a durable nonce advance",
        ),
    ];
    for (name, mut tx, expected) in cases {
        let message = rejection(signer.modify_and_sign_transaction(&mut tx).await);
        assert!(message.contains(expected), "{name}: {message}");
    }
}

#[tokio::test]
async fn rejects_programs_the_runtime_refuses_to_call_by_cpi() {
    let (_, signer) = setup();
    let fee_payer = Pubkey::new_unique();
    for program_id in [
        native_loader::ID,
        bpf_loader::ID,
        bpf_loader_deprecated::ID,
        ed25519_program::ID,
        secp256k1_program::ID,
        secp256r1_program::ID,
    ] {
        let forbidden = Instruction {
            program_id,
            accounts: vec![],
            data: vec![],
        };
        let mut tx = transaction(
            Version::V1,
            &fee_payer,
            &[forbidden, transfer(signer.pubkey(), fee_payer)],
        );
        let message = rejection(signer.modify_and_sign_transaction(&mut tx).await);
        assert!(
            message.contains("cannot run inside Execute"),
            "{program_id}: {message}"
        );
    }
}

#[tokio::test]
async fn rejects_a_rewrite_over_the_size_limit_before_signing() {
    for version in VERSIONS {
        let claimed = Pubkey::new_unique();
        let authority = MismatchedSigner {
            claimed,
            actual: Keypair::new(),
        };
        let signer = signer_with(authority, Some(valid_nonce_account(&claimed)));
        let fee_payer = Pubkey::new_unique();
        let with_memo = |length: usize| {
            transaction(
                version,
                &fee_payer,
                &[
                    transfer(signer.pubkey(), fee_payer),
                    memo(&"m".repeat(length)),
                ],
            )
        };
        let wire_size = |tx: &VersionedTransaction| serialize_wire_transaction(tx).unwrap().len();
        let limit = size_limit(&with_memo(0).message);
        let mut tx = with_memo(limit - wire_size(&with_memo(0)) - 2);
        assert!(wire_size(&tx) <= limit);

        let message = rejection(signer.modify_and_sign_transaction(&mut tx).await);

        assert!(
            message.contains("the rewritten transaction exceeds the size limit"),
            "{message}"
        );
    }
}

#[tokio::test]
async fn rejects_an_unusable_transaction_before_reading_the_nonce() {
    let signer = signer_with(MemorySigner::new(Keypair::new()), None);
    let fee_payer = Pubkey::new_unique();
    let pda = signer.pubkey();
    let mut cases = VERSIONS
        .map(|version| {
            let oversized = [
                transfer(pda, fee_payer),
                memo(&"m".repeat(v1::MAX_TRANSACTION_SIZE)),
            ];
            (
                transaction(version, &fee_payer, &oversized),
                "the transaction exceeds the size limit",
            )
        })
        .to_vec();
    for version in VERSIONS {
        let with_memo = |length: usize| {
            transaction(
                version,
                &fee_payer,
                &[transfer(pda, fee_payer), memo(&"m".repeat(length))],
            )
        };
        let limit = size_limit(&with_memo(0).message);
        let fits_without_signatures = with_memo(limit - with_memo(0).message.serialize().len() - 2);
        assert!(fits_without_signatures.message.serialize().len() <= limit);
        cases.push((
            fits_without_signatures,
            "the transaction exceeds the size limit",
        ));
    }
    let mut too_many_keys = memo("");
    too_many_keys.accounts = (0..252)
        .map(|_| AccountMeta::new_readonly(Pubkey::new_unique(), false))
        .collect();
    cases.push((
        transaction(
            Version::Legacy,
            &fee_payer,
            &[transfer(pda, fee_payer), too_many_keys],
        ),
        "the transaction exceeds the size limit",
    ));
    let mut malformed = transfer_tx(Version::Legacy, &signer, &fee_payer);
    let VersionedMessage::Legacy(message) = &mut malformed.message else {
        unreachable!()
    };
    message.header.num_required_signatures = u8::MAX;
    cases.push((malformed, "the message is invalid"));

    for (mut tx, expected) in cases {
        let message = rejection(signer.modify_and_sign_transaction(&mut tx).await);
        assert!(message.contains(expected), "{message}");
    }
}

#[tokio::test]
async fn rejects_a_nonce_account_the_program_would_refuse() {
    let keypair = Keypair::new();
    let authority = keypair.pubkey();
    let pda = pda_of(&authority);
    let cases = [
        (
            "wrong owner",
            ProgrammaticNonceAccount {
                owner: system_program::ID,
                data: nonce_data(&pda),
            },
            "not owned by the programmatic signer program",
        ),
        (
            "uninitialized",
            ProgrammaticNonceAccount {
                owner: PROGRAM_ID,
                data: vec![0; Nonce::LEN],
            },
            "not an initialized nonce",
        ),
        (
            "wrong length",
            ProgrammaticNonceAccount {
                owner: PROGRAM_ID,
                data: nonce_data(&pda)[..Nonce::LEN - 1].to_vec(),
            },
            "not an initialized nonce",
        ),
        (
            "authority is the key, not the PDA",
            ProgrammaticNonceAccount {
                owner: PROGRAM_ID,
                data: nonce_data(&authority),
            },
            "authority is not the programmatic signer",
        ),
    ];
    for (name, account, expected) in cases {
        let signer = signer_with(MemorySigner::new(keypair.insecure_clone()), Some(account));
        let mut tx = transfer_tx(Version::V1, &signer, &Pubkey::new_unique());
        let message = rejection(signer.modify_and_sign_transaction(&mut tx).await);
        assert!(message.contains(expected), "{name}: {message}");
    }
}

#[tokio::test]
async fn propagates_a_nonce_source_failure() {
    let signer = signer_with(MemorySigner::new(Keypair::new()), None);
    let mut tx = transfer_tx(Version::V1, &signer, &Pubkey::new_unique());

    let error = signer
        .modify_and_sign_transaction(&mut tx)
        .await
        .unwrap_err();

    assert!(
        matches!(&error, SignerError::RemoteApiError { detail, .. } if detail == SOURCE_FAILURE),
        "{error:?}"
    );
}

#[tokio::test]
async fn pubkey_is_the_pda_and_sign_message_is_unsupported() {
    let (keypair, signer) = setup();

    assert_eq!(signer.pubkey(), pda_of(&keypair.pubkey()));
    assert!(matches!(
        signer.sign_message(b"hello").await,
        Err(SignerError::SigningFailed(_))
    ));
}
