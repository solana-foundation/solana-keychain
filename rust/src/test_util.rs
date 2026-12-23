use std::str::FromStr;

#[cfg(any(feature = "sdk-v4", feature = "sdk-v5"))]
use crate::sdk_adapter::v1::{Message as V1Message, TransactionConfig};
use crate::sdk_adapter::{
    v0, AccountMeta, Hash, Instruction, Message, MessageAddressTableLookup, Pubkey, Signature,
    Transaction, VersionedMessage, VersionedTransaction,
};

pub fn create_transfer_instruction(from: &Pubkey, to: &Pubkey, lamports: u64) -> Instruction {
    Instruction {
        program_id: Pubkey::from_str("11111111111111111111111111111111").unwrap(),
        accounts: vec![AccountMeta::new(*from, true), AccountMeta::new(*to, false)],
        data: {
            let mut data = vec![2, 0, 0, 0];
            data.extend_from_slice(&lamports.to_le_bytes());
            data
        },
    }
}

pub fn create_test_transaction(from: &Pubkey) -> VersionedTransaction {
    let to = Pubkey::new_unique();
    create_test_transaction_with_recipient(from, &to)
}

pub fn create_test_transaction_with_recipient(from: &Pubkey, to: &Pubkey) -> VersionedTransaction {
    let instruction = create_transfer_instruction(from, to, 1_000_000);
    let message = Message::new(&[instruction], Some(from));
    let mut tx = Transaction::new_unsigned(message);
    tx.message.recent_blockhash = Hash::default();
    tx.into()
}

/// Build a v0 test transaction whose message references an address lookup table.
pub fn create_test_transaction_with_lookups(from: &Pubkey) -> VersionedTransaction {
    let message = v0::Message {
        account_keys: vec![*from],
        address_table_lookups: vec![MessageAddressTableLookup {
            account_key: Pubkey::new_unique(),
            writable_indexes: vec![0],
            readonly_indexes: vec![],
        }],
        ..Default::default()
    };
    VersionedTransaction {
        signatures: vec![Signature::default()],
        message: VersionedMessage::V0(message),
    }
}

/// Insert `pubkey` as a second required signer in a legacy test transaction.
pub fn add_required_signer(transaction: &mut VersionedTransaction, pubkey: Pubkey) {
    let VersionedMessage::Legacy(message) = &mut transaction.message else {
        panic!("test helper only mutates legacy messages");
    };
    message.account_keys.insert(1, pubkey);
    message.header.num_required_signatures = 2;
}

#[cfg(any(feature = "sdk-v4", feature = "sdk-v5"))]
pub fn create_test_v1_transaction(from: &Pubkey) -> VersionedTransaction {
    let to = Pubkey::new_unique();
    let instruction = create_transfer_instruction(from, &to, 1_000_000);
    let config = TransactionConfig::empty()
        .with_compute_unit_limit(30_000)
        .with_loaded_accounts_data_size_limit(65_536);
    let message = V1Message::try_compile_with_config(from, &[instruction], Hash::default(), config)
        .expect("v1 test message should compile");

    VersionedTransaction {
        signatures: vec![Signature::default(); usize::from(message.header.num_required_signatures)],
        message: VersionedMessage::V1(message),
    }
}

#[cfg(feature = "_pqc")]
pub mod pqc {
    use fips204::ml_dsa_44::PublicKey;
    use fips204::traits::{SerDes, Verifier};
    use solana_falcon512::{Falcon512Pubkey, Falcon512Signature};
    pub use vector_interface::{signed, SIGNED_LEN, SIGNED_PREFIX};

    use crate::pqc::PqcScheme;

    pub const DIGEST_LEN: usize = SIGNED_LEN - SIGNED_PREFIX.len();

    #[derive(Debug, PartialEq, Eq)]
    pub struct SignatureInvalid;

    pub fn verify_signature(
        scheme: PqcScheme,
        public_key: &[u8],
        digest: &[u8; DIGEST_LEN],
        signature: &[u8],
    ) -> Result<(), SignatureInvalid> {
        let message = signed(digest);
        let valid = match scheme {
            PqcScheme::MlDsa44 => {
                let key = public_key
                    .try_into()
                    .ok()
                    .and_then(|key| PublicKey::try_from_bytes(key).ok());
                let signature = signature.try_into().ok();
                key.zip(signature)
                    .is_some_and(|(key, signature)| key.verify(&message, &signature, &[]))
            }
            PqcScheme::Falcon512 => {
                let key = public_key
                    .try_into()
                    .ok()
                    .map(Falcon512Pubkey::<false>::from_bytes);
                let signature = Falcon512Signature::try_from_slice(signature).ok();
                key.zip(signature)
                    .is_some_and(|(key, signature)| signature.verify(&message, &key))
            }
        };
        valid.then_some(()).ok_or(SignatureInvalid)
    }
}
