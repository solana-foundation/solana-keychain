//! Golden vectors shared with `@solana/keychain-pqc`. See `test-vectors/pqc/README.md`.

use fips204::ml_dsa_44::KG;
use fips204::traits::{KeyGen, SerDes};
use serde::{Deserialize, Deserializer};
use vector_core::{signed, verify_signature, Scheme, VerifyError, FALCON512, MLDSA44};

use super::{Falcon512Signer, MlDsa44Signer, PQC_SEED_LEN};
use crate::traits::PqcSigner;

const RUST_VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../test-vectors/pqc/rust.json"
));
const TYPESCRIPT_VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../test-vectors/pqc/typescript.json"
));

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vectors {
    #[serde(deserialize_with = "hex")]
    digest: Vec<u8>,
    #[serde(deserialize_with = "hex")]
    message: Vec<u8>,
    ml_dsa44: SchemeVector,
    falcon512: SchemeVector,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SchemeVector {
    #[serde(deserialize_with = "hex")]
    seed: Vec<u8>,
    #[serde(deserialize_with = "hex")]
    secret_key: Vec<u8>,
    #[serde(deserialize_with = "hex")]
    public_key: Vec<u8>,
    #[serde(deserialize_with = "hex")]
    signature: Vec<u8>,
}

fn hex<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    let hex = String::deserialize(deserializer)?;
    if hex.len() % 2 != 0 {
        return Err(serde::de::Error::custom("odd-length hex"));
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(serde::de::Error::custom))
        .collect()
}

impl Vectors {
    fn load(json: &str) -> Self {
        serde_json::from_str(json).unwrap()
    }

    fn digest(&self) -> [u8; 32] {
        self.digest.as_slice().try_into().unwrap()
    }
}

fn verify(scheme: &Scheme, vector: &SchemeVector, digest: &[u8; 32]) -> Result<(), VerifyError> {
    verify_signature(scheme, &vector.public_key, digest, &vector.signature)
}

#[test]
fn both_files_sign_vector_framing_of_the_same_digest() {
    for vectors in [
        Vectors::load(RUST_VECTORS),
        Vectors::load(TYPESCRIPT_VECTORS),
    ] {
        assert_eq!(vectors.digest(), [7u8; 32]);
        assert_eq!(vectors.message, signed(&vectors.digest()));
    }
}

#[test]
fn typescript_mldsa44_seed_and_secret_key_give_its_public_key() {
    let ts = Vectors::load(TYPESCRIPT_VECTORS).ml_dsa44;
    assert_eq!(ts.seed.len(), PQC_SEED_LEN);

    for bytes in [&ts.seed, &ts.secret_key] {
        let signer = MlDsa44Signer::from_bytes(bytes).unwrap();
        assert_eq!(signer.pqc_public_key().as_bytes(), ts.public_key);
    }
}

#[test]
fn typescript_falcon512_secret_key_gives_its_public_key() {
    let ts = Vectors::load(TYPESCRIPT_VECTORS).falcon512;
    let signer = Falcon512Signer::from_bytes(&ts.secret_key).unwrap();
    assert_eq!(signer.pqc_public_key().as_bytes(), ts.public_key);
}

#[test]
fn typescript_signatures_verify_with_vector_core() {
    let ts = Vectors::load(TYPESCRIPT_VECTORS);
    let digest = ts.digest();
    assert_eq!(verify(&MLDSA44, &ts.ml_dsa44, &digest), Ok(()));
    assert_eq!(verify(&FALCON512, &ts.falcon512, &digest), Ok(()));
}

#[test]
fn typescript_signatures_rejected_for_other_digest() {
    let ts = Vectors::load(TYPESCRIPT_VECTORS);
    let other = [8u8; 32];
    assert_eq!(
        verify(&MLDSA44, &ts.ml_dsa44, &other),
        Err(VerifyError::SignatureInvalid)
    );
    assert_eq!(
        verify(&FALCON512, &ts.falcon512, &other),
        Err(VerifyError::SignatureInvalid)
    );
}

#[tokio::test]
async fn rust_signer_with_typescript_secret_key_signs_for_its_public_key() {
    let ts = Vectors::load(TYPESCRIPT_VECTORS);
    let digest = ts.digest();

    let ml_dsa = MlDsa44Signer::from_bytes(&ts.ml_dsa44.secret_key).unwrap();
    let signature = ml_dsa.sign_pqc(&signed(&digest)).await.unwrap();
    assert_eq!(
        verify_signature(
            &MLDSA44,
            &ts.ml_dsa44.public_key,
            &digest,
            signature.as_bytes()
        ),
        Ok(())
    );

    let falcon = Falcon512Signer::from_bytes(&ts.falcon512.secret_key).unwrap();
    let signature = falcon.sign_pqc(&signed(&digest)).await.unwrap();
    assert_eq!(
        verify_signature(
            &FALCON512,
            &ts.falcon512.public_key,
            &digest,
            signature.as_bytes()
        ),
        Ok(())
    );
}

#[test]
fn rust_seeds_derive_the_listed_keys() {
    let rust = Vectors::load(RUST_VECTORS);
    let ml_dsa_seed: [u8; PQC_SEED_LEN] = rust.ml_dsa44.seed.as_slice().try_into().unwrap();
    let falcon_seed: [u8; PQC_SEED_LEN] = rust.falcon512.seed.as_slice().try_into().unwrap();

    assert_eq!(
        MlDsa44Signer::from_seed(&ml_dsa_seed)
            .pqc_public_key()
            .as_bytes(),
        rust.ml_dsa44.public_key
    );
    let (_, secret_key) = KG::keygen_from_seed(&ml_dsa_seed);
    assert_eq!(secret_key.into_bytes().as_slice(), rust.ml_dsa44.secret_key);
    assert_eq!(
        Falcon512Signer::from_seed(&falcon_seed)
            .pqc_public_key()
            .as_bytes(),
        rust.falcon512.public_key
    );
}

#[test]
fn rust_secret_keys_import_to_the_listed_public_keys() {
    let rust = Vectors::load(RUST_VECTORS);
    assert_eq!(
        MlDsa44Signer::from_bytes(&rust.ml_dsa44.secret_key)
            .unwrap()
            .pqc_public_key()
            .as_bytes(),
        rust.ml_dsa44.public_key
    );
    assert_eq!(
        Falcon512Signer::from_bytes(&rust.falcon512.secret_key)
            .unwrap()
            .pqc_public_key()
            .as_bytes(),
        rust.falcon512.public_key
    );
}

#[test]
fn rust_signatures_verify_with_vector_core() {
    let rust = Vectors::load(RUST_VECTORS);
    let digest = rust.digest();
    assert_eq!(verify(&MLDSA44, &rust.ml_dsa44, &digest), Ok(()));
    assert_eq!(verify(&FALCON512, &rust.falcon512, &digest), Ok(()));
}
