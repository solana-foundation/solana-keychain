//! AWS KMS post-quantum signer for ML-DSA-44 keys.

use std::fmt;

use async_trait::async_trait;
use aws_config::{BehaviorVersion, Region};
use aws_sdk_kms::{
    primitives::Blob,
    types::{MessageType, SigningAlgorithmSpec},
    Client as KmsClient,
};
use fips204::ml_dsa_44::PublicKey;
use sha3::{
    digest::{ExtendableOutput, Update},
    Shake256,
};

use super::{
    parse_mldsa44_public_key, verify_mldsa44_signature, PqcPublicKey, PqcSignature,
    MLDSA44_PUBLIC_KEY_LEN,
};
use crate::error::SignerError;
use crate::http_client_config::aws_kms_https_client;
use crate::traits::PqcSigner;

const AWS_KMS_MLDSA44_KEY_SPEC: &str = "ML_DSA_44";
const AWS_KMS_KEY_USAGE: &str = "SIGN_VERIFY";

/// Maximum message size accepted by AWS KMS `Sign` with `MessageType::Raw`.
const AWS_KMS_MAX_RAW_MESSAGE_LEN: usize = 4096;

/// DER SubjectPublicKeyInfo header for an ML-DSA-44 key (RFC 9881):
/// SEQUENCE (1,330 bytes), AlgorithmIdentifier with OID 2.16.840.1.101.3.4.3.17
/// (no parameters), then a 1,313-byte BIT STRING with zero unused bits.
const MLDSA44_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x05, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x11, 0x03, 0x82, 0x05, 0x21, 0x00,
];

/// Extract the raw 1,312-byte ML-DSA-44 public key from a DER-encoded
/// SubjectPublicKeyInfo returned by AWS KMS `GetPublicKey`.
pub(crate) fn mldsa44_key_from_spki_der(der: &[u8]) -> Option<[u8; MLDSA44_PUBLIC_KEY_LEN]> {
    if der.len() != MLDSA44_SPKI_PREFIX.len() + MLDSA44_PUBLIC_KEY_LEN
        || der[..MLDSA44_SPKI_PREFIX.len()] != MLDSA44_SPKI_PREFIX
    {
        return None;
    }
    der[MLDSA44_SPKI_PREFIX.len()..].try_into().ok()
}

/// Configuration for creating an [`AwsKmsPqcSigner`].
#[derive(Clone)]
pub struct AwsKmsPqcSignerConfig {
    /// AWS KMS key ID or ARN (must be an `ML_DSA_44` `SIGN_VERIFY` key).
    pub key_id: String,
    /// Optional pinned raw 1,312-byte ML-DSA-44 public key.
    ///
    /// When `None`, [`AwsKmsPqcSigner::from_config`] fetches and validates the
    /// public key from AWS KMS via `GetPublicKey`. Provide `Some(...)` to pin
    /// the key out-of-band without trusting KMS at startup.
    pub public_key: Option<[u8; MLDSA44_PUBLIC_KEY_LEN]>,
    /// Optional AWS region (defaults to the region from AWS config).
    pub region: Option<String>,
}

/// AWS KMS-backed [`PqcSigner`] for ML-DSA-44 keys (`ML_DSA_44` / `ML_DSA_SHAKE_256`).
///
/// Signs raw messages up to 4,096 bytes, and longer ones as `EXTERNAL_MU`, with an empty FIPS 204
/// context and locally verifies every returned signature with `fips204` before returning.
#[derive(Clone)]
pub struct AwsKmsPqcSigner {
    client: KmsClient,
    key_id: String,
    public_key: [u8; MLDSA44_PUBLIC_KEY_LEN],
    verifying_key: PublicKey,
}

impl fmt::Debug for AwsKmsPqcSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsKmsPqcSigner")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl AwsKmsPqcSigner {
    /// Create a new `AwsKmsPqcSigner` from configuration.
    ///
    /// When `config.public_key` is `None`, calls AWS KMS `GetPublicKey` to
    /// fetch and validate the key's ML-DSA-44 public key.
    pub async fn from_config(config: AwsKmsPqcSignerConfig) -> Result<Self, SignerError> {
        let mut config_builder =
            aws_config::defaults(BehaviorVersion::latest()).http_client(aws_kms_https_client());

        if let Some(region_str) = &config.region {
            config_builder = config_builder.region(Region::new(region_str.clone()));
        }

        let aws_config = config_builder.load().await;
        let client = KmsClient::new(&aws_config);

        Self::from_client(client, config.key_id, config.public_key).await
    }

    /// Create a new `AwsKmsPqcSigner` using a pre-configured KMS client,
    /// fetching the public key via `GetPublicKey` if `public_key` is `None`.
    pub async fn from_client(
        client: KmsClient,
        key_id: String,
        public_key: Option<[u8; MLDSA44_PUBLIC_KEY_LEN]>,
    ) -> Result<Self, SignerError> {
        let raw_public_key = match public_key {
            Some(pk) => pk,
            None => fetch_mldsa44_public_key(&client, &key_id).await?,
        };

        Self::with_client(client, key_id, raw_public_key)
    }

    /// Create a new `AwsKmsPqcSigner` with a pre-configured KMS client and a
    /// pinned raw 1,312-byte ML-DSA-44 public key (no network call).
    pub fn with_client(
        client: KmsClient,
        key_id: String,
        public_key: [u8; MLDSA44_PUBLIC_KEY_LEN],
    ) -> Result<Self, SignerError> {
        let verifying_key = parse_mldsa44_public_key(public_key)?;

        Ok(Self {
            client,
            key_id,
            public_key,
            verifying_key,
        })
    }

    /// Get the AWS KMS key ID or ARN.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Check if AWS KMS is available, the key is an enabled `ML_DSA_44`
    /// `SIGN_VERIFY` key, and `GetPublicKey` matches this signer's public key.
    pub async fn is_available(&self) -> bool {
        let Ok(response) = self.client.describe_key().key_id(&self.key_id).send().await else {
            return false;
        };

        let Some(key_metadata) = response.key_metadata() else {
            return false;
        };

        if !key_metadata.enabled() {
            return false;
        }

        if key_metadata
            .key_spec()
            .is_none_or(|spec| spec.as_str() != AWS_KMS_MLDSA44_KEY_SPEC)
        {
            return false;
        }

        if key_metadata
            .key_usage()
            .is_none_or(|usage| usage.as_str() != AWS_KMS_KEY_USAGE)
        {
            return false;
        }

        let Ok(pk_response) = self
            .client
            .get_public_key()
            .key_id(&self.key_id)
            .send()
            .await
        else {
            return false;
        };

        let Some(der) = pk_response.public_key() else {
            return false;
        };

        mldsa44_key_from_spki_der(der.as_ref()) == Some(self.public_key)
    }
}

async fn fetch_mldsa44_public_key(
    client: &KmsClient,
    key_id: &str,
) -> Result<[u8; MLDSA44_PUBLIC_KEY_LEN], SignerError> {
    let response = client
        .get_public_key()
        .key_id(key_id)
        .send()
        .await
        .map_err(|_e| {
            #[cfg(feature = "unsafe-debug")]
            log::error!("AWS KMS GetPublicKey operation failed: {_e:?}");

            SignerError::remote_api("AWS KMS GetPublicKey operation failed".to_string())
        })?;

    if response
        .key_spec()
        .is_none_or(|spec| spec.as_str() != AWS_KMS_MLDSA44_KEY_SPEC)
    {
        return Err(SignerError::InvalidPublicKey(format!(
            "AWS KMS key spec must be {AWS_KMS_MLDSA44_KEY_SPEC}"
        )));
    }

    if response
        .key_usage()
        .is_none_or(|usage| usage.as_str() != AWS_KMS_KEY_USAGE)
    {
        return Err(SignerError::InvalidPublicKey(format!(
            "AWS KMS key usage must be {AWS_KMS_KEY_USAGE}"
        )));
    }

    let der = response.public_key().ok_or_else(|| {
        SignerError::InvalidPublicKey("No public key in AWS KMS GetPublicKey response".to_string())
    })?;

    mldsa44_key_from_spki_der(der.as_ref()).ok_or_else(|| {
        SignerError::InvalidPublicKey(
            "AWS KMS public key is not a valid ML-DSA-44 SubjectPublicKeyInfo DER".to_string(),
        )
    })
}

#[async_trait]
impl PqcSigner for AwsKmsPqcSigner {
    fn pqc_public_key(&self) -> PqcPublicKey {
        PqcPublicKey::MlDsa44(self.public_key)
    }

    async fn sign_pqc(&self, message: &[u8]) -> Result<PqcSignature, SignerError> {
        let mu;
        let (kms_message, message_type) = if message.len() <= AWS_KMS_MAX_RAW_MESSAGE_LEN {
            (message, MessageType::Raw)
        } else {
            mu = external_mu(&self.public_key, message);
            (&mu[..], MessageType::ExternalMu)
        };

        let response = self
            .client
            .sign()
            .key_id(&self.key_id)
            .message(Blob::new(kms_message))
            .message_type(message_type)
            .signing_algorithm(SigningAlgorithmSpec::MlDsaShake256)
            .send()
            .await
            .map_err(|_e| {
                #[cfg(feature = "unsafe-debug")]
                log::error!("AWS KMS Sign operation failed: {_e:?}");

                SignerError::remote_api("AWS KMS Sign operation failed".to_string())
            })?;

        let signature_blob = response.signature().ok_or_else(|| {
            SignerError::SigningFailed("No signature in AWS KMS response".to_string())
        })?;

        verify_mldsa44_signature(&self.verifying_key, message, signature_blob.as_ref())
    }
}

/// FIPS 204 §6.2 external mu (Algorithm 7) with an empty context.
fn external_mu(public_key: &[u8; MLDSA44_PUBLIC_KEY_LEN], message: &[u8]) -> [u8; 64] {
    let mut tr = [0u8; 64];
    Shake256::digest_xof(public_key, &mut tr);
    let mut mu = [0u8; 64];
    Shake256::default()
        .chain(tr)
        .chain([0, 0])
        .chain(message)
        .finalize_xof_into(&mut mu);
    mu
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqc::PqcScheme;
    use aws_sdk_kms::config::{BehaviorVersion as KmsBehaviorVersion, Builder, Credentials};
    use base64::{engine::general_purpose::STANDARD, Engine};
    use fips204::ml_dsa_44::{PrivateKey, KG};
    use fips204::traits::{KeyGen, SerDes, Signer};
    use serde_json::json;
    use vector_core::{signed, verify_signature, MLDSA44, SIGNED_LEN, SIGNED_PREFIX};
    use wiremock::matchers::{any, body_json, header};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const TEST_KEY_ID: &str =
        "arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012";
    const SEED: [u8; 32] = [42u8; 32];
    const OTHER_SEED: [u8; 32] = [7u8; 32];
    const DIGEST_LEN: usize = SIGNED_LEN - SIGNED_PREFIX.len();

    fn test_keypair(seed: &[u8; 32]) -> ([u8; MLDSA44_PUBLIC_KEY_LEN], PrivateKey) {
        let (pk, sk) = KG::keygen_from_seed(seed);
        (pk.into_bytes(), sk)
    }

    fn spki_der(public_key: &[u8; MLDSA44_PUBLIC_KEY_LEN]) -> Vec<u8> {
        let mut der = MLDSA44_SPKI_PREFIX.to_vec();
        der.extend_from_slice(public_key);
        der
    }

    fn create_test_client(endpoint_url: &str) -> KmsClient {
        let credentials = Credentials::new("test", "test", None, None, "test");
        let config = Builder::new()
            .behavior_version(KmsBehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .endpoint_url(endpoint_url)
            .http_client(aws_kms_https_client())
            .credentials_provider(credentials)
            .build();
        KmsClient::from_conf(config)
    }

    #[test]
    fn spki_der_extracts_valid_key_and_rejects_malformed() {
        let (pk, _) = test_keypair(&SEED);
        let valid = spki_der(&pk);
        assert_eq!(mldsa44_key_from_spki_der(&valid), Some(pk));

        let mut wrong_oid = valid.clone();
        wrong_oid[16] = 0x12; // ML-DSA-65 OID
        assert_eq!(mldsa44_key_from_spki_der(&wrong_oid), None);

        assert_eq!(mldsa44_key_from_spki_der(&valid[..valid.len() - 1]), None);
        let mut trailing = valid.clone();
        trailing.push(0);
        assert_eq!(mldsa44_key_from_spki_der(&trailing), None);
        assert_eq!(mldsa44_key_from_spki_der(&[]), None);
    }

    #[tokio::test]
    async fn from_client_fetches_public_key_when_unpinned() {
        let mock_server = MockServer::start().await;
        let (pk, _) = test_keypair(&SEED);

        Mock::given(header("x-amz-target", "TrentService.GetPublicKey"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "KeyId": TEST_KEY_ID,
                "KeySpec": "ML_DSA_44",
                "KeyUsage": "SIGN_VERIFY",
                "PublicKey": STANDARD.encode(spki_der(&pk))
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = create_test_client(&mock_server.uri());
        let signer = AwsKmsPqcSigner::from_client(client, TEST_KEY_ID.to_string(), None)
            .await
            .expect("from_client should fetch public key");

        assert_eq!(signer.key_id(), TEST_KEY_ID);
        assert_eq!(signer.pqc_public_key(), PqcPublicKey::MlDsa44(pk));
    }

    #[tokio::test]
    async fn from_client_skips_network_when_public_key_pinned() {
        let mock_server = MockServer::start().await;
        let (pk, _) = test_keypair(&SEED);

        Mock::given(any())
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&mock_server)
            .await;

        let client = create_test_client(&mock_server.uri());
        let signer = AwsKmsPqcSigner::from_client(client, TEST_KEY_ID.to_string(), Some(pk))
            .await
            .expect("pinned key should not call KMS");

        assert_eq!(signer.pqc_public_key(), PqcPublicKey::MlDsa44(pk));
    }

    #[tokio::test]
    async fn from_client_rejects_wrong_key_spec_and_bad_der() {
        let (pk, _) = test_keypair(&SEED);

        for body in [
            json!({
                "KeyId": TEST_KEY_ID,
                "KeySpec": "ML_DSA_65",
                "KeyUsage": "SIGN_VERIFY",
                "PublicKey": STANDARD.encode(spki_der(&pk))
            }),
            json!({
                "KeyId": TEST_KEY_ID,
                "KeySpec": "ML_DSA_44",
                "KeyUsage": "ENCRYPT_DECRYPT",
                "PublicKey": STANDARD.encode(spki_der(&pk))
            }),
            json!({
                "KeyId": TEST_KEY_ID,
                "KeySpec": "ML_DSA_44",
                "KeyUsage": "SIGN_VERIFY",
                "PublicKey": STANDARD.encode([0u8; 32])
            }),
        ] {
            let mock_server = MockServer::start().await;
            Mock::given(header("x-amz-target", "TrentService.GetPublicKey"))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .expect(1)
                .mount(&mock_server)
                .await;

            let client = create_test_client(&mock_server.uri());
            let err = AwsKmsPqcSigner::from_client(client, TEST_KEY_ID.to_string(), None)
                .await
                .unwrap_err();
            assert!(matches!(err, SignerError::InvalidPublicKey(_)));
        }
    }

    #[tokio::test]
    async fn sign_pqc_verifies_and_round_trips_with_vector_core() {
        let mock_server = MockServer::start().await;
        let (pk, sk) = test_keypair(&SEED);
        let digest = [9u8; DIGEST_LEN];
        let message = signed(&digest);
        let sig = sk.try_sign(&message, &[]).expect("fips204 sign");

        Mock::given(header("x-amz-target", "TrentService.Sign"))
            .and(body_json(json!({
                "KeyId": TEST_KEY_ID,
                "Message": STANDARD.encode(message),
                "MessageType": "RAW",
                "SigningAlgorithm": "ML_DSA_SHAKE_256"
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "KeyId": TEST_KEY_ID,
                "Signature": STANDARD.encode(sig),
                "SigningAlgorithm": "ML_DSA_SHAKE_256"
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = create_test_client(&mock_server.uri());
        let signer = AwsKmsPqcSigner::with_client(client, TEST_KEY_ID.to_string(), pk).unwrap();

        let signature = signer.sign_pqc(&message).await.expect("sign_pqc");
        assert_eq!(signature.scheme(), PqcScheme::MlDsa44);
        assert_eq!(signature, PqcSignature::MlDsa44(sig));
        assert_eq!(
            verify_signature(
                &MLDSA44,
                signer.pqc_public_key().as_bytes(),
                &digest,
                signature.as_bytes()
            ),
            Ok(())
        );
    }

    #[tokio::test]
    async fn sign_pqc_rejects_mismatched_invalid_or_missing_signature() {
        let (pk, _) = test_keypair(&SEED);
        let (_, other_sk) = test_keypair(&OTHER_SEED);

        for message in [
            b"test message".to_vec(),
            vec![0u8; AWS_KMS_MAX_RAW_MESSAGE_LEN + 1],
        ] {
            let wrong_sig = other_sk.try_sign(&message, &[]).expect("fips204 sign");

            for body in [
                json!({
                    "KeyId": TEST_KEY_ID,
                    "Signature": STANDARD.encode(wrong_sig),
                    "SigningAlgorithm": "ML_DSA_SHAKE_256"
                }),
                json!({
                    "KeyId": TEST_KEY_ID,
                    "Signature": STANDARD.encode(vec![0u8; 64]),
                    "SigningAlgorithm": "ML_DSA_SHAKE_256"
                }),
                json!({
                    "KeyId": TEST_KEY_ID,
                    "SigningAlgorithm": "ML_DSA_SHAKE_256"
                }),
            ] {
                let mock_server = MockServer::start().await;
                Mock::given(header("x-amz-target", "TrentService.Sign"))
                    .respond_with(ResponseTemplate::new(200).set_body_json(body))
                    .expect(1)
                    .mount(&mock_server)
                    .await;

                let client = create_test_client(&mock_server.uri());
                let signer =
                    AwsKmsPqcSigner::with_client(client, TEST_KEY_ID.to_string(), pk).unwrap();
                let err = signer.sign_pqc(&message).await.unwrap_err();
                assert!(matches!(err, SignerError::SigningFailed(_)));
            }
        }
    }

    #[tokio::test]
    async fn sign_pqc_uses_raw_up_to_limit_and_external_mu_above() {
        let (pk, sk) = test_keypair(&SEED);
        let at_limit = vec![1u8; AWS_KMS_MAX_RAW_MESSAGE_LEN];
        let over_limit = vec![2u8; AWS_KMS_MAX_RAW_MESSAGE_LEN + 1];

        let mut tr = [0u8; 64];
        let mut hasher = Shake256::default();
        hasher.update(&pk);
        hasher.finalize_xof_into(&mut tr);
        let mut hasher = Shake256::default();
        hasher.update(&tr);
        hasher.update(&[0x00, 0x00]);
        hasher.update(&over_limit);
        let mut mu = [0u8; 64];
        hasher.finalize_xof_into(&mut mu);

        for (message, sent, message_type) in [
            (&at_limit, at_limit.clone(), "RAW"),
            (&over_limit, mu.to_vec(), "EXTERNAL_MU"),
        ] {
            let sig = sk.try_sign(message, &[]).expect("fips204 sign");
            let mock_server = MockServer::start().await;
            Mock::given(header("x-amz-target", "TrentService.Sign"))
                .and(body_json(json!({
                    "KeyId": TEST_KEY_ID,
                    "Message": STANDARD.encode(sent),
                    "MessageType": message_type,
                    "SigningAlgorithm": "ML_DSA_SHAKE_256"
                })))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "KeyId": TEST_KEY_ID,
                    "Signature": STANDARD.encode(sig),
                    "SigningAlgorithm": "ML_DSA_SHAKE_256"
                })))
                .expect(1)
                .mount(&mock_server)
                .await;

            let client = create_test_client(&mock_server.uri());
            let signer = AwsKmsPqcSigner::with_client(client, TEST_KEY_ID.to_string(), pk).unwrap();
            let signature = signer.sign_pqc(message).await.expect("sign_pqc");
            assert_eq!(signature, PqcSignature::MlDsa44(sig));
        }
    }

    #[tokio::test]
    async fn sign_pqc_maps_api_errors() {
        let (pk, _) = test_keypair(&SEED);

        for (status, err_type) in [
            (400, "InvalidKeyUsageException"),
            (403, "AccessDeniedException"),
        ] {
            let mock_server = MockServer::start().await;
            Mock::given(header("x-amz-target", "TrentService.Sign"))
                .respond_with(ResponseTemplate::new(status).set_body_json(json!({
                    "__type": err_type,
                    "message": "request failed"
                })))
                .expect(1)
                .mount(&mock_server)
                .await;

            let client = create_test_client(&mock_server.uri());
            let signer = AwsKmsPqcSigner::with_client(client, TEST_KEY_ID.to_string(), pk).unwrap();
            let err = signer.sign_pqc(b"test").await.unwrap_err();
            assert!(matches!(err, SignerError::RemoteApiError { .. }));
            assert!(!err.to_string().contains("request failed"));
            assert!(!format!("{err:?}").contains("request failed"));
        }
    }

    #[tokio::test]
    async fn is_available_checks_metadata_and_public_key() {
        let (pk, _) = test_keypair(&SEED);
        let (other_pk, _) = test_keypair(&OTHER_SEED);

        for (returned_pk, expected) in [(pk, true), (other_pk, false)] {
            let mock_server = MockServer::start().await;
            Mock::given(header("x-amz-target", "TrentService.DescribeKey"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "KeyMetadata": {
                        "KeyId": TEST_KEY_ID,
                        "KeySpec": "ML_DSA_44",
                        "KeyUsage": "SIGN_VERIFY",
                        "Enabled": true
                    }
                })))
                .expect(1)
                .mount(&mock_server)
                .await;
            Mock::given(header("x-amz-target", "TrentService.GetPublicKey"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "KeyId": TEST_KEY_ID,
                    "PublicKey": STANDARD.encode(spki_der(&returned_pk))
                })))
                .expect(1)
                .mount(&mock_server)
                .await;

            let signer = AwsKmsPqcSigner::with_client(
                create_test_client(&mock_server.uri()),
                TEST_KEY_ID.to_string(),
                pk,
            )
            .unwrap();
            assert_eq!(signer.is_available().await, expected);
        }

        for metadata in [
            json!({"KeyId": TEST_KEY_ID, "KeySpec": "ML_DSA_65", "KeyUsage": "SIGN_VERIFY", "Enabled": true}),
            json!({"KeyId": TEST_KEY_ID, "KeySpec": "ML_DSA_44", "KeyUsage": "ENCRYPT_DECRYPT", "Enabled": true}),
            json!({"KeyId": TEST_KEY_ID, "KeySpec": "ML_DSA_44", "KeyUsage": "SIGN_VERIFY", "Enabled": false}),
        ] {
            let mock_server = MockServer::start().await;
            Mock::given(header("x-amz-target", "TrentService.DescribeKey"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!({"KeyMetadata": metadata})),
                )
                .expect(1)
                .mount(&mock_server)
                .await;

            let signer = AwsKmsPqcSigner::with_client(
                create_test_client(&mock_server.uri()),
                TEST_KEY_ID.to_string(),
                pk,
            )
            .unwrap();
            assert!(!signer.is_available().await);
        }
    }

    #[test]
    fn debug_omits_client() {
        let (pk, _) = test_keypair(&SEED);
        let client = create_test_client("http://127.0.0.1:1");
        let signer = AwsKmsPqcSigner::with_client(client, TEST_KEY_ID.to_string(), pk).unwrap();
        let debug = format!("{signer:?}");
        assert!(debug.contains("AwsKmsPqcSigner"));
        assert!(debug.contains(TEST_KEY_ID));
        assert!(!debug.contains("client"));
    }
}
