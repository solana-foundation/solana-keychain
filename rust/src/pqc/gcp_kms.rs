//! GCP Cloud KMS post-quantum signer for ML-DSA-44 keys.

use std::fmt;

use async_trait::async_trait;
use fips204::ml_dsa_44::PublicKey;
use google_cloud_kms_v1::client::KeyManagementService;
use google_cloud_kms_v1::model::crypto_key_version::CryptoKeyVersionAlgorithm;
use google_cloud_kms_v1::model::public_key::PublicKeyFormat;
use rustls::crypto::ring::default_provider;

use super::{
    parse_mldsa44_public_key, verify_mldsa44_signature, PqcPublicKey, PqcSignature,
    MLDSA44_PUBLIC_KEY_LEN,
};
use crate::error::SignerError;
use crate::traits::PqcSigner;

/// Maximum raw message size accepted by GCP Cloud KMS `AsymmetricSign` (`data` field).
const GCP_KMS_MAX_RAW_MESSAGE_LEN: usize = 65_536;

/// Configuration for creating a [`GcpKmsPqcSigner`].
#[derive(Clone)]
pub struct GcpKmsPqcSignerConfig {
    /// Full GCP KMS CryptoKeyVersion resource name (must use `PQ_SIGN_ML_DSA_44`):
    /// `projects/{project}/locations/{location}/keyRings/{keyring}/cryptoKeys/{key}/cryptoKeyVersions/{version}`
    pub key_name: String,
    /// Optional pinned raw 1,312-byte ML-DSA-44 public key.
    ///
    /// When `None`, [`GcpKmsPqcSigner::from_config`] fetches and validates the
    /// public key from GCP Cloud KMS via `GetPublicKey` (`PublicKeyFormat::NistPqc`).
    /// Provide `Some(...)` to pin the key out-of-band without trusting KMS at startup.
    pub public_key: Option<[u8; MLDSA44_PUBLIC_KEY_LEN]>,
}

/// GCP Cloud KMS-backed [`PqcSigner`] for ML-DSA-44 keys (`PQ_SIGN_ML_DSA_44`).
///
/// Signs raw messages up to 64 KiB with an empty FIPS 204 context and locally
/// verifies every returned signature with `fips204` before returning.
#[derive(Clone)]
pub struct GcpKmsPqcSigner {
    client: KeyManagementService,
    key_name: String,
    public_key: [u8; MLDSA44_PUBLIC_KEY_LEN],
    verifying_key: PublicKey,
}

impl fmt::Debug for GcpKmsPqcSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcpKmsPqcSigner")
            .field("key_name", &self.key_name)
            .finish_non_exhaustive()
    }
}

impl GcpKmsPqcSigner {
    /// Create a new `GcpKmsPqcSigner` from configuration using Application
    /// Default Credentials.
    ///
    /// When `config.public_key` is `None`, calls GCP Cloud KMS `GetPublicKey`
    /// with `PublicKeyFormat::NistPqc` to fetch and validate the public key.
    pub async fn from_config(config: GcpKmsPqcSignerConfig) -> Result<Self, SignerError> {
        // google-cloud-kms-v1 is built without its aws-lc-rs default provider,
        // so rustls needs a process-default CryptoProvider before the first TLS
        // connection. Ignore Err when a caller already installed one.
        let _ = default_provider().install_default();

        let client = KeyManagementService::builder()
            .build()
            .await
            .map_err(|_e| {
                #[cfg(feature = "unsafe-debug")]
                log::error!("Failed to initialize GCP KMS client: {_e:?}");

                SignerError::remote_api("Failed to initialize GCP KMS client".to_string())
            })?;

        Self::from_client(client, config.key_name, config.public_key).await
    }

    /// Create a new `GcpKmsPqcSigner` using a pre-configured KMS client,
    /// fetching the public key via `GetPublicKey` if `public_key` is `None`.
    pub async fn from_client(
        client: KeyManagementService,
        key_name: String,
        public_key: Option<[u8; MLDSA44_PUBLIC_KEY_LEN]>,
    ) -> Result<Self, SignerError> {
        let raw_public_key = match public_key {
            Some(pk) => pk,
            None => fetch_mldsa44_public_key(&client, &key_name).await?,
        };

        Self::with_client(client, key_name, raw_public_key)
    }

    /// Create a new `GcpKmsPqcSigner` with a pre-configured KMS client and a
    /// pinned raw 1,312-byte ML-DSA-44 public key (no network call).
    pub fn with_client(
        client: KeyManagementService,
        key_name: String,
        public_key: [u8; MLDSA44_PUBLIC_KEY_LEN],
    ) -> Result<Self, SignerError> {
        let verifying_key = parse_mldsa44_public_key(public_key)?;

        Ok(Self {
            client,
            key_name,
            public_key,
            verifying_key,
        })
    }

    /// Get the full GCP KMS CryptoKeyVersion resource name.
    pub fn key_name(&self) -> &str {
        &self.key_name
    }

    /// Check if GCP Cloud KMS is available, the key uses `PQ_SIGN_ML_DSA_44`,
    /// and `GetPublicKey` (`PublicKeyFormat::NistPqc`) matches this signer's
    /// public key.
    pub async fn is_available(&self) -> bool {
        match self
            .client
            .get_public_key()
            .set_name(&self.key_name)
            .set_public_key_format(PublicKeyFormat::NistPqc)
            .send()
            .await
        {
            Ok(response) => {
                response.algorithm == CryptoKeyVersionAlgorithm::PqSignMlDsa44
                    && response
                        .public_key
                        .as_ref()
                        .is_some_and(|pk| pk.data.as_ref() == self.public_key.as_slice())
            }
            Err(_e) => {
                #[cfg(feature = "unsafe-debug")]
                log::error!("GCP KMS availability check failed: {_e:?}");

                false
            }
        }
    }
}

async fn fetch_mldsa44_public_key(
    client: &KeyManagementService,
    key_name: &str,
) -> Result<[u8; MLDSA44_PUBLIC_KEY_LEN], SignerError> {
    let response = client
        .get_public_key()
        .set_name(key_name)
        .set_public_key_format(PublicKeyFormat::NistPqc)
        .send()
        .await
        .map_err(|_e| {
            #[cfg(feature = "unsafe-debug")]
            log::error!("GCP KMS GetPublicKey operation failed: {_e:?}");

            SignerError::remote_api("GCP KMS GetPublicKey operation failed".to_string())
        })?;

    if response.algorithm != CryptoKeyVersionAlgorithm::PqSignMlDsa44 {
        return Err(SignerError::InvalidPublicKey(
            "GCP KMS key algorithm must be PQ_SIGN_ML_DSA_44".to_string(),
        ));
    }

    let pk_data = response.public_key.as_ref().ok_or_else(|| {
        SignerError::InvalidPublicKey("No public key in GCP KMS GetPublicKey response".to_string())
    })?;

    pk_data.data.as_ref().try_into().map_err(|_| {
        SignerError::InvalidPublicKey(format!(
            "ML-DSA-44 public key must be {MLDSA44_PUBLIC_KEY_LEN} bytes, got {}",
            pk_data.data.len()
        ))
    })
}

#[async_trait]
impl PqcSigner for GcpKmsPqcSigner {
    fn pqc_public_key(&self) -> PqcPublicKey {
        PqcPublicKey::MlDsa44(self.public_key)
    }

    async fn sign_pqc(&self, message: &[u8]) -> Result<PqcSignature, SignerError> {
        if message.len() > GCP_KMS_MAX_RAW_MESSAGE_LEN {
            return Err(SignerError::SigningFailed(format!(
                "Message exceeds GCP KMS RAW ML-DSA-44 limit of {GCP_KMS_MAX_RAW_MESSAGE_LEN} bytes (got {})",
                message.len()
            )));
        }

        let response = self
            .client
            .asymmetric_sign()
            .set_name(&self.key_name)
            .set_data(message.to_vec())
            .send()
            .await
            .map_err(|_e| {
                #[cfg(feature = "unsafe-debug")]
                log::error!("GCP KMS AsymmetricSign operation failed: {_e:?}");

                SignerError::remote_api("GCP KMS AsymmetricSign operation failed".to_string())
            })?;

        verify_mldsa44_signature(&self.verifying_key, message, response.signature.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqc::PqcScheme;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use fips204::ml_dsa_44::{PrivateKey, KG};
    use fips204::traits::{KeyGen, SerDes, Signer};
    use scoped_env::ScopedEnv;
    use serde_json::json;
    use serial_test::serial;
    use vector_core::{signed, verify_signature, MLDSA44, SIGNED_LEN, SIGNED_PREFIX};
    use wiremock::matchers::{any, body_json, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const TEST_KEY_NAME: &str = "projects/test-project/locations/global/keyRings/test-ring/cryptoKeys/test-pqc-key/cryptoKeyVersions/1";
    const SEED: [u8; 32] = [42u8; 32];
    const OTHER_SEED: [u8; 32] = [7u8; 32];
    const DIGEST_LEN: usize = SIGNED_LEN - SIGNED_PREFIX.len();

    fn test_keypair(seed: &[u8; 32]) -> ([u8; MLDSA44_PUBLIC_KEY_LEN], PrivateKey) {
        let (pk, sk) = KG::keygen_from_seed(seed);
        (pk.into_bytes(), sk)
    }

    async fn setup_metadata_env() -> (MockServer, ScopedEnv<String>) {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path(
                "/computeMetadata/v1/instance/service-accounts/default/token",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "mock-token",
                "expires_in": 3600,
                "token_type": "Bearer"
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/computeMetadata/v1/universe/universe-domain"))
            .respond_with(ResponseTemplate::new(200).set_body_string("googleapis.com"))
            .mount(&server)
            .await;

        let env = ScopedEnv::set(
            "GCE_METADATA_HOST".to_string(),
            server.address().to_string(),
        );
        (server, env)
    }

    async fn create_test_client(endpoint: &str) -> KeyManagementService {
        let _ = default_provider().install_default();
        KeyManagementService::builder()
            .with_endpoint(endpoint)
            .build()
            .await
            .expect("Failed to create test GCP KMS client")
    }

    #[tokio::test]
    #[serial]
    async fn from_client_fetches_public_key_when_unpinned() {
        let (_metadata, _env) = setup_metadata_env().await;
        let kms_server = MockServer::start().await;
        let (pk, _) = test_keypair(&SEED);

        Mock::given(method("GET"))
            .and(path(format!("/v1/{TEST_KEY_NAME}/publicKey")))
            .and(query_param("publicKeyFormat", "3"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "name": TEST_KEY_NAME,
                "algorithm": "PQ_SIGN_ML_DSA_44",
                "publicKeyFormat": "NIST_PQC",
                "publicKey": {
                    "data": STANDARD.encode(pk)
                }
            })))
            .expect(1)
            .mount(&kms_server)
            .await;

        let client = create_test_client(&kms_server.uri()).await;
        let signer = GcpKmsPqcSigner::from_client(client, TEST_KEY_NAME.to_string(), None)
            .await
            .expect("from_client should fetch public key");

        assert_eq!(signer.key_name(), TEST_KEY_NAME);
        assert_eq!(signer.pqc_public_key(), PqcPublicKey::MlDsa44(pk));
    }

    #[tokio::test]
    #[serial]
    async fn from_client_skips_network_when_public_key_pinned() {
        let (_metadata, _env) = setup_metadata_env().await;
        let kms_server = MockServer::start().await;
        let (pk, _) = test_keypair(&SEED);

        Mock::given(any())
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&kms_server)
            .await;

        let client = create_test_client(&kms_server.uri()).await;
        let signer = GcpKmsPqcSigner::from_client(client, TEST_KEY_NAME.to_string(), Some(pk))
            .await
            .expect("pinned key should not call KMS");

        assert_eq!(signer.pqc_public_key(), PqcPublicKey::MlDsa44(pk));
    }

    #[tokio::test]
    #[serial]
    async fn from_client_rejects_wrong_algorithm_missing_or_short_key() {
        let (_metadata, _env) = setup_metadata_env().await;
        let (pk, _) = test_keypair(&SEED);

        for body in [
            json!({
                "name": TEST_KEY_NAME,
                "algorithm": "PQ_SIGN_ML_DSA_65",
                "publicKeyFormat": "NIST_PQC",
                "publicKey": { "data": STANDARD.encode(pk) }
            }),
            json!({
                "name": TEST_KEY_NAME,
                "algorithm": "PQ_SIGN_ML_DSA_44",
                "publicKeyFormat": "NIST_PQC"
            }),
            json!({
                "name": TEST_KEY_NAME,
                "algorithm": "PQ_SIGN_ML_DSA_44",
                "publicKeyFormat": "NIST_PQC",
                "publicKey": { "data": STANDARD.encode([0u8; 32]) }
            }),
        ] {
            let kms_server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path(format!("/v1/{TEST_KEY_NAME}/publicKey")))
                .and(query_param("publicKeyFormat", "3"))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .expect(1)
                .mount(&kms_server)
                .await;

            let client = create_test_client(&kms_server.uri()).await;
            let err = GcpKmsPqcSigner::from_client(client, TEST_KEY_NAME.to_string(), None)
                .await
                .unwrap_err();
            assert!(matches!(err, SignerError::InvalidPublicKey(_)));
        }
    }

    #[tokio::test]
    #[serial]
    async fn sign_pqc_verifies_and_round_trips_with_vector_core() {
        let (_metadata, _env) = setup_metadata_env().await;
        let kms_server = MockServer::start().await;
        let (pk, sk) = test_keypair(&SEED);
        let digest = [9u8; DIGEST_LEN];
        let message = signed(&digest);
        let sig = sk.try_sign(&message, &[]).expect("fips204 sign");

        Mock::given(method("POST"))
            .and(path(format!("/v1/{TEST_KEY_NAME}:asymmetricSign")))
            .and(body_json(json!({
                "name": TEST_KEY_NAME,
                "data": STANDARD.encode(message)
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "signature": STANDARD.encode(sig),
                "name": TEST_KEY_NAME,
                "verifiedDataCrc32c": true
            })))
            .expect(1)
            .mount(&kms_server)
            .await;

        let client = create_test_client(&kms_server.uri()).await;
        let signer = GcpKmsPqcSigner::with_client(client, TEST_KEY_NAME.to_string(), pk).unwrap();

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
    #[serial]
    async fn sign_pqc_rejects_mismatched_or_invalid_length_signature() {
        let (_metadata, _env) = setup_metadata_env().await;
        let (pk, _) = test_keypair(&SEED);
        let (_, other_sk) = test_keypair(&OTHER_SEED);
        let message = b"test message";
        let wrong_sig = other_sk.try_sign(message, &[]).expect("fips204 sign");

        for sig_bytes in [wrong_sig.as_slice(), &[0u8; 64]] {
            let kms_server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path(format!("/v1/{TEST_KEY_NAME}:asymmetricSign")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "signature": STANDARD.encode(sig_bytes),
                    "name": TEST_KEY_NAME
                })))
                .expect(1)
                .mount(&kms_server)
                .await;

            let client = create_test_client(&kms_server.uri()).await;
            let signer =
                GcpKmsPqcSigner::with_client(client, TEST_KEY_NAME.to_string(), pk).unwrap();
            let err = signer.sign_pqc(message).await.unwrap_err();
            assert!(matches!(err, SignerError::SigningFailed(_)));
        }
    }

    #[tokio::test]
    #[serial]
    async fn sign_pqc_rejects_only_messages_over_limit_before_calling_kms() {
        let (_metadata, _env) = setup_metadata_env().await;
        let kms_server = MockServer::start().await;
        let (pk, _) = test_keypair(&SEED);

        Mock::given(any())
            .respond_with(ResponseTemplate::new(400))
            .expect(1)
            .mount(&kms_server)
            .await;

        let client = create_test_client(&kms_server.uri()).await;
        let signer = GcpKmsPqcSigner::with_client(client, TEST_KEY_NAME.to_string(), pk).unwrap();
        let at_limit = signer
            .sign_pqc(&vec![0u8; GCP_KMS_MAX_RAW_MESSAGE_LEN])
            .await
            .unwrap_err();
        assert!(matches!(at_limit, SignerError::RemoteApiError { .. }));
        let over_limit = signer
            .sign_pqc(&vec![0u8; GCP_KMS_MAX_RAW_MESSAGE_LEN + 1])
            .await
            .unwrap_err();
        assert!(matches!(over_limit, SignerError::SigningFailed(_)));
    }

    #[tokio::test]
    #[serial]
    async fn sign_pqc_maps_api_errors() {
        let (_metadata, _env) = setup_metadata_env().await;
        let (pk, _) = test_keypair(&SEED);

        for (status, gcp_status) in [(400, "INVALID_ARGUMENT"), (403, "PERMISSION_DENIED")] {
            let kms_server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(path(format!("/v1/{TEST_KEY_NAME}:asymmetricSign")))
                .respond_with(ResponseTemplate::new(status).set_body_json(json!({
                    "error": {
                        "code": status,
                        "message": "request failed",
                        "status": gcp_status
                    }
                })))
                .expect(1)
                .mount(&kms_server)
                .await;

            let client = create_test_client(&kms_server.uri()).await;
            let signer =
                GcpKmsPqcSigner::with_client(client, TEST_KEY_NAME.to_string(), pk).unwrap();
            let err = signer.sign_pqc(b"test").await.unwrap_err();
            assert!(matches!(err, SignerError::RemoteApiError { .. }));
            assert!(!err.to_string().contains("request failed"));
            assert!(!format!("{err:?}").contains("request failed"));
        }
    }

    #[tokio::test]
    #[serial]
    async fn is_available_checks_algorithm_and_public_key() {
        let (_metadata, _env) = setup_metadata_env().await;
        let (pk, _) = test_keypair(&SEED);
        let (other_pk, _) = test_keypair(&OTHER_SEED);

        for (response, expected) in [
            (
                ResponseTemplate::new(200).set_body_json(json!({
                    "name": TEST_KEY_NAME,
                    "algorithm": "PQ_SIGN_ML_DSA_44",
                    "publicKeyFormat": "NIST_PQC",
                    "publicKey": { "data": STANDARD.encode(pk) }
                })),
                true,
            ),
            (
                ResponseTemplate::new(200).set_body_json(json!({
                    "name": TEST_KEY_NAME,
                    "algorithm": "PQ_SIGN_ML_DSA_44",
                    "publicKeyFormat": "NIST_PQC",
                    "publicKey": { "data": STANDARD.encode(other_pk) }
                })),
                false,
            ),
            (
                ResponseTemplate::new(200).set_body_json(json!({
                    "name": TEST_KEY_NAME,
                    "algorithm": "PQ_SIGN_ML_DSA_65",
                    "publicKeyFormat": "NIST_PQC",
                    "publicKey": { "data": STANDARD.encode(pk) }
                })),
                false,
            ),
            (
                ResponseTemplate::new(403).set_body_json(json!({
                    "error": { "code": 403, "message": "denied", "status": "PERMISSION_DENIED" }
                })),
                false,
            ),
        ] {
            let kms_server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path(format!("/v1/{TEST_KEY_NAME}/publicKey")))
                .and(query_param("publicKeyFormat", "3"))
                .respond_with(response)
                .expect(1)
                .mount(&kms_server)
                .await;

            let client = create_test_client(&kms_server.uri()).await;
            let signer =
                GcpKmsPqcSigner::with_client(client, TEST_KEY_NAME.to_string(), pk).unwrap();
            assert_eq!(signer.is_available().await, expected);
        }
    }

    #[tokio::test]
    #[serial]
    async fn debug_omits_client() {
        let (_metadata, _env) = setup_metadata_env().await;
        let (pk, _) = test_keypair(&SEED);
        let client = create_test_client("http://127.0.0.1:1").await;
        let signer = GcpKmsPqcSigner::with_client(client, TEST_KEY_NAME.to_string(), pk).unwrap();
        let debug = format!("{signer:?}");
        assert!(debug.contains("GcpKmsPqcSigner"));
        assert!(debug.contains(TEST_KEY_NAME));
        assert!(!debug.contains("client"));
    }
}
