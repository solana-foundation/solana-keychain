// GCP KMS PQC integration tests require real GCP credentials and an ML-DSA-44 KMS key.
// To run these tests:
// 1. Create an ML-DSA-44 KMS key:
//    gcloud kms keys create my-pqc-key \
//      --keyring=my-keyring \
//      --location=us-east1 \
//      --purpose=asymmetric-signing \
//      --default-algorithm=pq-sign-ml-dsa-44
// 2. Set environment variables in .env or shell:
//    - GCP_KMS_PQC_KEY_NAME: Full CryptoKeyVersion resource name
// 3. Authenticate via ADC:
//    gcloud auth application-default login

pub const GCP_KMS_PQC_KEY_NAME: &str = "GCP_KMS_PQC_KEY_NAME";

#[cfg(all(test, feature = "gcp_kms_pqc", feature = "integration-tests"))]
mod tests {
    use std::env;

    use dotenvy::dotenv;
    use vector_core::{signed, verify_signature, MLDSA44, SIGNED_LEN, SIGNED_PREFIX};

    use super::*;
    use crate::pqc::{
        GcpKmsPqcSigner, GcpKmsPqcSignerConfig, PqcPublicKey, PqcSignature, MLDSA44_PUBLIC_KEY_LEN,
        MLDSA44_SIGNATURE_LEN,
    };
    use crate::traits::PqcSigner;

    const DIGEST_LEN: usize = SIGNED_LEN - SIGNED_PREFIX.len();

    async fn get_signer(
        public_key: Option<[u8; MLDSA44_PUBLIC_KEY_LEN]>,
    ) -> Option<GcpKmsPqcSigner> {
        dotenv().ok();

        let Ok(key_name) = env::var(GCP_KMS_PQC_KEY_NAME) else {
            eprintln!(
                "skipping GcpKmsPqcSigner integration test: {GCP_KMS_PQC_KEY_NAME} is not set"
            );
            return None;
        };

        GcpKmsPqcSigner::from_config(GcpKmsPqcSignerConfig {
            key_name,
            public_key,
        })
        .await
        .map(Some)
        .expect("Failed to create GcpKmsPqcSigner")
    }

    #[tokio::test]
    async fn test_gcp_kms_pqc_availability() {
        let Some(signer) = get_signer(None).await else {
            return;
        };
        assert!(
            signer.is_available().await,
            "GCP KMS PQC signer should be available"
        );
    }

    #[tokio::test]
    async fn test_gcp_kms_pqc_sign_pqc() {
        // Unpinned: fetches and validates NIST_PQC public key via live GetPublicKey.
        let Some(signer) = get_signer(None).await else {
            return;
        };
        let PqcPublicKey::MlDsa44(pk_bytes) = signer.pqc_public_key() else {
            panic!("expected ML-DSA-44 public key");
        };

        let digest = [0xABu8; DIGEST_LEN];
        let signature = signer
            .sign_pqc(&signed(&digest))
            .await
            .expect("Failed to sign with GCP KMS PQC signer");
        let PqcSignature::MlDsa44(sig_bytes) = signature else {
            panic!("expected ML-DSA-44 signature");
        };
        assert_eq!(sig_bytes.len(), MLDSA44_SIGNATURE_LEN);
        verify_signature(&MLDSA44, &pk_bytes, &digest, &sig_bytes)
            .expect("vector_core should accept live GCP KMS ML-DSA-44 signature");

        // Pinned: uses the fetched key directly without a startup GetPublicKey call.
        let pinned = get_signer(Some(pk_bytes))
            .await
            .expect("key setting checked above");
        let digest2 = [0xCDu8; DIGEST_LEN];
        let signature2 = pinned
            .sign_pqc(&signed(&digest2))
            .await
            .expect("Failed to sign with pinned GCP KMS PQC signer");
        verify_signature(&MLDSA44, &pk_bytes, &digest2, signature2.as_bytes())
            .expect("vector_core should accept pinned GCP KMS ML-DSA-44 signature");
    }
}
