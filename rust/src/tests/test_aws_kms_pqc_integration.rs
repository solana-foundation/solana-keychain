// AWS KMS PQC integration tests require real AWS credentials and an ML-DSA-44 KMS key.
// To run these tests:
// 1. Create an ML-DSA-44 KMS key:
//    aws kms create-key --key-spec ML_DSA_44 --key-usage SIGN_VERIFY
// 2. Set environment variables in .env or shell:
//    - AWS_KMS_PQC_KEY_ID: KMS key ID, ARN, or alias
//    - AWS_KMS_PQC_REGION: AWS region (optional; falls back to AWS_KMS_REGION / AWS config)
//    - AWS credentials via standard AWS env vars or profile

pub const AWS_KMS_PQC_KEY_ID: &str = "AWS_KMS_PQC_KEY_ID";
pub const AWS_KMS_PQC_REGION: &str = "AWS_KMS_PQC_REGION";

#[cfg(all(test, feature = "aws_kms_pqc", feature = "integration-tests"))]
mod tests {
    use std::env;

    use crate::pqc::test_verify::{signed, verify_signature, DIGEST_LEN};
    use dotenvy::dotenv;
    use fips204::ml_dsa_44::PublicKey;
    use fips204::traits::{SerDes, Verifier};

    use super::*;
    use crate::pqc::{
        AwsKmsPqcSigner, AwsKmsPqcSignerConfig, PqcPublicKey, PqcScheme, PqcSignature,
        MLDSA44_PUBLIC_KEY_LEN, MLDSA44_SIGNATURE_LEN,
    };
    use crate::traits::PqcSigner;

    async fn get_signer(
        public_key: Option<[u8; MLDSA44_PUBLIC_KEY_LEN]>,
    ) -> Option<AwsKmsPqcSigner> {
        dotenv().ok();

        let Ok(key_id) = env::var(AWS_KMS_PQC_KEY_ID) else {
            assert!(
                env::var("CI").is_err(),
                "{AWS_KMS_PQC_KEY_ID} must be set in CI"
            );
            eprintln!("skipping AwsKmsPqcSigner integration test: {AWS_KMS_PQC_KEY_ID} is not set");
            return None;
        };
        let region = env::var(AWS_KMS_PQC_REGION)
            .ok()
            .or_else(|| env::var("AWS_KMS_REGION").ok());

        AwsKmsPqcSigner::from_config(AwsKmsPqcSignerConfig {
            key_id,
            public_key,
            region,
        })
        .await
        .map(Some)
        .expect("Failed to create AwsKmsPqcSigner")
    }

    #[tokio::test]
    async fn test_aws_kms_pqc_availability() {
        let Some(signer) = get_signer(None).await else {
            return;
        };
        assert!(
            signer.is_available().await,
            "AWS KMS PQC signer should be available"
        );
    }

    #[tokio::test]
    async fn test_aws_kms_pqc_sign_pqc() {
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
            .expect("Failed to sign with AWS KMS PQC signer");
        let PqcSignature::MlDsa44(sig_bytes) = signature else {
            panic!("expected ML-DSA-44 signature");
        };
        assert_eq!(sig_bytes.len(), MLDSA44_SIGNATURE_LEN);
        verify_signature(PqcScheme::MlDsa44, &pk_bytes, &digest, &sig_bytes)
            .expect("the Vector check should accept live AWS KMS ML-DSA-44 signature");

        let pinned = get_signer(Some(pk_bytes))
            .await
            .expect("key setting checked above");
        let digest2 = [0xCDu8; DIGEST_LEN];
        let signature2 = pinned
            .sign_pqc(&signed(&digest2))
            .await
            .expect("Failed to sign with pinned AWS KMS PQC signer");
        verify_signature(
            PqcScheme::MlDsa44,
            &pk_bytes,
            &digest2,
            signature2.as_bytes(),
        )
        .expect("the Vector check should accept pinned AWS KMS ML-DSA-44 signature");

        let long_message = vec![0x5Au8; 8192];
        let PqcSignature::MlDsa44(long_sig) = pinned
            .sign_pqc(&long_message)
            .await
            .expect("Failed to sign 8,192-byte message with AWS KMS PQC signer")
        else {
            panic!("expected ML-DSA-44 signature");
        };
        assert!(
            PublicKey::try_from_bytes(pk_bytes)
                .expect("valid ML-DSA-44 public key")
                .verify(&long_message, &long_sig, &[]),
            "fips204 should accept live AWS KMS EXTERNAL_MU signature"
        );
    }
}
